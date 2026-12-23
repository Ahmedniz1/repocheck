"""Scan an evaluation corpus and report precision/recall. Static only: nothing is executed.

    python eval/run_eval.py --corpus corpus --out results
    python eval/run_eval.py --fixtures --out results     # dry run on the inert in-memory fixtures

The results never contain code from malicious samples (only rule ids and file paths), so the
report can be downloaded safely. Benign false alarms include short evidence for tuning.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import sys
import time
from collections import Counter

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, ".."))
sys.path.insert(0, os.path.join(HERE, "..", "tests"))
from repocheck.fetch import load_dir  # noqa: E402
from repocheck.scan import scan  # noqa: E402

sys.path.insert(0, HERE)
from features import features  # noqa: E402


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))


def pct(k, n):
    lo, hi = wilson(k, n)
    return f"{k}/{n} = {100 * k / n:.1f}% (95% CI {100 * lo:.1f}-{100 * hi:.1f}%)" if n else "n/a"


def _package_root(p: str) -> str:
    """Descend wrapper folders ("2023-…-pkg-v1/", "package/") to where the package files start."""
    for _ in range(4):
        entries = [e for e in os.listdir(p) if not e.startswith(".")]
        if len(entries) == 1 and os.path.isdir(os.path.join(p, entries[0])):
            p = os.path.join(p, entries[0])
        else:
            break
    return p


def samples_from_corpus(root: str):
    for label in ("malicious", "benign"):
        d = os.path.join(root, label)
        if not os.path.isdir(d):
            continue
        for name in sorted(os.listdir(d)):
            eco, cat, pkg = (name.split("__") + ["", ""])[:3]
            yield label, eco, cat, pkg, (lambda p=os.path.join(d, name): load_dir(_package_root(p)))


def samples_from_fixtures():
    from bench import to_repo
    from fixtures import all_fixtures
    for name, _expect, files, malicious in all_fixtures():
        yield ("malicious" if malicious else "benign"), "fixture", "all", name, (lambda n=name, f=files: to_repo(n, f))


SAMPLE_TIMEOUT = 300  # seconds; a sample that takes longer is recorded as an error (counts as not detected)


class _Timeout(Exception):
    pass


def _on_alarm(signum, frame):
    raise _Timeout()


def scan_samples(source, with_features: bool = False, extra: dict | None = None) -> list[dict]:
    """Scan (label, eco, cat, pkg, loader) tuples into result rows. `extra(row)` may add fields (e.g. split)."""
    import signal
    use_alarm = hasattr(signal, "SIGALRM")
    if use_alarm:
        signal.signal(signal.SIGALRM, _on_alarm)
    rows = []
    t0 = time.time()
    for label, eco, cat, pkg, loader in source:
        t = time.time()
        if use_alarm:
            signal.alarm(SAMPLE_TIMEOUT)
        try:
            repo = loader()
            rep = scan(repo, online=False)
            if use_alarm:
                signal.alarm(0)
        except BaseException as e:  # a crash or a timeout is a result too
            if use_alarm:
                signal.alarm(0)
            if isinstance(e, KeyboardInterrupt):
                raise
            err = "timeout" if isinstance(e, _Timeout) else str(e)[:200]
            rows.append({"label": label, "eco": eco, "cat": cat, "pkg": pkg, "verdict": "error", "error": err})
            continue
        row = {"label": label, "eco": eco, "cat": cat, "pkg": pkg, "verdict": rep.verdict,
               "rules": sorted({f.rule for f in rep.findings}), "files": rep.stats["files"],
               "secs": round(time.time() - t, 2)}
        if label == "benign" and rep.findings:
            row["findings"] = [{"sev": f.severity, "rule": f.rule, "path": f.path, "line": f.line,
                                "title": f.title[:160], "evidence": f.evidence[:160]} for f in rep.findings[:10]]
        elif label == "malicious":
            row["paths"] = sorted({f.path for f in rep.findings})[:10]
            # our own rule titles only (they name the weak signs), never sample code
            row["signals"] = sorted({f"{f.rule}: {f.title[:140]}" for f in rep.signals})[:12]
        if with_features:
            row["feat"] = features(repo, rep)
        rows.append(row)
        if len(rows) % 100 == 0:
            print(f"scanned {len(rows)} ({time.time() - t0:.0f}s)", flush=True)
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--corpus")
    ap.add_argument("--fixtures", action="store_true")
    ap.add_argument("--features", action="store_true", help="add a code-free feature report per sample")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    source = samples_from_fixtures() if a.fixtures else samples_from_corpus(a.corpus)
    t0 = time.time()
    rows = scan_samples(source, a.features)
    write_report(rows, a.out, time.time() - t0)


def write_report(rows: list[dict], out: str, elapsed: float, extra: list[str] | None = None, details: bool = True):
    """results.json + summary.md. Only rows labelled malicious/benign count; `extra` lines go after the header."""
    os.makedirs(out, exist_ok=True)
    with open(os.path.join(out, "results.json"), "w") as fh:
        json.dump(rows, fh, indent=1)

    mal = [r for r in rows if r["label"] == "malicious"]
    ben = [r for r in rows if r["label"] == "benign"]
    lines = ["# repocheck evaluation", "",
             f"Scanned {len(rows)} samples in {elapsed:.0f}s "
             f"({len(mal)} malicious, {len(ben)} benign). Static analysis only; offline mode.", ""]
    lines += extra or []
    lines += ["## Malicious samples (recall)", "", "| Bucket | n | Detected (block or review) | Blocked | Errors |",
              "|---|---|---|---|---|"]
    buckets = sorted({(r["eco"], r["cat"]) for r in mal}) + [("all", "")]
    for eco, cat in buckets:
        rs = mal if eco == "all" else [r for r in mal if (r["eco"], r["cat"]) == (eco, cat)]
        det = sum(r["verdict"] in ("block", "review") for r in rs)
        blk = sum(r["verdict"] == "block" for r in rs)
        err = sum(r["verdict"] == "error" for r in rs)
        lines.append(f"| {eco} {cat} | {len(rs)} | {pct(det, len(rs))} | {pct(blk, len(rs))} | {err} |")
    fb = sum(r["verdict"] == "block" for r in ben)
    fr = sum(r["verdict"] == "review" for r in ben)
    lines += ["", "## Benign packages (false alarms)", "",
              f"- Wrongly **blocked**: {pct(fb, len(ben))}",
              f"- Sent to **review**: {pct(fr, len(ben))}",
              f"- Errors: {sum(r['verdict'] == 'error' for r in ben)}", ""]
    tp_block = sum(r["verdict"] == "block" for r in mal)
    if tp_block + fb:
        lines += [f"Precision of a BLOCK verdict on this corpus: {pct(tp_block, tp_block + fb)}. "
                  "Real-world precision depends on how often you scan malicious repos (base rate).", ""]
    lines += ["## Which rules fired", "", "| Rule | malicious samples | benign samples |", "|---|---|---|"]
    cm = Counter(x for r in mal for x in r.get("rules", []))
    cb = Counter(x for r in ben for x in r.get("rules", []))
    for rule in sorted(set(cm) | set(cb), key=lambda k: -(cm[k] + cb[k])):
        lines.append(f"| {rule} | {cm[rule]} | {cb[rule]} |")
    if details:  # names of misses and false alarms (never for a held-out test split)
        missed = [r for r in mal if r["verdict"] == "safe"]
        lines += ["", f"## Missed malicious samples ({len(missed)})", "",
                  "Names only. Inspect them inside the disposable VM, never locally.", ""]
        lines += [f"- {r['eco']}/{r['cat']}/{r['pkg']} ({r.get('files', '?')} files)" for r in missed[:80]]
        alarms = [r for r in ben if r["verdict"] in ("block", "review")]
        lines += ["", f"## Benign false alarms ({len(alarms)})", ""]
        for r in alarms[:60]:
            lines.append(f"- **{r['verdict']}** {r['eco']}/{r['pkg']}")
            for f in r.get("findings", [])[:3]:
                lines.append(f"  - `{f['rule']}` {f['path']}:{f['line']} — {f['title'][:110]}")
        errs = [r for r in rows if r["verdict"] == "error"]
        if errs:
            lines += ["", "## Errors", ""] + [f"- {r['label']} {r['pkg']}: {r['error']}" for r in errs[:30]]
    with open(os.path.join(out, "summary.md"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    print("\n".join(lines[:30]))


if __name__ == "__main__":
    main()
