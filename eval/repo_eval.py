"""Repo-shaped evaluation: real infected GitHub repos (PolinRider campaign) vs ordinary repos of the same kind.

Runs ONLY inside a disposable GitHub-hosted VM. Each repo is cloned with --no-checkout --depth 1 and
read from git's object store in memory (repocheck's own loader): no working tree, no hooks, nothing run.

A listed repo counts as malicious only if its infection is still there at HEAD (many owners have cleaned
up since the list was made):
  - the listed file exists and contains one of the campaign's published marker strings, or
  - the listed file is a .woff2 "font" that is not a real font.
Everything else is reported as "unconfirmed" and left out of the detection rate.

    python eval/repo_eval.py --out results --per-group 50 --seed 1 --clean-set tune
"""

from __future__ import annotations

import argparse
import csv
import io
import os
import posixpath
import random
import re
import sys
import time
import urllib.request

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, ".."))
sys.path.insert(0, HERE)
from repocheck.fetch import load_git  # noqa: E402
from repocheck.scan import scan  # noqa: E402
from features import features  # noqa: E402
from repo_sets import CLEAN_HOLDOUT, CLEAN_TUNE, POLINRIDER_MASTER_CSV, POLINRIDER_REPOS_CSV  # noqa: E402
from run_eval import pct, write_report  # noqa: E402

UA = {"User-Agent": "repocheck-eval/0.1"}
CONFIG_RE = re.compile(r"(^|/)(\.?[\w-]+\.config\.[cm]?[jt]s|\.eslintrc(\.[cm]?js)?|Gruntfile\.js|gulpfile\.js)$", re.I)


def _csv(url: str) -> list[dict]:
    with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=60) as r:
        return list(csv.DictReader(io.StringIO(r.read().decode("utf-8", "replace"))))


def group_of(hit: str, vector: str) -> str | None:
    if hit.lower().endswith((".md", ".txt")):
        return None  # a notice/report file: the repo was already cleaned
    if "font" in vector or hit.lower().endswith(".woff2"):
        return "fake_font"
    if CONFIG_RE.search(hit):
        return "config"
    return "app_code"  # server/app/auth/index files started by npm run dev / start


def select(per_group: int, seed: int) -> tuple[list[dict], list[str]]:
    rows = _csv(POLINRIDER_REPOS_CSV)
    markers = set()
    for m in _csv(POLINRIDER_MASTER_CSV):
        for s in (m.get("marker_family") or "").split(","):
            s = s.strip()
            if len(s) >= 6 and not s.endswith((".bat", "-bat")):  # file names, not content markers
                markers.add(s)
    by_group: dict[str, list[dict]] = {}
    seen = set()
    for r in rows:
        url, hit = (r.get("GitHub URL") or "").strip(), (r.get("Hit Path") or "").strip()
        g = group_of(hit, (r.get("Injection Vector") or "").lower())
        if not url or not hit or not g or url.lower() in seen:
            continue
        seen.add(url.lower())
        by_group.setdefault(g, []).append({"url": url, "repo": r["Repository"], "hit": hit, "group": g})
    rng = random.Random(seed)
    chosen = []
    for g in sorted(by_group):
        items = sorted(by_group[g], key=lambda x: x["url"].lower())
        rng.shuffle(items)
        chosen += items[:per_group]
        print(f"{g}: {len(items)} listed, picked {min(per_group, len(items))}", flush=True)
    return chosen, sorted(markers)


def confirm(repo, hit: str, group: str, markers: list[str]) -> str:
    f = repo.files.get(hit)
    if f is None:
        return "file_gone"
    if f.data is None:
        return "too_large"
    if group == "fake_font":
        return "confirmed" if not f.data.startswith(b"wOF2") else "real_font"
    return "confirmed" if any(m in f.text for m in markers) else "no_marker"


def scan_row(label, eco, cat, name, repo, a, hit=None):
    t = time.time()
    rep = scan(repo, online=False)
    row = {"label": label, "eco": eco, "cat": cat, "pkg": name, "verdict": rep.verdict,
           "rules": sorted({f.rule for f in rep.findings}), "files": rep.stats["files"], "secs": round(time.time() - t, 2)}
    if label == "benign" and rep.findings:
        row["findings"] = [{"sev": f.severity, "rule": f.rule, "path": f.path, "line": f.line,
                            "title": f.title[:160], "evidence": f.evidence[:160]} for f in rep.findings[:10]]
    elif label != "benign":
        row["paths"] = sorted({f.path for f in rep.findings})[:10]
        row["signals"] = sorted({f"{f.rule}: {f.title[:140]}" for f in rep.signals})[:12]
        row["hit"] = hit
        row["hit_flagged"] = any(f.path == hit for f in rep.findings)
        row["hit_ctx"] = sorted((rep.auto_run.get(hit) or {}).keys())
    if a.features:
        row["feat"] = features(repo, rep)
    return row


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--per-group", type=int, default=50, help="infected repos per group (config / app_code / fake_font)")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--clean-set", choices=["tune", "holdout"], default="tune")
    ap.add_argument("--clean-limit", type=int, default=10_000)
    ap.add_argument("--features", action="store_true")
    ap.add_argument("--list-only", action="store_true")
    a = ap.parse_args()
    chosen, markers = select(a.per_group, a.seed)
    clean = (CLEAN_TUNE if a.clean_set == "tune" else CLEAN_HOLDOUT)[:a.clean_limit]
    if a.list_only:
        print(f"{len(chosen)} infected repos selected, {len(markers)} markers, {len(clean)} clean repos ({a.clean_set})")
        return
    # Hard stop: infected repos are only ever read inside a disposable CI runner, never on a PC.
    if os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted":
        sys.exit("refusing to fetch infected repos: this only runs inside a GitHub-hosted Actions VM")

    rows, t0 = [], time.time()
    for item in chosen:
        try:
            repo = load_git(item["url"])
        except Exception as e:
            rows.append({"label": "unconfirmed", "eco": "repo", "cat": item["group"], "pkg": item["repo"],
                         "verdict": "unavailable", "status": "unavailable", "error": str(e)[:120]})
            continue
        status = confirm(repo, item["hit"], item["group"], markers)
        label = "malicious" if status == "confirmed" else "unconfirmed"
        try:
            row = scan_row(label, "repo", item["group"], item["repo"], repo, a, item["hit"])
        except Exception as e:
            row = {"label": label, "eco": "repo", "cat": item["group"], "pkg": item["repo"], "verdict": "error",
                   "error": str(e)[:200]}
        row["status"] = status
        rows.append(row)
        if len(rows) % 25 == 0:
            print(f"infected: {len(rows)} done ({time.time() - t0:.0f}s)", flush=True)
    for name in clean:
        try:
            repo = load_git(f"https://github.com/{name}")
            rows.append(scan_row("benign", "repo", "clean", name, repo, a))
        except Exception as e:
            print(f"skip clean {name}: {str(e)[:100]}", flush=True)
        if len(rows) % 50 == 0:
            print(f"total: {len(rows)} done ({time.time() - t0:.0f}s)", flush=True)

    from collections import Counter
    extra = ["## Infected repo confirmation", "",
             f"Listed infected repos sampled: {len(chosen)}. Only *confirmed* ones (infection still present at HEAD) "
             f"count as malicious below. Clean set: {a.clean_set} ({len(clean)} listed).", "",
             "| Group | confirmed | no marker at HEAD | file gone | unavailable | other |", "|---|---|---|---|---|---|"]
    for g in sorted({r["cat"] for r in rows if r["label"] != "benign"}):
        c = Counter(r.get("status") for r in rows if r["label"] != "benign" and r["cat"] == g)
        other = sum(v for k, v in c.items() if k not in ("confirmed", "no_marker", "file_gone", "unavailable"))
        extra.append(f"| {g} | {c['confirmed']} | {c['no_marker']} | {c['file_gone']} | {c['unavailable']} | {other} |")
    mal = [r for r in rows if r["label"] == "malicious"]
    if mal:
        hit = sum(bool(r.get("hit_flagged")) for r in mal)
        ctx = Counter(",".join(r.get("hit_ctx") or ["none"]) for r in mal)
        extra += ["", f"Infected file itself flagged: {pct(hit, len(mal))}. "
                      f"How the scanner sees the infected file: {dict(ctx)}", ""]
    write_report(rows, a.out, time.time() - t0, extra)


if __name__ == "__main__":
    main()
