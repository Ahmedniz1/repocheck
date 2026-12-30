"""The whole PolinRider list, looking back through git history for the infected version.

Many owners have cleaned their repos since the list was published, so checking only HEAD (repo_eval.py)
leaves few usable samples. Here every listed repo is searched on all branches: for each version of the
listed file, newest first, the file is checked against the campaign's published markers. The first
infected version found is the sample, and the whole repo is scanned as it was at that commit.

Runs ONLY inside disposable GitHub-hosted VMs, split into shards. Nothing is checked out or run.
The report holds verdicts, rule ids, file paths and hashes, never repo code.

The published markers do not cover every variant (seen in a 120-repo trial: repocheck blocked 40 of 57 repos
without a marker). So a second, weaker kind of evidence is reported apart as "probable": a version of the listed
file with a line of 1,000+ characters, which a hand-written config or server file does not have. It says nothing
about how the code looks, so misses on unknown variants show up here.

Every infected repo is scanned twice: as found, and "despaced" (long runs of spaces inside a line reduced to one
space, in memory), because hiding code behind spaces is a trick an attacker can drop at no cost.

Rule changes are tuned on one half of the payload shapes (dev) only. For the other half (test) the report keeps
totals, never names or details. A shape is never on both sides.

Many repos carry the same payload, so the report also counts distinct payloads. Repos that were in the
sample used while writing the rules (repo_eval.py, seed 1) are reported apart from the unseen ones.

    python eval/history_eval.py --shard 0 --shards 12 --out results
    python eval/history_eval.py --merge shards --out final
"""

from __future__ import annotations

import argparse
import contextlib
import glob
import hashlib
import io
import json
import multiprocessing
import os
import posixpath
import re
import shutil
import sys
import tempfile
import time
import urllib.request
from collections import Counter, defaultdict
from types import SimpleNamespace

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
sys.path.insert(0, HERE)
from repocheck.data import FRAMEWORK_CONFIG_RE  # noqa: E402
from repocheck.fetch import Repo, RepoFile, _git, load_git, read_tree  # noqa: E402
from repo_eval import UA, scan_row, select  # noqa: E402
from repo_sets import CLEAN_HOLDOUT, CLEAN_TUNE  # noqa: E402
from run_eval import pct, write_report  # noqa: E402

README_URL = "https://raw.githubusercontent.com/OpenSourceMalware/PolinRider/main/README.md"
TUNED_PER_GROUP, TUNED_SEED = 50, 1   # the repo_eval.py sample that was looked at while writing rules
MAX_VERSIONS = 40                     # versions of the listed file to check per repo
MAX_COMMITS = 500                     # history depth per branch
LONG_LINE = 1000                      # "probable" evidence; fixed before the full run, not tuned on it
REPO_TIMEOUT = 420                    # seconds per repo
REAL_FONT = (b"wOF2", b"wOFF", b"OTTO", b"\x00\x01\x00\x00", b"true")
SCAN_OPTS = SimpleNamespace(features=False)


def published_markers() -> list[str]:
    """Markers for both known variants, read from the campaign write-up at run time (never stored here)."""
    with urllib.request.urlopen(urllib.request.Request(README_URL, headers=UA), timeout=60) as r:
        return markers_from(r.read().decode("utf-8", "replace"))


def markers_from(text: str) -> list[str]:
    out = set()
    for line in text.splitlines():
        if re.search(r"injection marker|signature marker", line, re.I):
            for tok in re.findall(r"`([^`]*)`", line):
                out.update(re.findall(r"\w+\['[^']{1,3}'\]", tok))
                out.update(m for m in re.findall(r"[\w$%=-]+", tok) if "%" in m and len(m) >= 8)
    return sorted(out)


def infected(data: bytes, group: str, markers: list[bytes]) -> bool:
    if group == "fake_font":
        # a git-lfs pointer or an empty file is not a font either, but it is not an implant
        return (len(data) > 200 and not data.startswith(REAL_FONT) and not data.startswith(b"version https://git-lfs"))
    return any(m in data for m in markers)


def payload_ids(data: bytes) -> tuple[str, str]:
    """(exact, shape) hashes of the injected code: the longest line, without the padding that hides it.
    `shape` ignores string contents, numbers and names, so re-obfuscated copies of one loader fall together."""
    line = max(data.decode("utf-8", "replace").splitlines() or [""], key=len)
    line = re.split(r"\s{20,}", line)[-1].strip()
    shape = re.sub(r"'(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\"", "S", line)
    shape = re.sub(r"\b\d[\w.]*", "0", shape)
    shape = re.sub(r"[A-Za-z_$][\w$]*", "a", shape)
    return tuple(hashlib.sha256(s.encode()).hexdigest()[:16] for s in (line, shape))


SPACES = re.compile(rb"(?<=\S)[ \t]{20,}(?=\S)")


def despace(repo: Repo) -> Repo | None:
    """The same repo with long runs of spaces inside lines reduced to one; None if there are none."""
    files, changed = {}, False
    for path, f in repo.files.items():
        if f.data and b"\0" not in f.data[:4096]:
            data = SPACES.sub(b" ", f.data)
            if data != f.data:
                f, changed = RepoFile(path, data, len(data)), True
        files[path] = f
    return Repo(repo.name, files, repo.notes, repo.symlinks, repo.submodules, repo.bulky_dirs) if changed else None


def profile(data: bytes) -> dict:
    """Code-free shape of the longest line: counts and ratios only."""
    text = data.decode("utf-8", "replace")
    line = re.split(r"\s{20,}", max(text.splitlines() or [""], key=len))[-1].strip()
    n = max(len(line), 1)
    words = re.findall(r"[A-Za-z_$][\w$]*", line)
    api = ("Function", "constructor", "eval", "require", "charAt", "fromCharCode", "split", "join", "atob", "Buffer",
           "global", "globalThis", "process", "http", "import", "data:", "svg")
    return {"line": len(line), "rest": len(text) - len(line), "alnum": round(sum(c.isalnum() for c in line) / n, 2),
            "space": round(line.count(" ") / n, 3), "semi": line.count(";"), "eq": line.count("="),
            "longest_string": max(map(len, re.findall(r"'[^']*'|\"[^\"]*\"|`[^`]*`", line)), default=0),
            "words": len(words), "word_len": round(sum(map(len, words)) / max(len(words), 1), 1),
            "short_words": round(sum(len(w) <= 3 for w in words) / max(len(words), 1), 2),
            "api": {a: line.count(a) for a in api if a in line}}


def half_of(shape: str) -> str:
    return "dev" if int(hashlib.sha256(("half:" + shape).encode()).hexdigest(), 16) % 2 else "test"


def find_version(gitdir: str, hit: str, group: str, markers: list[bytes]) -> tuple[str | None, bytes, int, str]:
    """(commit, file content, versions checked, evidence) of the newest infected version of `hit` on any branch.
    evidence: "confirmed" (marker or fake font), else "probable" (very long line), else ""."""
    log = _git(["log", "--all", "--date-order", "--format=%x01%H", "--raw", "--no-abbrev", "--no-renames", "-m", "-z",
                "--", hit], cwd=gitdir)
    seen, commit, probable = set(), None, None
    for part in log.replace(b"\n", b"\0").split(b"\0"):
        if b"\x01" in part:
            commit = part.split(b"\x01")[-1][:64].decode().strip()
        elif part.startswith(b":"):
            fields = part.split()
            blob = fields[3].decode()
            if set(blob) == {"0"} or blob in seen:  # deleted, or a version already checked
                continue
            seen.add(blob)
            data = _git(["cat-file", "blob", blob], cwd=gitdir)
            if infected(data, group, markers):
                return commit, data, len(seen), "confirmed"
            if probable is None and group != "fake_font" and max(map(len, data.splitlines()), default=0) >= LONG_LINE:
                probable = (commit, data)
            if len(seen) >= MAX_VERSIONS:
                break
    return (*probable, len(seen), "probable") if probable else (None, b"", len(seen), "")


def _status_of(error: str) -> str:
    low = error.lower()
    return "unavailable" if ("not found" in low or "could not read username" in low or "access" in low
                             or "disabled" in low) else "fetch_error"


def check_repo(item: dict, markers: list[str]) -> dict:
    base = {"label": "unconfirmed", "eco": "repo", "cat": item["group"], "pkg": item["repo"], "tuned": item["tuned"],
            "owner": item["repo"].split("/")[0].lower(), "hit": item["hit"], "verdict": "n/a"}
    tmp = tempfile.mkdtemp(prefix="hist-")
    one = tempfile.mkdtemp(prefix="one-")
    try:
        for attempt in (1, 2):
            try:
                # commits and folder listings only; file contents are fetched one version at a time
                _git(["clone", "--bare", "--quiet", "--filter=blob:none", "--no-single-branch", "--no-tags",
                      "--depth", str(MAX_COMMITS), item["url"], tmp])
                break
            except RuntimeError as e:
                status = _status_of(str(e))
                if status == "unavailable" or attempt == 2:
                    return {**base, "status": status, "error": str(e)[-160:]}
                shutil.rmtree(tmp, ignore_errors=True)
                os.makedirs(tmp)
                time.sleep(5)
        try:
            head = _git(["rev-parse", "HEAD"], cwd=tmp).decode().strip()
        except RuntimeError:
            return {**base, "status": "empty_repo"}
        commit, data, checked, evidence = find_version(tmp, item["hit"], item["group"], [m.encode() for m in markers])
        row = {"versions": checked}
        if commit:
            exact, shape = payload_ids(data)
            row |= {"status": evidence, "longest": max(map(len, data.splitlines()), default=0), "at_head": commit == head or _same_file(tmp, commit, head, item["hit"]),
                    "commit": commit, "payload": exact, "shape": shape}
        else:
            row |= {"status": "no_trace" if checked else "file_never_seen"}
        # Scan the infected commit. If none was found, scan HEAD: a block there hints at a marker we do not know.
        label = {"confirmed": "malicious", "probable": "probable"}.get(evidence, "unconfirmed")
        _git(["init", "--bare", "--quiet", one])
        _git(["fetch", "--quiet", "--depth", "1", item["url"], commit or head], cwd=one)
        try:
            repo = read_tree(one, "FETCH_HEAD", item["repo"].split("/")[-1])
            scanned = scan_row(label, "repo", item["group"], item["repo"], repo, SCAN_OPTS, item["hit"])
            if commit:
                bare = despace(repo)
                again = scan_row(label, "repo", item["group"], item["repo"], bare, SCAN_OPTS, item["hit"]) if bare else scanned
                scanned["despaced"] = {k: again.get(k) for k in ("verdict", "rules", "hit_flagged", "signals", "hit_ctx")}
                scanned["profile"] = profile(data)
        except Exception as e:  # a crash or timeout on an infected repo counts as not detected
            scanned = {"label": label, "verdict": "error", "error": f"scan: {type(e).__name__} {_where(e)}"}
        out = {**base, **scanned, **row}
        if commit:
            out["half"] = half_of(out["shape"])
        return out if out.get("half") != "test" else _totals_only(out)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
        shutil.rmtree(one, ignore_errors=True)


def _totals_only(row: dict) -> dict:
    """Test half: only what the totals need. No names, rules or paths, so it cannot steer rule changes."""
    keep = ("label", "eco", "cat", "tuned", "verdict", "status", "at_head", "payload", "shape", "half", "secs", "hit_flagged")
    return {**{k: row.get(k) for k in keep}, "pkg": "(test half)", "owner": hashlib.sha256(row["owner"].encode()).hexdigest()[:12],
            "despaced": {"verdict": (row.get("despaced") or {}).get("verdict", "error")}}


def _same_file(gitdir: str, a: str, b: str, path: str) -> bool:
    try:
        return _git(["rev-parse", f"{a}:{path}"], cwd=gitdir) == _git(["rev-parse", f"{b}:{path}"], cwd=gitdir)
    except RuntimeError:
        return False


def _where(e: Exception) -> str:
    """Which of our functions was running, and on how big a file (no names, no content)."""
    tb, out = e.__traceback__, ""
    while tb:
        fr = tb.tb_frame
        if os.sep + "repocheck" + os.sep in fr.f_code.co_filename and not fr.f_code.co_filename.endswith("_eval.py"):
            text = fr.f_locals.get("text")
            out = f"{fr.f_code.co_name}:{tb.tb_lineno}" + (f" on {len(text)} chars" if isinstance(text, str) else "")
        tb = tb.tb_next
    return out or str(e)[:100]


def check_clean(name: str, which: str, markers: list[str]) -> dict:
    """An ordinary repo. If it carries a published marker, or a fake font next to a folder-open task, it is not
    ordinary after all: it is reported apart instead of as a false alarm."""
    repo = load_git(f"https://github.com/{name}")
    row = scan_row("benign", "repo", which, name, repo, SCAN_OPTS)
    if row["verdict"] == "block":
        marks = [m.encode() for m in markers]
        flagged = {f["path"] for f in row["findings"] if f["sev"] == "block"}
        hits = sorted(p for p, f in repo.files.items() if f.data and any(m in f.data for m in marks))
        fonts = sorted(p for p in flagged if p.lower().endswith((".woff2", ".woff", ".ttf", ".otf"))
                       and infected(repo.files[p].data or b"", "fake_font", []))
        if hits or (fonts and ".vscode/tasks.json" in repo.files):
            row |= {"label": "infected_unlisted", "marker_files": hits[:5], "fake_fonts": fonts[:5],
                    "task_runs_font": any(posixpath.basename(p).encode() in (repo.files[".vscode/tasks.json"].data or b"")
                                          for p in fonts) if ".vscode/tasks.json" in repo.files else False}
    row["config_lines"] = [{"path": p, **profile(f.data)} for p, f in sorted(repo.files.items())
                           if f.data and FRAMEWORK_CONFIG_RE.search(p)
                           and max(map(len, f.data.splitlines()), default=0) >= 500][:5]
    return row


def _job(job: tuple) -> dict:
    """One repo in a worker process, with a time limit. A crash or timeout is a result, not a stop."""
    import signal
    kind, payload, markers = job

    def on_alarm(signum, frame):
        raise TimeoutError("timeout")
    if hasattr(signal, "SIGALRM"):
        signal.signal(signal.SIGALRM, on_alarm)
        signal.alarm(REPO_TIMEOUT)
    try:
        return check_repo(payload, markers) if kind == "mal" else check_clean(payload, kind, markers)
    except Exception as e:
        if kind != "mal":
            return {"label": "skipped", "eco": "repo", "cat": kind, "pkg": payload, "verdict": "n/a",
                    "status": "unavailable", "error": str(e)[-160:]}
        return {"label": "unconfirmed", "eco": "repo", "cat": payload["group"], "pkg": payload["repo"],
                "tuned": payload["tuned"], "verdict": "error", "status": "fetch_error", "error": str(e)[-160:]}
    finally:
        if hasattr(signal, "SIGALRM"):
            signal.alarm(0)


def plan() -> tuple[list[dict], list[str]]:
    with contextlib.redirect_stdout(io.StringIO()):
        tuned = {i["url"].lower() for i in select(TUNED_PER_GROUP, TUNED_SEED)[0]}
    items, markers = select(10 ** 9, TUNED_SEED)
    for i in items:
        i["tuned"] = i["url"].lower() in tuned
    return items, sorted(set(markers) | set(published_markers()))


def _cells(rows: list[dict]) -> str:
    det = sum(r["verdict"] in ("block", "review") for r in rows)
    blk = sum(r["verdict"] == "block" for r in rows)
    return f"{len(rows)} | {pct(det, len(rows))} | {pct(blk, len(rows))}"


def summarise(rows: list[dict]) -> list[str]:
    listed = [r for r in rows if r["label"] in ("malicious", "probable", "unconfirmed")]
    mal = [r for r in rows if r["label"] == "malicious"]
    out = ["## Where the samples came from", "",
           f"{len(listed)} listed repos; {len(mal)} had an infected version that could be confirmed "
           f"({sum(bool(r.get('at_head')) for r in mal)} still infected at HEAD), from "
           f"{len({r.get('owner') for r in mal})} owners.", "", "| Status | " , "|---|"]
    groups = sorted({r["cat"] for r in listed})
    out[-2] += " | ".join(groups) + " |"
    out[-1] += "---|" * len(groups)
    for st, _ in Counter(r.get("status") for r in listed).most_common():
        out.append(f"| {st} | " + " | ".join(str(sum(r.get("status") == st and r["cat"] == g for r in listed))
                                               for g in groups) + " |")
    out += ["", "## Detection", "", "| Repos | n | Detected (block or review) | Blocked |", "|---|---|---|---|",
            f"| **Not seen while writing rules** | {_cells([r for r in mal if not r['tuned']])} |",
            f"| Seen while writing rules | {_cells([r for r in mal if r['tuned']])} |",
            f"| Probable (no known marker), unseen | "
            f"{_cells([r for r in listed if r['label'] == 'probable' and not r['tuned']])} |"]
    # Distinct payloads: a payload counts as caught only if every repo carrying it was caught.
    for key, title in (("payload", "Distinct payloads (exact)"), ("shape", "Distinct payload shapes")):
        by = defaultdict(list)
        for r in mal:
            if not r["tuned"]:
                by[r.get(key)].append(r["verdict"])
        worst = [{"verdict": "block" if all(v == "block" for v in vs) else
                  "review" if all(v in ("block", "review") for v in vs) else "safe"} for vs in by.values()]
        out.append(f"| {title}, unseen repos, all copies caught | {_cells(worst)} |")
        if by:
            out.append(f"| (largest group: {max(map(len, by.values()))} repos) | | | |")
    out += ["", "## With the hiding spaces removed", "",
            "| Unseen infected repos (confirmed + probable) | n | Detected | Blocked |", "|---|---|---|---|"]
    found = [r for r in listed if r["label"] != "unconfirmed" and not r["tuned"]]
    for half in ("dev", "test"):
        rs = [r for r in found if r.get("half") == half]
        out.append(f"| {half} half, as found | {_cells(rs)} |")
        out.append(f"| {half} half, spaces removed | "
                   f"{_cells([{'verdict': (r.get('despaced') or {}).get('verdict', 'error')} for r in rs])} |")
        by = defaultdict(list)
        for r in rs:
            by[r["shape"]].append((r.get("despaced") or {}).get("verdict", "error"))
        out.append(f"| {half} half, spaces removed, distinct shapes with every copy blocked | {len(by)} | | "
                   f"{pct(sum(all(v == 'block' for v in vs) for vs in by.values()), len(by))} |")
    out += ["", "## Ordinary repos", "", "| Set | n | Warned (block or review) | Blocked |", "|---|---|---|---|"]
    for which in ("clean_holdout", "clean_tune"):
        out.append(f"| {which} | {_cells([r for r in rows if r['label'] == 'benign' and r['cat'] == which])} |")
    unlisted = sum(r["label"] == "infected_unlisted" for r in rows)
    out += ["", f"Repos in the ordinary sets that turned out to be infected (not counted as false alarms): {unlisted}"]
    out.append("")
    flagged = sum(bool(r.get("hit_flagged")) for r in mal)
    other = [r for r in listed if r.get("status") == "no_trace"]
    out += ["", f"Infected file itself flagged: {pct(flagged, len(mal))}.", "",
            f"No trace found in history: {len(other)} repos, not counted above. repocheck blocks "
            f"{sum(r['verdict'] == 'block' for r in other)} of them at HEAD.", ""]
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--shard", type=int, default=0)
    ap.add_argument("--shards", type=int, default=1)
    ap.add_argument("--workers", type=int, default=3)
    ap.add_argument("--limit", type=int, default=0, help="only the first N listed repos (trial run)")
    ap.add_argument("--list-only", action="store_true")
    ap.add_argument("--merge", help="folder with the shards' results.json files")
    a = ap.parse_args()
    if a.merge:
        rows = []
        for p in sorted(glob.glob(os.path.join(a.merge, "**", "results.json"), recursive=True)):
            with open(p, encoding="utf-8") as fh:
                rows += json.load(fh)
        write_report(rows, a.out, sum(r.get("secs", 0) for r in rows), summarise(rows))
        return
    items, markers = plan()
    if a.limit:
        items = sorted(items, key=lambda i: hashlib.sha256(i["url"].encode()).hexdigest())[:a.limit]
    clean = [("clean_holdout", n, markers) for n in CLEAN_HOLDOUT[:a.limit or None]]
    clean += [("clean_tune", n, markers) for n in CLEAN_TUNE[:a.limit or None]]
    if a.list_only:
        print(f"{len(items)} infected repos ({sum(i['tuned'] for i in items)} seen before), {len(markers)} markers, "
              f"{len(clean)} clean repos")
        return
    # Hard stop: infected repos are only ever read inside a disposable CI runner, never on a PC.
    if os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted":
        sys.exit("refusing to fetch infected repos: this only runs inside a GitHub-hosted Actions VM")
    jobs = [("mal", i, markers) for i in items[a.shard::a.shards]] + clean[a.shard::a.shards]
    rows, t0 = [], time.time()
    with multiprocessing.Pool(a.workers, maxtasksperchild=50) as pool:
        for row in pool.imap_unordered(_job, jobs):
            rows.append(row)
            if len(rows) % 25 == 0:
                print(f"{len(rows)}/{len(jobs)} done ({time.time() - t0:.0f}s)", flush=True)
    os.makedirs(a.out, exist_ok=True)
    with open(os.path.join(a.out, "results.json"), "w", encoding="utf-8") as fh:
        json.dump(rows, fh, indent=1)
    print(dict(Counter(r.get("status") or r["label"] for r in rows)), f"{time.time() - t0:.0f}s")


if __name__ == "__main__":
    main()
