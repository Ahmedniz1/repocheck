"""Command line: python -m repocheck <path-or-git-url> [--offline] [--json] [--verbose]"""

from __future__ import annotations

import argparse
import json
import os
import sys
from dataclasses import asdict

from . import __version__
from .fetch import load
from .scan import Report, scan

EXIT = {"safe": 0, "review": 1, "block": 2}
HEADLINE = {
    "block": "DON'T RUN  -  high-confidence malicious pattern(s) found",
    "review": "REVIEW FIRST  -  check the items below before running anything",
    "safe": "NO KNOWN RED FLAGS  -  nothing matched (this is not a guarantee)",
}
ICON = {"block": "[BLOCK] ", "review": "[REVIEW]", "signal": "[info]  "}
COLOR = {"block": "\033[1;31m", "review": "\033[1;33m", "safe": "\033[1;32m", "signal": "\033[2m", "end": "\033[0m"}


def _c(s: str, k: str, on: bool) -> str:
    return f"{COLOR[k]}{s}{COLOR['end']}" if on else s


def render(r: Report, verbose: bool, color: bool) -> str:
    out = []
    out.append(_c(f"\n{HEADLINE[r.verdict]}", r.verdict, color))
    out.append(f"Target: {r.target}   files: {r.stats['files']}   scanned: {r.stats['scanned']}   "
               f"dependencies: {r.stats['dependencies']}\n")
    items = r.findings + (r.signals if verbose else [])
    for f in items:
        out.append(_c(f"{ICON[f.severity]} {f.title}", f.severity, color))
        out.append(f"          {f.path}" + (f":{f.line}" if f.line > 1 else "") + f"   [{f.rule}]")
        if f.evidence:
            out.append(f"          > {f.evidence}")
        for n in f.notes:
            out.append(f"          - {n}")
        out.append("")
    if r.auto_run:
        out.append("What runs without you asking (auto) or when you start/build/test (run):")
        rows = sorted(r.auto_run.items(), key=lambda kv: ("auto" not in kv[1], kv[0]))
        for p, ctx in rows[:15]:
            k = "auto" if "auto" in ctx else "run"
            out.append(f"  {k:4}  {p}  <- {ctx[k][0]}")
        if len(rows) > 15:
            out.append(f"  ... and {len(rows) - 15} more (use --json for the full list)")
        out.append("")
    if not verbose and r.signals:
        out.append(f"({len(r.signals)} weak signal(s) hidden; use --verbose to see them)")
    out.append("Not covered: code downloaded at runtime (only the code that fetches it is checked), "
               "committed binaries, and logic that only misbehaves under specific conditions.")
    for n in dict.fromkeys(r.notes):
        out.append(f"Note: {n}")
    return "\n".join(out)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="repocheck", description="Check an untrusted repository before you open or run it. "
                                 "Never executes anything from the repository.")
    ap.add_argument("target", help="local folder or git URL")
    ap.add_argument("--offline", action="store_true", help="skip online dependency lookups (OSV, npm, PyPI)")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    ap.add_argument("-v", "--verbose", action="store_true", help="also show weak signals")
    ap.add_argument("--branch", help="branch or tag to fetch (git URLs only)")
    ap.add_argument("--no-color", action="store_true")
    ap.add_argument("--no-model", action="store_true", help="rules only: skip the review-only second-opinion model")
    ap.add_argument("--version", action="version", version=f"repocheck {__version__}")
    a = ap.parse_args(argv)
    try:
        repo = load(a.target, a.branch)
    except Exception as e:
        print(f"repocheck: could not load {a.target}: {e}", file=sys.stderr)
        return 3
    report = scan(repo, online=not a.offline, target=a.target, use_model=not a.no_model)
    if a.json:
        print(json.dumps(asdict(report), indent=2))
    else:
        color = not a.no_color and sys.stdout.isatty() and os.environ.get("NO_COLOR") is None
        if os.name == "nt" and color:
            os.system("")  # enable ANSI colours in Windows consoles
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
        print(render(report, a.verbose, color))
    return EXIT[report.verdict]


if __name__ == "__main__":
    sys.exit(main())
