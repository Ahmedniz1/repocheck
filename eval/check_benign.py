"""Re-scan legitimate packages entirely in memory (download -> RAM -> scan; nothing written to disk).

    python eval/check_benign.py --from-results ../eval_results/seed1/results.json   # the ones that got flagged
    python eval/check_benign.py npm:next pypi:keras
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, ".."))
from repocheck.fetch import load_archive_bytes  # noqa: E402
from repocheck.scan import scan  # noqa: E402

sys.path.insert(0, HERE)
from fetch_corpus import _get  # noqa: E402


def url_for(eco: str, name: str) -> str:
    if eco == "npm":
        return _get(f"https://registry.npmjs.org/{name.replace('/', '%2f')}/latest")["dist"]["tarball"]
    meta = _get(f"https://pypi.org/pypi/{name}/json")
    return next((u["url"] for u in meta["urls"] if u["packagetype"] == "sdist"), None) or \
        next(u["url"] for u in meta["urls"] if u["filename"].endswith(".whl"))


def check(item: str):
    eco, name = item.split(":", 1)
    try:
        rep = scan(load_archive_bytes(name, _get(url_for(eco, name), binary=True)), online=False)
        return item, rep.verdict, rep.findings
    except Exception as e:
        return item, "error", str(e)[:120]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("items", nargs="*", help="eco:name, e.g. npm:next")
    ap.add_argument("--from-results")
    a = ap.parse_args()
    items = list(a.items)
    if a.from_results:
        rows = json.load(open(a.from_results))
        items += [f"{r['eco']}:{r['pkg'].replace('_', '/', 1) if r['pkg'].startswith('@') else r['pkg']}"
                  for r in rows if r["label"] == "benign" and r["verdict"] in ("block", "review")]
    counts = {"block": 0, "review": 0, "safe": 0, "error": 0}
    with ThreadPoolExecutor(6) as ex:
        for item, verdict, fs in ex.map(check, items):
            counts[verdict] += 1
            print(f"{verdict.upper():7} {item}")
            if verdict in ("block", "review"):
                for f in fs[:4]:
                    print(f"     {f.severity:6} {f.rule:16} {f.path[-55:]}:{f.line}  | {f.evidence[:90]}")
            elif verdict == "error":
                print("     ", fs)
    print(counts)


if __name__ == "__main__":
    main()
