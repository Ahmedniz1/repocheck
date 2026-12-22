"""Benchmark the scanner on the inert in-memory fixtures.

    python tests/bench.py            # summary table + metrics
    python tests/bench.py -v         # also print findings for every mismatch
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))

from fixtures import KNOWN_GAPS, all_fixtures  # noqa: E402
from repocheck.fetch import Repo, RepoFile  # noqa: E402
from repocheck.scan import scan  # noqa: E402


def to_repo(name, files):
    rf = {}
    for p, c in files.items():
        b = c if isinstance(c, bytes) else c.encode("utf-8")
        rf[p] = RepoFile(p, b, len(b))
    return Repo(name=name, files=rf)


def run(verbose=False):
    rows = []
    for name, expect, files, malicious in all_fixtures():
        rep = scan(to_repo(name, files), online=False)
        rows.append((name, expect, rep.verdict, malicious, rep))
    mism = [r for r in rows if r[1] != r[2]]
    width = max(len(r[0]) for r in rows)
    for name, expect, got, mal, rep in rows:
        mark = "ok " if expect == got else "XX "
        rules = ",".join(sorted({f.rule for f in rep.findings}))[:70]
        print(f"{mark}{name:<{width}}  expect={expect:<6} got={got:<6} {rules}")
    mal = [r for r in rows if r[3]]
    ben = [r for r in rows if not r[3]]
    detected = [r for r in mal if r[2] in ("block", "review")]
    blocked_expected = [r for r in mal if r[1] == "block"]
    blocked = [r for r in blocked_expected if r[2] == "block"]
    false_block = [r for r in ben if r[2] == "block"]
    false_review = [r for r in ben if r[2] == "review" and r[1] == "safe"]
    print()
    print(f"Malicious detected (block or review): {len(detected)}/{len(mal)}")
    print(f"Malicious expected-block that got block: {len(blocked)}/{len(blocked_expected)}")
    print(f"Benign wrongly BLOCKED: {len(false_block)}/{len(ben)}")
    print(f"Benign expected-safe that got REVIEW: {len(false_review)}/{len([r for r in ben if r[1] == 'safe'])}")
    print(f"Exact verdict matches: {len(rows) - len(mism)}/{len(rows)}")
    caught = 0
    print("\nKnown gaps (evasions v1 is expected to miss; not counted above):")
    for name, expect, files in KNOWN_GAPS:
        got = scan(to_repo(name, files), online=False).verdict
        caught += got != "safe"
        print(f"   {name:<45} got={got}")
    print(f"   caught {caught}/{len(KNOWN_GAPS)}")
    if verbose:
        for name, expect, got, mal, rep in mism:
            print(f"\n--- {name}: expected {expect}, got {got}")
            for f in rep.findings + rep.signals:
                print(f"   {f.severity:6} {f.rule:18} {f.path}:{f.line}  {f.title[:100]}")
    return len(mism)


if __name__ == "__main__":
    sys.exit(1 if run("-v" in sys.argv) else 0)
