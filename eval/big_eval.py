"""Broad benchmark ("bench v1"): thousands of malicious packages from two independent sources, scanned in
parallel shards of disposable GitHub-hosted VMs. Static analysis only; nothing is executed.

Malicious
  - Datadog malicious-software-packages-dataset, one version per package:
      npm malicious_intent: NPM_INTENT_SAMPLE drawn at random (the bucket has ~12,800)
      npm compromised_lib, pypi malicious_intent, pypi compromised_lib: all of them
  - pypi_malregistry (ASE 2023 dataset, ~10,800 packages): MALREG_SAMPLE drawn at random among packages
    that Datadog does not have, so this bucket is independent of the first source
Legitimate
  - popular + holdout 1 (both tuned on) and the small-package tuning half: dev
  - holdout 2 and the small-package holdout half (never tuned on): test

Split. Malicious samples examined during earlier tuning (eval/seen.py) are always dev. All others are split
by a hash of their name: 70% dev, 30% test. Rules may be tuned on dev only. The test split is reported as
aggregate numbers only: no names, no miss lists, so it cannot leak into tuning.

    python eval/big_eval.py --shard 0 --shards 12 --out shard0      # inside a VM
    python eval/big_eval.py --merge shards_dir --out final          # combine shard results
    python eval/big_eval.py --plan                                  # print the selection sizes, fetch nothing
"""

from __future__ import annotations

import argparse
import glob
import hashlib
import io
import json
import os
import random
import re
import sys
import tarfile
import time
import zipfile

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, ".."))
sys.path.insert(0, HERE)
from fetch_corpus import BENIGN_SETS, BUCKETS, DATASET, _get, fetch_malicious, git  # noqa: E402
from run_eval import samples_from_corpus, scan_samples, write_report  # noqa: E402
from seen import SEEN  # noqa: E402
try:
    from small_sets import SMALL_HOLDOUT_NPM, SMALL_HOLDOUT_PYPI, SMALL_TUNE_NPM, SMALL_TUNE_PYPI  # noqa: E402
except ImportError:  # until the small-package lists exist
    SMALL_HOLDOUT_NPM = SMALL_HOLDOUT_PYPI = SMALL_TUNE_NPM = SMALL_TUNE_PYPI = []

BENCH_SEED = 2026
NPM_INTENT_SAMPLE = 2000
MALREG_SAMPLE = 1500
MALREG = "https://github.com/lxyeternal/pypi_malregistry"
TEST_SHARE = 0.30


def norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def split_of(key: str) -> str:
    if key in SEEN:
        return "dev"
    h = int(hashlib.sha256(key.encode()).hexdigest()[:8], 16) / 0xFFFFFFFF
    return "test" if h < TEST_SHARE else "dev"


def plan(work: str) -> list[dict]:
    """Deterministic list of every sample in the benchmark (names and source paths only)."""
    rng = random.Random(BENCH_SEED)
    items: list[dict] = []
    dd = os.path.join(work, "dataset")
    if not os.path.isdir(dd):
        git("clone", "--filter=blob:none", "--no-checkout", "--depth", "1", "--sparse", DATASET, dd)
    dd_pypi = set()
    for bucket in BUCKETS:
        names = [p for p in git("ls-tree", "-r", "--name-only", "HEAD", bucket, cwd=dd).splitlines() if p.endswith(".zip")]
        by_pkg: dict[str, list[str]] = {}
        for p in names:
            by_pkg.setdefault(p.split("/")[3], []).append(p)
        pkgs = sorted(by_pkg)
        _, eco, cat = bucket.split("/")
        if eco == "pypi":
            dd_pypi |= {norm(k) for k in pkgs}
        if bucket.endswith("npm/malicious_intent"):
            rng.shuffle(pkgs)
            pkgs = sorted(pkgs[:NPM_INTENT_SAMPLE])
        for k in pkgs:
            key = f"{eco}/{cat}/{k}"
            items.append({"label": "malicious", "src": "datadog", "eco": eco, "cat": cat, "name": k,
                          "path": sorted(by_pkg[k])[-1], "split": split_of(key)})
        print(f"datadog {bucket}: {len(by_pkg)} packages, using {len(pkgs)}", flush=True)
    mr = os.path.join(work, "malregistry")
    if not os.path.isdir(mr):
        git("clone", "--filter=blob:none", "--no-checkout", "--depth", "1", "--sparse", MALREG, mr)
    by_pkg = {}
    for p in git("ls-tree", "-r", "--name-only", "HEAD", cwd=mr).splitlines():
        parts = p.split("/")
        if len(parts) == 3 and p.endswith((".tar.gz", ".zip", ".whl", ".tgz")):
            by_pkg.setdefault(parts[0], []).append(p)
    fresh = sorted(k for k in by_pkg if norm(k) not in dd_pypi)
    rng.shuffle(fresh)
    for k in sorted(fresh[:MALREG_SAMPLE]):
        key = f"pypi/malregistry/{k}"
        items.append({"label": "malicious", "src": "malregistry", "eco": "pypi", "cat": "malregistry", "name": k,
                      "path": sorted(by_pkg[k])[-1], "split": split_of(key)})
    print(f"malregistry: {len(by_pkg)} packages, {len(fresh)} not in Datadog, using {min(MALREG_SAMPLE, len(fresh))}", flush=True)
    benign = [("popular", BENIGN_SETS["popular"], "dev"), ("holdout1", BENIGN_SETS["holdout"], "dev"),
              ("holdout2", BENIGN_SETS["holdout2"], "test"),
              ("small", (SMALL_TUNE_NPM, SMALL_TUNE_PYPI), "dev"), ("small", (SMALL_HOLDOUT_NPM, SMALL_HOLDOUT_PYPI), "test")]
    seen_b = set()
    for cat, (npm, pypi), split in benign:
        for eco, names in (("npm", npm), ("pypi", pypi)):
            for n in names:
                if (eco, n.lower()) in seen_b:
                    continue
                seen_b.add((eco, n.lower()))
                items.append({"label": "benign", "src": "registry", "eco": eco, "cat": cat, "name": n, "split": split})
    return items


def fetch_shard(work: str, items: list[dict], out: str):
    dd = [i for i in items if i["src"] == "datadog"]
    if dd:
        fetch_malicious(work, [i["path"] for i in dd], out)
    mr = [i for i in items if i["src"] == "malregistry"]
    if mr:
        repo = os.path.join(work, "malregistry")
        git("sparse-checkout", "set", "--no-cone", *[i["path"] for i in mr], cwd=repo)
        git("checkout", cwd=repo)
        n = 0
        for i in mr:
            dest = os.path.join(out, "malicious", f"pypi__malregistry__{i['name']}")
            src = os.path.join(repo, i["path"])
            try:
                if src.endswith((".zip", ".whl")):
                    zipfile.ZipFile(src).extractall(dest)
                else:
                    with tarfile.open(src) as t:
                        t.extractall(dest, filter="data")
                n += 1
            except Exception as e:
                print(f"skip malregistry {i['name']}: {str(e)[:80]}", flush=True)
        print(f"extracted {n}/{len(mr)} malregistry samples", flush=True)
    n = 0
    for i in (x for x in items if x["label"] == "benign"):
        dest = os.path.join(out, "benign", f"{i['eco']}__{i['cat']}__{i['name'].replace('/', '_')}")
        try:
            if i["eco"] == "npm":
                url = _get(f"https://registry.npmjs.org/{i['name'].replace('/', '%2f')}/latest")["dist"]["tarball"]
            else:
                meta = _get(f"https://pypi.org/pypi/{i['name']}/json")
                url = next((u["url"] for u in meta["urls"] if u["packagetype"] == "sdist"), None) or \
                    next((u["url"] for u in meta["urls"] if u["filename"].endswith(".whl")), None)
            data = _get(url, binary=True)
            if url.endswith((".whl", ".zip")):
                zipfile.ZipFile(io.BytesIO(data)).extractall(dest)
            else:
                with tarfile.open(fileobj=io.BytesIO(data)) as t:
                    t.extractall(dest, filter="data")
            n += 1
        except Exception as e:
            print(f"skip benign {i['eco']} {i['name']}: {str(e)[:80]}", flush=True)
    print(f"extracted {n} benign packages", flush=True)


def merge(shard_dir: str, out: str):
    rows = []
    for f in sorted(glob.glob(os.path.join(shard_dir, "**", "results.json"), recursive=True)):
        rows += json.load(open(f))
    secs = sum(r.get("secs", 0) for r in rows)
    for r in rows:  # test rows keep only what aggregate numbers need: no names, paths or findings
        if r.get("split") == "test":
            for k in ("pkg", "paths", "signals", "findings", "feat", "error"):
                r.pop(k, None)
            r["pkg"] = "-"
    for split in ("dev", "test"):
        part = [r for r in rows if r.get("split") == split]
        note = ["## Split", "",
                ("**dev**: samples that may be used for tuning (including every sample examined before this "
                 "benchmark). Names and misses are listed." if split == "dev" else
                 "**test**: never tuned on. Aggregate numbers only; names, misses and false alarms are not "
                 "listed so this split cannot leak into tuning."), ""]
        write_report(part, os.path.join(out, split), secs, note, details=(split == "dev"))
    write_report(rows, os.path.join(out, "all"), secs, ["## Split", "", "dev and test combined.", ""], details=False)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--shard", type=int, default=0)
    ap.add_argument("--shards", type=int, default=1)
    ap.add_argument("--work", default=None)
    ap.add_argument("--features", action="store_true")
    ap.add_argument("--names", help="JSON list of 'cat/name' samples: scan only these (diagnostic runs)")
    ap.add_argument("--merge", help="directory holding the shard results to combine")
    ap.add_argument("--plan", action="store_true", help="print selection sizes; download no samples")
    a = ap.parse_args()
    if a.merge:
        merge(a.merge, a.out)
        return
    work = a.work or os.path.join(a.out, "_work")
    os.makedirs(work, exist_ok=True)
    items = plan(work)
    if a.names:
        want = set(json.load(open(a.names)))
        items = [i for i in items if f"{i['cat']}/{i['name']}" in want]
    if a.plan:
        from collections import Counter
        print(Counter((i["label"], i["eco"], i["cat"], i["split"]) for i in items))
        return
    # Hard stop: real malware is only ever downloaded inside a disposable CI runner, never on a PC.
    if os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted":
        sys.exit("refusing to download malware samples: this only runs inside a GitHub-hosted Actions VM")
    mine = [it for n, it in enumerate(items) if n % a.shards == a.shard]
    print(f"shard {a.shard}/{a.shards}: {len(mine)} of {len(items)} samples", flush=True)
    corpus = os.path.join(a.out, "_corpus")
    t0 = time.time()
    fetch_shard(work, mine, corpus)
    print(f"fetched in {time.time() - t0:.0f}s", flush=True)
    split = {}
    for i in mine:
        folder = f"{i['eco']}__{i['cat']}__{i['name'].replace('/', '_')}"
        split[(i["label"], folder)] = (i["split"], i["src"])
    rows = scan_samples(samples_from_corpus(corpus), a.features)
    for r in rows:
        folder = f"{r['eco']}__{r['cat']}__{r['pkg']}"
        r["split"], r["src"] = split.get((r["label"], folder), ("dev", "?"))
    os.makedirs(a.out, exist_ok=True)
    with open(os.path.join(a.out, "results.json"), "w") as fh:
        json.dump(rows, fh, indent=1)
    print(f"shard {a.shard}: scanned {len(rows)} in {time.time() - t0:.0f}s", flush=True)


if __name__ == "__main__":
    main()
