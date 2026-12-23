"""Large random set of legitimate npm and PyPI packages (bench v2 benign side), for false-alarm rates and model training.

    --pick  : choose packages uniformly at random from each registry's full name list, using metadata only
    --scan  : download one shard of the picked packages, scan them, record code-free features
    --merge : combine shard results (dev rows keep names; test rows are aggregated)

A package is used only if it looks long-lived and legitimate: first release before CUTOFF, at least two
releases, latest release not deprecated and at most MAX_BYTES, not in any malware dataset we use, and no
OSV malware (MAL-) advisory. Typosquat-free is not checked; registries remove most malware within days, so
old surviving packages are overwhelmingly legitimate. tea.xyz spam (a tea.yaml file) is dropped and counted.
"""
from __future__ import annotations

import argparse
import io
import json
import os
import random
import re
import sys
import tarfile
import time
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import big_eval  # noqa: E402
from big_eval import norm, split_of  # noqa: E402

UA = {"User-Agent": "repocheck-eval/0.2"}


def _get(url: str, binary: bool = False, post: dict | None = None, accept: str | None = None):
    import urllib.request
    h = dict(UA)
    if accept:
        h["Accept"] = accept
    data = None
    if post is not None:
        data, h["Content-Type"] = json.dumps(post).encode(), "application/json"
    with urllib.request.urlopen(urllib.request.Request(url, headers=h, data=data), timeout=120) as r:
        raw = r.read()
    return raw if binary else json.loads(raw)
from run_eval import samples_from_corpus, scan_samples  # noqa: E402

SEED = 20261224
TARGET = {"npm": 9000, "pypi": 6000}
CUTOFF = "2025-06-01"
MAX_BYTES = 5 * 1024 * 1024
SPAM_NAME = re.compile(r"-[a-z]+\d+-|_[a-z0-9]{3}$")


def npm_names() -> list[str]:
    """Every npm package name, from the all-the-package-names data file (read as data, never run)."""
    meta = _get("https://registry.npmjs.org/all-the-package-names/latest")
    data = _get(meta["dist"]["tarball"], binary=True)
    with tarfile.open(fileobj=io.BytesIO(data)) as t:
        f = next(m for m in t.getmembers() if m.name.endswith("names.json"))
        return json.load(t.extractfile(f))


def pypi_names() -> list[str]:
    return [p["name"] for p in _get("https://pypi.org/simple/", accept="application/vnd.pypi.simple.v1+json")["projects"]]


def npm_ok(name: str) -> str | None:
    try:
        p = _get(f"https://registry.npmjs.org/{name.replace('/', '%2f')}")
        t = p.get("time", {})
        latest = p.get("dist-tags", {}).get("latest")
        v = p.get("versions", {}).get(latest, {})
        size = (v.get("dist") or {}).get("unpackedSize") or 0
        if (t.get("created", "9") < CUTOFF and len(p.get("versions", {})) >= 2 and 0 < size <= MAX_BYTES
                and not v.get("deprecated") and "security" not in (latest or "")):
            return name
    except Exception:
        pass
    return None


def pypi_ok(name: str) -> str | None:
    try:
        p = _get(f"https://pypi.org/pypi/{name}/json")
        rel = {k: v for k, v in p.get("releases", {}).items() if v}
        files = p.get("urls") or []
        if len(rel) < 2 or not files or any(f.get("yanked") for f in files):
            return None
        first = min(f["upload_time"] for fs in rel.values() for f in fs)
        sd = [f for f in files if f["packagetype"] == "sdist"] or [f for f in files if f["filename"].endswith(".whl")]
        if first < CUTOFF and sd and 0 < sd[0]["size"] <= MAX_BYTES:
            return p["info"]["name"]
    except Exception:
        pass
    return None


def osv_malicious(eco: str, names: list[str]) -> set[str]:
    bad = set()
    for i in range(0, len(names), 100):
        chunk = names[i:i + 100]
        body = {"queries": [{"package": {"ecosystem": eco, "name": n}} for n in chunk]}
        for attempt in range(4):
            try:
                res = _get("https://api.osv.dev/v1/querybatch", post=body)
                break
            except Exception as e:
                print("osv retry", str(e)[:80], flush=True)
                time.sleep(5 * (attempt + 1))
        else:
            raise SystemExit("OSV unavailable: refusing to pick without the malware check")
        for n, r in zip(chunk, res.get("results", [])):
            if any(v["id"].startswith("MAL-") for v in r.get("vulns") or []):
                bad.add(n)
    return bad


def pick(work: str, out: str):
    known = big_eval.plan(work)                      # every sample name already in the benchmark (names only)
    taken = {(i["eco"], norm(i["name"])) for i in known}
    rng = random.Random(SEED)
    picked = []
    for eco, names_fn, ok, osv_eco in (("npm", npm_names, npm_ok, "npm"), ("pypi", pypi_names, pypi_ok, "PyPI")):
        names = sorted(set(names_fn()))
        print(f"{eco}: {len(names)} names in the registry", flush=True)
        rng.shuffle(names)
        names = [n for n in names if (eco, norm(n)) not in taken and not SPAM_NAME.search(n)]
        got, pos, step = [], 0, 4000
        with ThreadPoolExecutor(24) as ex:
            while len(got) < TARGET[eco] and pos < len(names):
                batch = names[pos:pos + step]
                pos += step
                ok_names = [n for n in ex.map(ok, batch) if n]
                bad = osv_malicious(osv_eco, ok_names)
                got += [n for n in ok_names if n not in bad]
                print(f"{eco}: checked {pos}, accepted {len(got)} (OSV malware dropped {len(bad)})", flush=True)
        picked += [{"eco": eco, "name": n} for n in got[:TARGET[eco]]]
        print(f"{eco}: acceptance {len(got) / max(pos, 1):.1%}", flush=True)
    with open(out, "w") as fh:
        json.dump({"seed": SEED, "cutoff": CUTOFF, "max_bytes": MAX_BYTES, "picked": picked}, fh, indent=0)
    print(f"picked {len(picked)} packages -> {out}", flush=True)


def scan_shard(picked_file: str, shard: int, shards: int, out: str):
    picked = json.load(open(picked_file))["picked"]
    items = [{"label": "benign", "src": "registry", "eco": p["eco"], "cat": "random", "name": p["name"],
              "split": split_of(f"{p['eco']}/random/{p['name']}")} for n, p in enumerate(picked) if n % shards == shard]
    corpus = os.path.join(out, "_corpus")
    t0 = time.time()
    big_eval.fetch_shard(os.path.join(out, "_work"), items, corpus)
    spam = 0
    root = os.path.join(corpus, "benign")
    for d in os.listdir(root) if os.path.isdir(root) else []:
        for dirpath, _, files in os.walk(os.path.join(root, d)):
            if "tea.yaml" in files:
                import shutil
                shutil.rmtree(os.path.join(root, d))
                spam += 1
                break
    print(f"fetched {len(items)} in {time.time() - t0:.0f}s; dropped {spam} tea.xyz spam packages", flush=True)
    split = {f"{i['eco']}__random__{i['name'].replace('/', '_')}": i["split"] for i in items}
    rows = scan_samples(samples_from_corpus(corpus), True)
    for r in rows:
        r["split"], r["src"] = split.get(f"{r['eco']}__{r['cat']}__{r['pkg']}", "dev"), "registry"
    os.makedirs(out, exist_ok=True)
    with open(os.path.join(out, "results.json"), "w") as fh:
        json.dump(rows, fh, indent=0)
    with open(os.path.join(out, "stats.json"), "w") as fh:
        json.dump({"items": len(items), "scanned": len(rows), "tea_spam": spam}, fh)
    print(f"shard {shard}: scanned {len(rows)} in {time.time() - t0:.0f}s", flush=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pick", metavar="OUT_JSON")
    ap.add_argument("--scan", metavar="PICKED_JSON")
    ap.add_argument("--merge", metavar="SHARD_DIR")
    ap.add_argument("--shard", type=int, default=0)
    ap.add_argument("--shards", type=int, default=1)
    ap.add_argument("--out", default="benign_out")
    a = ap.parse_args()
    if a.pick:
        pick(os.path.join(a.out, "_work"), a.pick)
    elif a.scan:
        scan_shard(a.scan, a.shard, a.shards, a.out)
    elif a.merge:
        big_eval.merge(a.merge, a.out)


if __name__ == "__main__":
    main()
