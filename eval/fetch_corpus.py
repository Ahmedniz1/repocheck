"""Build an evaluation corpus. Meant to run ONLY inside a disposable VM (the GitHub Actions workflow).

Malicious: a random sample from Datadog's malicious-software-packages-dataset (human-triaged npm and
PyPI malware, encrypted zips, password "infected"). The ~75 GB dataset is never fully downloaded:
a blob-less partial clone lists file names, then only the selected zips are fetched.

Benign: the latest release of popular npm / PyPI packages, fetched straight from the registries
as tarballs. Nothing is installed and no package code is ever executed; archives are only unpacked.

    python eval/fetch_corpus.py --out corpus --per-bucket 150 --seed 1
    python eval/fetch_corpus.py --out corpus --list-only     # names only, downloads no samples
"""

from __future__ import annotations

import argparse
import io
import json
import os
import random
import subprocess
import sys
import tarfile
import urllib.request
import zipfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from repocheck.data import POPULAR_NPM, POPULAR_PYPI  # noqa: E402
from holdout import HOLDOUT2_NPM, HOLDOUT2_PYPI, HOLDOUT_NPM, HOLDOUT_PYPI  # noqa: E402

def _fresh(names, *seen):
    taken = {n.lower() for group in seen for n in group}
    return [n for n in dict.fromkeys(names) if n.lower() not in taken]


BENIGN_SETS = {
    "popular": (POPULAR_NPM, POPULAR_PYPI),  # used for tuning
    "holdout": (_fresh(HOLDOUT_NPM, POPULAR_NPM), _fresh(HOLDOUT_PYPI, POPULAR_PYPI)),  # holdout 1: used for tuning on 2026-12-23
    "holdout2": (_fresh(HOLDOUT2_NPM, POPULAR_NPM, HOLDOUT_NPM),  # untouched: the honest false-alarm number
                 _fresh(HOLDOUT2_PYPI, POPULAR_PYPI, HOLDOUT_PYPI)),
}

DATASET = "https://github.com/DataDog/malicious-software-packages-dataset"
BUCKETS = ["samples/npm/malicious_intent", "samples/npm/compromised_lib",
           "samples/pypi/malicious_intent", "samples/pypi/compromised_lib"]
UA = {"User-Agent": "repocheck-eval/0.1"}
MAX_ARCHIVE = 50 * 1024 * 1024


def git(*args, cwd=None):
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0")
    return subprocess.run(["git", "-c", "core.hooksPath=/dev/null", *args], cwd=cwd, env=env,
                          check=True, capture_output=True, text=True).stdout


def select_malicious(work: str, per_bucket: int, seed: int) -> list[str]:
    repo = os.path.join(work, "dataset")
    if not os.path.isdir(repo):
        git("clone", "--filter=blob:none", "--no-checkout", "--depth", "1", "--sparse", DATASET, repo)
    rng = random.Random(seed)
    chosen = []
    for bucket in BUCKETS:
        names = [p for p in git("ls-tree", "-r", "--name-only", "HEAD", bucket, cwd=repo).splitlines() if p.endswith(".zip")]
        # one version per package, so a single prolific campaign does not dominate the sample
        by_pkg: dict[str, list[str]] = {}
        for p in names:
            by_pkg.setdefault(p.split("/")[3], []).append(p)
        pkgs = sorted(by_pkg)
        rng.shuffle(pkgs)
        picked = [sorted(by_pkg[k])[-1] for k in pkgs[:per_bucket]]
        print(f"{bucket}: {len(by_pkg)} packages, picked {len(picked)}", flush=True)
        chosen += picked
    return chosen


def unpack_nested(dest: str):
    """Some samples are stored as the registry archive (.tgz / .tar.gz / .whl): unpack those in place."""
    for dirpath, _, files in os.walk(dest):
        for f in files:
            full = os.path.join(dirpath, f)
            try:
                if f.endswith((".tgz", ".tar.gz")) and tarfile.is_tarfile(full):
                    with tarfile.open(full) as t:
                        t.extractall(full + "_x", filter="data")
                elif f.endswith(".whl") and zipfile.is_zipfile(full):
                    zipfile.ZipFile(full).extractall(full + "_x")
            except Exception as e:
                print(f"nested unpack failed {full}: {e}", flush=True)


def fetch_malicious(work: str, paths: list[str], out: str):
    repo = os.path.join(work, "dataset")
    git("sparse-checkout", "set", "--no-cone", *paths, cwd=repo)
    git("checkout", cwd=repo)  # fetches only the selected blobs
    n = 0
    for p in paths:
        _, eco, cat, name = p.split("/")[:4]
        dest = os.path.join(out, "malicious", f"{eco}__{cat}__{name}")
        try:
            with zipfile.ZipFile(os.path.join(repo, p)) as z:
                z.extractall(dest, pwd=b"infected")
            n += 1
        except (RuntimeError, NotImplementedError, zipfile.BadZipFile):
            # AES-encrypted or odd archives: fall back to 7z (preinstalled on GitHub runners)
            r = subprocess.run(["7z", "x", "-y", "-pinfected", f"-o{dest}", os.path.join(repo, p)], capture_output=True)
            n += r.returncode == 0
        if os.path.isdir(dest):
            unpack_nested(dest)
    print(f"extracted {n}/{len(paths)} malicious samples", flush=True)


def _get(url: str, binary=False):
    with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=60) as r:
        data = r.read(MAX_ARCHIVE + 1)
        if len(data) > MAX_ARCHIVE:
            raise ValueError("archive too large")
        return data if binary else json.loads(data)


def benign_urls(limit_npm: int, limit_pypi: int, which: str = "popular") -> list[tuple[str, str, str]]:
    out = []
    npm, pypi = BENIGN_SETS[which]
    for name in npm[:limit_npm]:
        try:
            meta = _get(f"https://registry.npmjs.org/{name.replace('/', '%2f')}/latest")
            out.append(("npm", name, meta["dist"]["tarball"]))
        except Exception as e:
            print(f"skip npm {name}: {e}", flush=True)
    for name in pypi[:limit_pypi]:
        try:
            meta = _get(f"https://pypi.org/pypi/{name}/json")
            sdist = next((u["url"] for u in meta["urls"] if u["packagetype"] == "sdist"), None) or \
                next((u["url"] for u in meta["urls"] if u["filename"].endswith(".whl")), None)
            if sdist:
                out.append(("pypi", name, sdist))
        except Exception as e:
            print(f"skip pypi {name}: {e}", flush=True)
    return out


def fetch_benign(urls, out: str):
    n = 0
    for eco, name, url in urls:
        dest = os.path.join(out, "benign", f"{eco}__popular__{name.replace('/', '_')}")
        try:
            data = _get(url, binary=True)
            if url.endswith(".whl") or url.endswith(".zip"):
                zipfile.ZipFile(io.BytesIO(data)).extractall(dest)
            else:
                with tarfile.open(fileobj=io.BytesIO(data)) as t:
                    t.extractall(dest, filter="data")  # blocks path traversal and special files
            n += 1
        except Exception as e:
            print(f"skip {eco} {name}: {e}", flush=True)
    print(f"extracted {n}/{len(urls)} benign packages", flush=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--work", default=None, help="scratch dir for the partial dataset clone")
    ap.add_argument("--per-bucket", type=int, default=150, help="malicious packages per ecosystem/category bucket")
    ap.add_argument("--benign-npm", type=int, default=10_000)
    ap.add_argument("--benign-pypi", type=int, default=10_000)
    ap.add_argument("--benign-set", choices=sorted(BENIGN_SETS), default="popular",
                    help="popular = the tuning set; holdout = never tuned on, for honest false-alarm rates")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--list-only", action="store_true", help="print what would be fetched; download no samples or tarballs")
    a = ap.parse_args()
    work = a.work or os.path.join(a.out, "_work")
    os.makedirs(work, exist_ok=True)
    chosen = select_malicious(work, a.per_bucket, a.seed)
    if a.list_only:
        print("\n".join(chosen[:10]), f"\n... {len(chosen)} malicious samples selected")
        urls = benign_urls(5, 5, a.benign_set)
        print(f"benign set {a.benign_set}: {len(BENIGN_SETS[a.benign_set][0])} npm + {len(BENIGN_SETS[a.benign_set][1])} pypi")
        print("\n".join(f"{e} {n} {u}" for e, n, u in urls))
        return
    # Hard stop: real malware is only ever downloaded inside a disposable CI runner, never on a PC.
    if os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted":
        sys.exit("refusing to download malware samples: this only runs inside a GitHub-hosted Actions VM")
    fetch_malicious(work, chosen, a.out)
    fetch_benign(benign_urls(a.benign_npm, a.benign_pypi, a.benign_set), a.out)
    with open(os.path.join(a.out, "corpus.json"), "w") as fh:
        json.dump({"seed": a.seed, "per_bucket": a.per_bucket, "benign_set": a.benign_set, "malicious": chosen}, fh, indent=1)


if __name__ == "__main__":
    main()
