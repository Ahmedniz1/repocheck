"""Dependency checks.

Offline: packages installed from outside the registry, lockfile entries pointing
at unexpected hosts, typosquat-looking names, install scripts.
Online (optional): OSV known-malware lookup, registry existence, weekly
downloads (popularity) and version age. Only public package names and versions
are sent; nothing about the user or the repo.
"""

from __future__ import annotations

import json
import posixpath
import re
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone

from . import data
from .fetch import Repo
from .model import BLOCK, REVIEW, SIGNAL, Finding
from .triggers import jsonc_load

UA = "repocheck/0.1 (static repository safety scanner)"
LOW_DOWNLOADS = 1000      # weekly
NEW_VERSION_DAYS = 7
POPULAR_SET_NPM = set(data.POPULAR_NPM)
POPULAR_SET_PYPI = {p.lower() for p in data.POPULAR_PYPI}


@dataclass
class Dep:
    name: str
    ecosystem: str            # npm | PyPI
    version: str | None       # exact version if known
    spec: str                 # what the manifest/lockfile says
    path: str                 # file it came from
    direct: bool = True
    install_script: bool = False
    resolved: str | None = None
    notes: list[str] = field(default_factory=list)


# ------------------------------------------------------------------ parsing
def collect(repo: Repo) -> list[Dep]:
    deps: list[Dep] = []
    for path, f in repo.files.items():
        if f.data is None:
            continue
        name = posixpath.basename(path)
        if name == "package.json":
            pj = jsonc_load(f.text)
            if isinstance(pj, dict):
                for sec in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
                    for n, spec in (pj.get(sec) or {}).items():
                        if isinstance(spec, str):
                            exact = spec if re.fullmatch(r"\d+\.\d+\.\d+[\w.+-]*", spec) else None
                            deps.append(Dep(n, "npm", exact, spec, path))
        elif name == "package-lock.json" or name == "npm-shrinkwrap.json":
            lj = jsonc_load(f.text)
            if isinstance(lj, dict):
                for key, info in (lj.get("packages") or {}).items():
                    if not key or not isinstance(info, dict):
                        continue
                    n = info.get("name") or key.split("node_modules/")[-1]
                    deps.append(Dep(n, "npm", info.get("version"), info.get("version") or "", path, direct=False,
                                    install_script=bool(info.get("hasInstallScript")), resolved=info.get("resolved")))
                if not lj.get("packages"):
                    _walk_lock_v1(lj.get("dependencies") or {}, path, deps)
        elif (re.match(r"requirements[\w.-]*\.txt$", name) or name == "constraints.txt") and not data.LOW_TRUST_DIR_RE.search(path):
            for line in f.text.splitlines():
                line = line.split(" #")[0].strip()
                if not line or line.startswith("#"):
                    continue
                if line.startswith(("--index-url", "-i ", "--extra-index-url")):
                    url = line.split()[-1]
                    if "pypi.org" not in url and "pythonhosted.org" not in url:
                        deps.append(Dep("(index)", "PyPI", None, line, path))
                    continue
                if line.startswith("-"):
                    continue
                m = re.match(r"([A-Za-z0-9][A-Za-z0-9_.\-]*(?:\[[\w,\s-]*\])?)\s*(?:(==\s*([\w.+-]+))|[<>=!~;@ ]|$)", line)
                if line.startswith(("git+", "http://", "https://")) or (" @ " in line and "://" in line):
                    deps.append(Dep(line.split("@")[0].strip() or line, "PyPI", None, line, path))
                elif m:
                    n = re.sub(r"\[.*\]", "", m.group(1))
                    deps.append(Dep(n, "PyPI", m.group(3), line, path))
        elif name == "pyproject.toml":
            try:
                import tomllib
                obj = tomllib.loads(f.text)
            except Exception:
                continue
            for spec in (obj.get("project") or {}).get("dependencies") or []:
                m = re.match(r"([A-Za-z0-9_.\-]+)(\[.*?\])?\s*(==\s*([\w.+-]+))?", spec)
                if m:
                    deps.append(Dep(m.group(1), "PyPI", m.group(4), spec, path))
    return deps


def _walk_lock_v1(tree: dict, path: str, out: list[Dep]):
    for n, info in tree.items():
        if isinstance(info, dict):
            out.append(Dep(n, "npm", info.get("version"), info.get("version") or "", path, direct=False,
                           resolved=info.get("resolved")))
            _walk_lock_v1(info.get("dependencies") or {}, path, out)


# ---------------------------------------------------------------- heuristics
def _dl(a: str, b: str) -> int:
    """Damerau-Levenshtein distance (optimal string alignment), small strings only."""
    if abs(len(a) - len(b)) > 2:
        return 3
    d = [[0] * (len(b) + 1) for _ in range(len(a) + 1)]
    for i in range(len(a) + 1):
        d[i][0] = i
    for j in range(len(b) + 1):
        d[0][j] = j
    for i in range(1, len(a) + 1):
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[-1][-1]


def _norm(name: str, eco: str) -> str:
    n = name.lower()
    return re.sub(r"[-_.]+", "-", n) if eco == "PyPI" else n


def _typo_shaped(a: str, b: str) -> bool:
    """a is one typo away from b: transposition, doubled letter, or dropped letter (not digits/suffixes)."""
    if len(a) == len(b):
        diff = [i for i in range(len(a)) if a[i] != b[i]]
        return len(diff) == 2 and diff[1] == diff[0] + 1 and a[diff[0]] == b[diff[1]] and a[diff[1]] == b[diff[0]]
    longer, shorter = (a, b) if len(a) > len(b) else (b, a)
    if len(longer) != len(shorter) + 1:
        return False
    for i in range(len(longer)):
        if longer[:i] + longer[i + 1:] == shorter:
            ch = longer[i]
            if ch.isdigit() or ch in "-_.":
                return False
            if len(a) > len(b):  # inserted a letter: only suspicious if it doubles a neighbour
                return (i > 0 and longer[i - 1] == ch) or (i + 1 < len(longer) and longer[i + 1] == ch)
            return len(b) >= 7 and i not in (0, len(longer) - 1)  # dropped an inner letter from a long name
    return False


def typosquat_of(name: str, eco: str) -> str | None:
    popular = {_norm(p, eco) for p in (POPULAR_SET_NPM if eco == "npm" else POPULAR_SET_PYPI)}
    n = _norm(name, eco)
    if n in popular or len(n) < 5 or n.startswith("@"):
        return None
    for p in popular:
        if p.startswith("@") or len(p) < 4:
            continue
        if _typo_shaped(n, p):
            return p
    return None


def offline_findings(deps: list[Dep]) -> list[Finding]:
    out: list[Finding] = []
    seen = set()
    for d in deps:
        key = (d.name, d.spec, d.path)
        if key in seen:
            continue
        seen.add(key)
        spec = d.spec or ""
        if d.name == "(index)":
            out.append(Finding("DEP-CUSTOM-INDEX", REVIEW, d.path, 1,
                               "Python packages are installed from a non-PyPI index", spec, "dependency"))
            continue
        if d.ecosystem == "npm" and d.direct and re.match(r"(git\+|git:|github:|gitlab:|bitbucket:|https?:)|"
                                                          r"^[\w-]+/[\w.-]+(#.*)?$", spec):
            out.append(Finding("DEP-NON-REGISTRY", REVIEW, d.path, 1,
                               f"Dependency '{d.name}' is installed from outside the npm registry ({spec[:80]}); "
                               f"registry malware checks do not cover it", spec, "dependency"))
        if d.ecosystem == "PyPI" and (spec.startswith(("git+", "http://", "https://")) or " @ " in spec and "://" in spec):
            out.append(Finding("DEP-NON-REGISTRY", REVIEW, d.path, 1,
                               f"Python dependency installed from outside PyPI: {spec[:80]}", spec, "dependency"))
        if d.resolved and d.ecosystem == "npm":
            host = urllib.parse.urlparse(d.resolved).hostname or ""
            if d.resolved.startswith(("http://", "https://")) and host not in data.LEGIT_NPM_HOSTS:
                out.append(Finding("DEP-LOCK-HOST", REVIEW, d.path, 1,
                                   f"Lockfile downloads '{d.name}' from {host}, not the npm registry", d.resolved[:160],
                                   "dependency"))
        squat = typosquat_of(d.name, d.ecosystem)
        if squat and d.direct:
            out.append(Finding("DEP-TYPOSQUAT", REVIEW, d.path, 1,
                               f"Dependency '{d.name}' looks like a misspelling of the popular package '{squat}'",
                               spec, "dependency"))
    return out


# -------------------------------------------------------------------- online
def _get(url: str, timeout: float = 15.0):
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, json.loads(r.read().decode("utf-8", "replace") or "null")
    except urllib.error.HTTPError as e:
        return e.code, None
    except Exception:
        return 0, None


def _post(url: str, body: dict, timeout: float = 30.0):
    req = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST",
                                 headers={"User-Agent": UA, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, json.loads(r.read().decode())
    except Exception:
        return 0, None


def online_findings(deps: list[Dep]) -> tuple[list[Finding], list[str]]:
    findings: list[Finding] = []
    notes: list[str] = []
    real = [d for d in deps if d.name != "(index)" and "://" not in d.spec and not d.spec.startswith(("git", "file:", "link:"))]

    # 1. OSV: known malicious versions (MAL- advisories)
    queries, qdeps = [], []
    for d in real:
        if d.version and re.match(r"\d", d.version):
            queries.append({"package": {"name": d.name, "ecosystem": d.ecosystem}, "version": d.version})
            qdeps.append(d)
    uniq = {}
    for q, d in zip(queries, qdeps):
        uniq[(d.ecosystem, d.name, d.version)] = (q, d)
    items = list(uniq.values())
    osv_ok = True
    for i in range(0, len(items), 1000):
        chunk = items[i:i + 1000]
        status, res = _post("https://api.osv.dev/v1/querybatch", {"queries": [q for q, _ in chunk]})
        if status != 200 or not isinstance(res, dict):
            osv_ok = False
            continue
        for (q, d), r in zip(chunk, res.get("results", [])):
            mal = [v["id"] for v in (r or {}).get("vulns", []) if v.get("id", "").startswith("MAL-")]
            if mal:
                findings.append(Finding("DEP-KNOWN-MALWARE", BLOCK, d.path, 1,
                                        f"{d.ecosystem} package {d.name}@{d.version} is a known malicious package ({', '.join(mal[:3])})",
                                        "", "dependency"))
    if not osv_ok:
        notes.append("OSV malware lookup failed (offline?) — known-malware check was skipped")

    # 2. Registry existence, popularity and version age for direct deps + install-script packages
    npm_names = sorted({d.name for d in real if d.ecosystem == "npm" and (d.direct or d.install_script)})[:300]
    py_names = sorted({d.name.lower() for d in real if d.ecosystem == "PyPI"})[:150]
    by_name = {}
    for d in real:
        by_name.setdefault((d.ecosystem, d.name.lower() if d.ecosystem == "PyPI" else d.name), []).append(d)

    def npm_info(name):
        enc = name.replace("/", "%2f")
        st, dl = _get(f"https://api.npmjs.org/downloads/point/last-week/{enc}")
        downloads = (dl or {}).get("downloads") if st == 200 else None
        meta = None
        if downloads is None or downloads < LOW_DOWNLOADS or any(x.install_script for x in by_name.get(("npm", name), [])):
            st2, meta = _get(f"https://registry.npmjs.org/{enc}")
            if st2 == 404:
                return name, "missing", downloads, None
        return name, "ok", downloads, meta

    def pypi_info(name):
        st, meta = _get(f"https://pypi.org/pypi/{urllib.parse.quote(name)}/json")
        if st == 404:
            return name, "missing", None, None
        return name, "ok" if st == 200 else "error", None, meta

    with ThreadPoolExecutor(max_workers=8) as ex:
        npm_res = list(ex.map(npm_info, npm_names))
        py_res = list(ex.map(pypi_info, py_names))

    now = datetime.now(timezone.utc)
    for name, state, downloads, meta in npm_res:
        ds = by_name.get(("npm", name), [])
        d0 = ds[0] if ds else None
        if not d0:
            continue
        if state == "missing":
            findings.append(Finding("DEP-NOT-ON-REGISTRY", REVIEW, d0.path, 1,
                                    f"npm package '{name}' does not exist on the public registry (removed malware, "
                                    f"or a dependency-confusion setup)", d0.spec, "dependency"))
            continue
        versions = {d.version for d in ds if d.version}
        if meta and any(v and v.endswith("-security") for v in versions | {(meta.get('dist-tags') or {}).get('latest', '')}):
            findings.append(Finding("DEP-KNOWN-MALWARE", BLOCK, d0.path, 1,
                                    f"npm replaced '{name}' with a security placeholder: it was malicious", "", "dependency"))
            continue
        unpopular = downloads is not None and downloads < LOW_DOWNLOADS
        install = any(d.install_script for d in ds)
        if meta:
            for v in versions:
                vs = ((meta.get("versions") or {}).get(v) or {}).get("scripts") or {}
                if any(k in vs for k in ("preinstall", "install", "postinstall")):
                    install = True
        newest_age = None
        if meta and isinstance(meta.get("time"), dict):
            for v in versions or {(meta.get("dist-tags") or {}).get("latest")}:
                ts = meta["time"].get(v) if v else None
                if ts:
                    age = (now - datetime.fromisoformat(ts.replace("Z", "+00:00"))).days
                    newest_age = age if newest_age is None else min(newest_age, age)
        squat = typosquat_of(name, "npm")
        reasons = []
        if unpopular:
            reasons.append(f"only {downloads} downloads last week")
        if install:
            reasons.append("runs an install script")
        if newest_age is not None and newest_age < NEW_VERSION_DAYS:
            reasons.append(f"this version is {newest_age} day(s) old")
        if squat:
            reasons.append(f"name resembles '{squat}'")
        risky = (unpopular and (install or squat or (newest_age is not None and newest_age < NEW_VERSION_DAYS))) or \
                (install and newest_age is not None and newest_age < NEW_VERSION_DAYS)
        if risky:
            findings.append(Finding("DEP-RISKY", REVIEW, d0.path, 1, f"npm package '{name}': " + "; ".join(reasons),
                                    d0.spec, "dependency"))
        elif reasons:
            findings.append(Finding("DEP-NOTE", SIGNAL, d0.path, 1, f"npm package '{name}': " + "; ".join(reasons),
                                    d0.spec, "dependency"))
        if squat and downloads is not None and downloads >= 50_000:
            findings[:] = [f for f in findings if not (f.rule == "DEP-TYPOSQUAT" and f"'{name}'" in f.title)]

    for name, state, _, meta in py_res:
        ds = by_name.get(("PyPI", name), [])
        d0 = ds[0] if ds else None
        if not d0:
            continue
        if state == "missing":
            findings.append(Finding("DEP-NOT-ON-REGISTRY", REVIEW, d0.path, 1,
                                    f"PyPI package '{name}' does not exist on PyPI (removed malware, or a typo an attacker can claim)",
                                    d0.spec, "dependency"))
            continue
        if not meta:
            continue
        releases = meta.get("releases") or {}
        first_upload = None
        for files in releases.values():
            for fobj in files or []:
                t = fobj.get("upload_time_iso_8601")
                if t:
                    dt = datetime.fromisoformat(t.replace("Z", "+00:00"))
                    first_upload = dt if first_upload is None or dt < first_upload else first_upload
        if first_upload and (now - first_upload).days < 30:
            findings.append(Finding("DEP-RISKY", REVIEW, d0.path, 1,
                                    f"PyPI package '{name}' was first published {(now - first_upload).days} day(s) ago",
                                    d0.spec, "dependency"))
    return findings, notes
