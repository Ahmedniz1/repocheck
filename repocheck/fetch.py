"""Load a repository's files into memory without running anything.

Remote repositories are cloned with --no-checkout, so no working tree is
written, no hooks run and no submodules are fetched. File contents are read
straight from git's object store.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field

MAX_FILE_BYTES = 2 * 1024 * 1024  # larger files are listed; they are scanned only if an install hook runs them
MAX_SCRIPT_BYTES = 32 * 1024 * 1024  # script files are read up to this size, in case a hook runs one (worm bundles are 3-10 MB)
_SCRIPT_EXT = (".js", ".cjs", ".mjs", ".ts", ".py", ".sh")


def read_limit(path: str) -> int:
    return MAX_SCRIPT_BYTES if path.lower().endswith(_SCRIPT_EXT) else MAX_FILE_BYTES
SKIP_DIRS = {".git", ".hg", ".svn"}
BULKY_DIRS = {"node_modules", ".venv", "venv", "__pycache__", ".next", ".nuxt", ".turbo", "target", ".gradle"}


@dataclass
class RepoFile:
    path: str          # posix-style path relative to repo root
    data: bytes | None  # None when skipped (too large)
    size: int

    _text: str | None = field(default=None, repr=False)

    @property
    def text(self) -> str:
        if self._text is None:
            self._text = (self.data or b"").decode("utf-8", errors="replace")
        return self._text


@dataclass
class Repo:
    name: str
    files: dict[str, RepoFile]
    notes: list[str] = field(default_factory=list)       # things worth telling the user
    symlinks: list[tuple[str, str]] = field(default_factory=list)
    submodules: list[str] = field(default_factory=list)
    bulky_dirs: set[str] = field(default_factory=set)    # e.g. committed node_modules


def is_remote(target: str) -> bool:
    return target.startswith(("http://", "https://", "git@", "ssh://", "git://"))


def load(target: str, branch: str | None = None) -> Repo:
    if is_remote(target):
        return load_git(target, branch)
    if os.path.isdir(target):
        return load_dir(target)
    raise FileNotFoundError(f"Not a directory or git URL: {target}")


def load_dir(root: str) -> Repo:
    root = os.path.abspath(root)
    repo = Repo(name=os.path.basename(root.rstrip("\\/")) or root, files={})
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        rel_dir = os.path.relpath(dirpath, root).replace("\\", "/")
        rel_dir = "" if rel_dir == "." else rel_dir
        keep = []
        for d in dirnames:
            full = os.path.join(dirpath, d)
            rel = f"{rel_dir}/{d}" if rel_dir else d
            if d in SKIP_DIRS:
                continue
            if os.path.islink(full):
                repo.symlinks.append((rel, os.readlink(full)))
                continue
            if d in BULKY_DIRS:
                repo.bulky_dirs.add(rel)
                continue
            keep.append(d)
        dirnames[:] = keep
        for fn in filenames:
            full = os.path.join(dirpath, fn)
            rel = f"{rel_dir}/{fn}" if rel_dir else fn
            if os.path.islink(full):
                repo.symlinks.append((rel, os.readlink(full)))
                continue
            try:
                size = os.path.getsize(full)
                data = None
                if size <= read_limit(rel):
                    with open(full, "rb") as fh:
                        data = fh.read()
            except OSError:
                continue
            repo.files[rel] = RepoFile(rel, data, size)
    if os.path.isfile(os.path.join(root, ".gitmodules")):
        repo.submodules.append(".gitmodules")
    return repo


def _git(args: list[str], cwd: str | None = None, input_bytes: bytes | None = None) -> bytes:
    env = dict(os.environ)
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_LFS_SKIP_SMUDGE"] = "1"
    hardening = [
        "-c", "core.hooksPath=" + os.devnull,
        "-c", "core.symlinks=false",
        "-c", "core.fsmonitor=false",
        "-c", "protocol.file.allow=never",
        "-c", "submodule.recurse=false",
    ]
    proc = subprocess.run(["git", *hardening, *args], cwd=cwd, input=input_bytes,
                          capture_output=True, env=env, timeout=600)
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.decode("utf-8", "replace").strip() or "git failed")
    return proc.stdout


def load_git(url: str, branch: str | None = None) -> Repo:
    tmp = tempfile.mkdtemp(prefix="repocheck-")
    try:
        args = ["clone", "--no-checkout", "--depth", "1", "--no-recurse-submodules", "--quiet"]
        if branch:
            args += ["--branch", branch]
        _git(args + [url, tmp])
        return read_tree(tmp, "HEAD", url.rstrip("/").split("/")[-1].removesuffix(".git"))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def read_tree(gitdir: str, rev: str, name: str) -> Repo:
    """Read every file of one commit from git's object store into memory (no working tree is written)."""
    listing = _git(["ls-tree", "-r", "-l", "-z", rev], cwd=gitdir)
    repo = Repo(name=name, files={})
    wanted: list[tuple[str, str, int]] = []
    for entry in listing.split(b"\0"):
        if not entry:
            continue
        meta, path_b = entry.split(b"\t", 1)
        mode, otype, sha, size_s = meta.decode().split(maxsplit=3)
        path = path_b.decode("utf-8", "replace")
        top = path.split("/")
        if any(part in BULKY_DIRS for part in top[:-1]):
            idx = next(i for i, p in enumerate(top) if p in BULKY_DIRS)
            repo.bulky_dirs.add("/".join(top[: idx + 1]))
            continue
        if otype == "commit":  # submodule
            repo.submodules.append(path)
            continue
        size = int(size_s) if size_s.strip() != "-" else 0
        if mode == "120000":
            wanted.append((path, sha, -1))
            continue
        wanted.append((path, sha, size))
    to_read = [(p, s, z) for p, s, z in wanted if z == -1 or z <= read_limit(p)]
    contents = _cat_batch(gitdir, [s for _, s, _ in to_read])
    for path, sha, size in wanted:
        if size == -1:
            repo.symlinks.append((path, contents.get(sha, b"").decode("utf-8", "replace")))
            continue
        repo.files[path] = RepoFile(path, contents.get(sha) if size <= read_limit(path) else None, size)
    return repo


def _cat_batch(cwd: str, shas: list[str]) -> dict[str, bytes]:
    if not shas:
        return {}
    out = _git(["cat-file", "--batch"], cwd=cwd, input_bytes=("\n".join(shas) + "\n").encode())
    result: dict[str, bytes] = {}
    pos = 0
    while pos < len(out):
        nl = out.index(b"\n", pos)
        header = out[pos:nl].decode()
        parts = header.split()
        if len(parts) < 3 or parts[1] == "missing":
            pos = nl + 1
            continue
        sha, size = parts[0], int(parts[2])
        start = nl + 1
        result[sha] = out[start:start + size]
        pos = start + size + 1
    return result


def load_archive_bytes(name: str, blob: bytes) -> Repo:
    """Read a package archive (.tgz / .tar.gz / .whl / .zip) entirely in memory: nothing touches the disk."""
    import io
    import tarfile
    import zipfile
    entries: list[tuple[str, bytes | None, int]] = []
    if blob[:2] == b"\x1f\x8b" or blob[257:262] == b"ustar":
        with tarfile.open(fileobj=io.BytesIO(blob)) as t:
            for m in t.getmembers():
                if m.isfile():
                    data = t.extractfile(m).read() if m.size <= read_limit(m.name) else None
                    entries.append((m.name, data, m.size))
    else:
        with zipfile.ZipFile(io.BytesIO(blob)) as z:
            for i in z.infolist():
                if not i.is_dir():
                    entries.append((i.filename, z.read(i) if i.file_size <= read_limit(i.filename) else None, i.file_size))
    # drop a single wrapper folder ("package/", "name-1.0/")
    tops = {p.replace("\\", "/").lstrip("./").split("/")[0] for p, _, _ in entries}
    strip = len(tops) == 1 and all("/" in p.replace("\\", "/").lstrip("./") for p, _, _ in entries)
    repo = Repo(name=name, files={})
    for p, data, size in entries:
        rel = p.replace("\\", "/").lstrip("./")
        if strip:
            rel = rel.split("/", 1)[1]
        parts = rel.split("/")
        if any(x in SKIP_DIRS for x in parts):
            continue
        bulky = next((i for i, x in enumerate(parts[:-1]) if x in BULKY_DIRS), None)
        if bulky is not None:
            repo.bulky_dirs.add("/".join(parts[:bulky + 1]))
            continue
        repo.files[rel] = RepoFile(rel, data, size)
    return repo
