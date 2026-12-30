"""Scan engine: runs every analyzer, adjusts severity by context, decides the verdict."""

from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass, field

from . import data, deps
from .fetch import MAX_FILE_BYTES, Repo
from .model import BLOCK, RANK, REVIEW, SIGNAL, Finding, downgrade
from .pyscan import analyze_python
from .rules import WEAK_STRONGER, analyze_command, analyze_js, analyze_text, combine, js_net_to_exec
from .triggers import CODEISH, Inventory

LOCKFILES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "Cargo.lock", "Pipfile.lock",
             "composer.lock", "Gemfile.lock", "bun.lockb", "uv.lock", "go.sum", "npm-shrinkwrap.json"}
CONFIG_EXT = {".json", ".jsonc", ".json5", ".yml", ".yaml", ".toml", ".ini", ".cfg", ".conf", ".xml", ".plist",
              ".gradle", ".kts", ".csproj", ".vbproj", ".props", ".targets", ".sln", ".env"}
TASTE_ONLY_IN_BUILD = {"OBFUSCATED"}  # expected in minified/vendored output
# Legitimate in libraries and tools; only worth a review when the file runs on its own.
CONTEXT_SENSITIVE = {"DOWNLOAD-RUN", "RC-WRITE", "CRED-NET"}
# Install-time recon shapes: only meaningful in a file that runs automatically (install hooks, setup.py).
AUTO_ONLY = {"RECON-NET", "EXFIL-HOST"}
SMALL_PACKAGE = 15  # code files; EXFIL-HOST also counts in the run-when-used code of a package this small
# "Can do something dangerous" shapes that ordinary tools also have (module loaders, service managers, security
# tools describing attacks). They block only where the file runs on its own; elsewhere they are a review.
LOADER_SHAPES = {"LOADER", "DECODE-EXEC", "ASSET-EXEC"}
# The same behaviour seen by two analyzers counts once when deciding "several independent findings".
FAMILY = {"SH-PERSIST": "PERSISTENCE", "PY-LOADER": "LOADER", "SH-PIPE-EXEC": "LOADER", "SH-SUBST-EXEC": "LOADER",
          "PY-DECODE-EXEC": "DECODE-EXEC", "SH-B64-EXEC": "DECODE-EXEC"}
_UNIX_SERVICE = re.compile(r"systemd|cron|Launch(?:Agents|Daemons)|launchctl|init\.d", re.I)
_HEX_ESC = re.compile(r"\\x[0-9a-fA-F]{2}")
_ACTS = re.compile(r"\.write\(|writeFile|\bexec\(|\beval\(|subprocess|os\.system|child_process|\bspawn|new Function")
PACKED_LINE_MIN = 10000
_CHILD = re.compile(r"child_process|\bexecSync\(|\bspawn(?:Sync)?\(")


def _line_of(text: str, needle: str) -> int:
    i = text.find(needle)
    return text.count("\n", 0, i) + 1 if i >= 0 else 1


def _packed_line(text: str):
    """(line number, kind) of a huge line made almost entirely of encoded characters, else None."""
    if len(text) < PACKED_LINE_MIN:
        return None
    i, line = max(enumerate(text.splitlines(), 1), key=lambda x: len(x[1]), default=(0, ""))
    n = len(line)
    if n < PACKED_LINE_MIN:
        return None
    if len(_HEX_ESC.findall(line)) * 4 / n > 0.4:  # quoted escapes ('\\x41', ...) sit around 0.55
        return i, "hex escapes"
    if sum(c.isdigit() for c in line) / n > 0.4 and line.count(",") / n > 0.15:
        return i, "a list of numbers"
    body = line.strip().strip("'\"")
    if sum(c.isalnum() or c in "+/=" for c in body) / max(len(body), 1) > 0.97 and " " not in body:
        return i, "base64-like text"
    if sum(c.isalnum() for c in line) / n < 0.45:  # code is ~0.65 letters/digits, prose ~0.8
        return i, "mostly symbols"
    return None


_STRING = re.compile(r"'(?:[^'\\\n]|\\.)*'|\"(?:[^\"\\\n]|\\.)*\"|`(?:[^`\\]|\\.)*`")
# A statement of code even when the quotes around it confuse _STRING; CSS, SVG and JSON have nothing like it.
_STATEMENT = re.compile(r"[;{}](?:(?:var|let|const|return|function|typeof)\b|(?:if|for|while)\(|[A-Za-z_$][\w$.\[\]]{0,80}(?:=(?!=)|\())")
_OPAQUE = re.compile(r"[A-Za-z0-9+/=_$%-]{1000,}")
STUFFED_LINE_MIN = 2000    # characters in the line
STUFFED_CODE_MIN = 1000    # characters of it that are code, not string contents
STUFFED_BUNDLE = 100_000   # outside config files, a line this long is more likely a bundled library
STUFFED_STATEMENTS = 20    # statements on it: long data (one object, a list, an SVG path) has almost none


def _stuffed_line(text: str) -> tuple[int, str, bool, bool] | None:
    """One line that holds a whole program, in a JavaScript file.
    Returns (line number, line, the rest of the file is hand-written, it holds an encoded blob), else None."""
    if len(text) < STUFFED_LINE_MIN:
        return None
    lines = text.splitlines()
    i = max(range(len(lines)), key=lambda k: len(lines[k]))
    line = lines[i].strip()
    if len(line) < STUFFED_LINE_MIN or line.startswith(("//", "/*", "*")):
        return None
    code = _STRING.sub("''", line)
    if (len(code) < STUFFED_CODE_MIN or code.count(";") < STUFFED_STATEMENTS) \
            and len(_STATEMENT.findall(line)) < STUFFED_STATEMENTS:
        return None
    short = [x for x in map(str.strip, lines) if x and len(x) < 500 and not x.startswith(("//", "/*", "*"))]
    n_long = sum(len(x) >= 500 for x in lines)  # usually one; two or three when a file was infected again
    by_hand = len(short) >= 3 and n_long <= 3
    return i + 1, line, by_hand, bool(_OPAQUE.search(line))


_ABOUT_BIDI = re.compile(r"trojan.?source|bidirectional|\bbidi\b", re.I)
# Capability combos that need code to act; in an untriggered data file (e.g. a security product's rule list) they are content.
DATA_INERT = {"STEALER", "CRED-NET", "KEY-HUNT", "ENV-EXFIL", "EXFIL-HOST+DATA", "RECON-EXFIL", "RECON-NET", "EXFIL-HOST",
              "SPY", "PERSISTENCE"}


@dataclass
class Report:
    target: str
    verdict: str
    findings: list[Finding]
    signals: list[Finding]
    auto_run: dict[str, dict[str, list[str]]]
    notes: list[str] = field(default_factory=list)
    stats: dict = field(default_factory=dict)


def _kind(path: str, f, inv: Inventory) -> str | None:
    name = posixpath.basename(path)
    ext = posixpath.splitext(name)[1].lower()
    if name in LOCKFILES or ext in (".map", ".lock") or name.endswith((".d.ts", ".d.mts", ".d.cts")):
        return None  # type declarations never execute
    if ext in data.JS_EXT:
        return "js"
    if ext in data.PY_EXT:
        return "py"
    if ext in data.SHELL_EXT:
        return "shell"
    if ext in data.OTHER_CODE_EXT:
        return "code"
    if name.startswith(".env") or re.search(r"(^|[._-])env([._-]|$)", name) or ext in CONFIG_EXT or name in ("Makefile", "Dockerfile", "Procfile", "Gemfile"):
        return "config"
    if path in inv.contexts:
        sample = (f.data or b"")[:4096]
        if b"\x00" in sample:
            return None
        if ext == "" and (sample.startswith(b"#!") or "/.husky/" in "/" + path or name == ".envrc"
                          or name in (".zshrc", ".zshenv", ".zprofile", ".zlogin", ".bashrc", ".bash_profile", ".profile")):
            return "shell"
        if CODEISH.search(sample):
            return "js"
    return None


def scan(repo: Repo, online: bool = False, target: str = "", use_model: bool = True) -> Report:
    inv = Inventory(repo)
    inv.build()
    findings: list[Finding] = list(inv.findings)
    notes: list[str] = list(repo.notes)
    scanned = 0
    # A package of a handful of code files has no unrelated features to explain a data-catching endpoint.
    n_code = sum(1 for p in repo.files if posixpath.splitext(p)[1].lower() in data.JS_EXT | data.PY_EXT
                 and not data.LOW_TRUST_DIR_RE.search(p) and not data.BUILD_OUTPUT_RE.search(p))
    small_pkg = 0 < n_code <= SMALL_PACKAGE

    for path, f in sorted(repo.files.items()):
        if f.data is None:
            notes.append(f"Skipped large file {path} ({f.size // 1024} KB)")
            continue
        # Big files are bundles and vendored libraries; they are read only when an install hook runs them,
        # which is exactly where worm payloads (multi-megabyte bundle.js) sit.
        huge = f.size > MAX_FILE_BYTES
        if huge and inv.best(path) != "auto":
            notes.append(f"Skipped large file {path} ({f.size // 1024} KB)")
            continue
        kind = _kind(path, f, inv)
        if kind is None:
            continue
        scanned += 1
        text = f.text
        ctx = inv.best(path)
        traits: dict = {}
        pos = None
        content: list[Finding] = []
        if kind == "js":
            t, pos = analyze_js(text)
            traits.update(t)
        elif kind == "py":
            t, fs = analyze_python(path, text)
            traits.update(t)
            content += fs
        elif kind == "shell":
            sctx = ctx if ctx in ("auto", "run") else "manual"
            joined = re.sub(r"[`^]\r?\n|\\\r?\n", " ", text)  # line continuations
            for i, line in enumerate(joined.splitlines(), 1):
                if line.lstrip().startswith(("#", "REM ", "rem ", "::")):
                    continue
                fs, _ = analyze_command(line, path, i, sctx, "script")
                content += fs
        if kind in ("js", "py") and "proc_exec" in traits:
            # command strings inside code that starts processes, e.g. subprocess.run("curl … | sh", shell=True)
            sctx = ctx if ctx in ("auto", "run") else "manual"
            for i, line in enumerate(text.splitlines(), 1):
                if len(line) < 2000 and re.search(r"curl|wget|iwr|iex|invoke-|powershell|base64|/dev/tcp|reg |schtasks|mshta|certutil", line, re.I):
                    fs, _ = analyze_command(line, path, i, sctx, "command string in code")
                    content += fs
        gt, labels = analyze_text(text, is_code=True, is_python=kind == "py")
        if kind == "config" and not ctx and posixpath.basename(path) not in ("package.json", "composer.json"):
            for k in ("padding", "bidi", "invisible", "zero_width"):  # data files: whitespace/Unicode is content
                gt.pop(k, None)
        for k, v in gt.items():
            traits.setdefault(k, v)
        combos = combine(path, traits, labels, pos)
        if kind == "config" and not ctx:  # a data file nothing runs cannot steal or send anything by itself
            for c in combos:
                if c.rule in DATA_INERT:
                    c.severity = SIGNAL
        if "_ast_ok" in traits:
            combos = [c for c in combos if c.rule not in ("LOADER", "DECODE-EXEC", "ASSET-EXEC")]
        in_build = bool(data.BUILD_OUTPUT_RE.search(path))
        for c in combos:
            if c.rule == "WEAK-SIGNALS":
                weak = set(c.notes)
                if any(o.severity in (BLOCK, REVIEW) for o in combos + content if o is not c):
                    weak = set()  # already explained by a stronger finding
                if in_build:
                    weak -= {"long_line", "big_blob", "hex_escapes", "zero_width", "dyn_exec", "decode", "dyn_require"}
                if "big_blob" in weak:
                    weak.discard("long_line")  # the blob is the long line: one sign, not two
                need = 2 if ctx in ("auto", "run") else 3
                if f.size > 256 * 1024:  # large libraries/bundles accumulate unrelated weak signs
                    weak.discard("long_line")
                    need += 1
                if not weak & {"long_line", "big_blob", "hex_escapes", "zero_width"}:  # nothing is being hidden
                    for a, b in (("net", "dyn_exec"), ("decode", "dyn_exec"), ("asset_read", "dyn_exec")):
                        if a in weak and b in weak:
                            weak.discard(a)  # checked as a loader shape and found far apart: one sign
                if len(weak) >= need and weak & WEAK_STRONGER:
                    c.severity = REVIEW
                    c.title = c.title.replace("Several weak warning signs", "Several warning signs together")
                c.notes = []
            if in_build and c.rule in TASTE_ONLY_IN_BUILD:
                c.severity = SIGNAL
            if in_build and c.rule == "BIDI-UNICODE":
                c.severity = SIGNAL  # minified/vendored data tables (e.g. Unicode regex ranges)
            if (c.rule in CONTEXT_SENSITIVE or c.rule == "RECON-EXFIL") and ctx not in ("auto", "run"):
                c.severity = SIGNAL
            if c.rule in AUTO_ONLY and ctx != "auto" and not (c.rule == "EXFIL-HOST" and ctx == "run" and small_pkg):
                c.severity = SIGNAL
            if c.rule in CONTEXT_SENSITIVE and ctx not in ("auto", "run"):
                c.severity = SIGNAL
            content.append(c)
        n_strong = len({FAMILY.get(c.rule, c.rule) for c in content if c.severity != SIGNAL})
        for c in content:
            if c.severity != BLOCK or n_strong >= 2:  # several independent findings in one file: keep the block
                continue
            why = None
            unix_service = c.rule == "PERSISTENCE" and _UNIX_SERVICE.search(c.evidence or "")
            if c.rule == "LOADER" and ctx not in ("auto", "run"):
                why = "nothing in this project runs this file; module loaders also fetch and evaluate code"
            elif unix_service and ctx != "auto":
                why = "service/cron/launchd management outside an install hook; admin tools do this legitimately"
            elif FAMILY.get(c.rule, c.rule) == "PERSISTENCE" and ctx not in ("auto", "run") \
                    and re.search(r"schtasks|ScheduledTask", c.evidence or "", re.I):
                why = "nothing in this project runs this file; provisioning scripts and admin tools schedule tasks"
            elif c.rule == "OBFUSCATED" and kind == "config" and not ctx:
                why = "inside a template/data file that nothing here runs"
            elif c.rule in LOADER_SHAPES and in_build and ctx == "run":
                why = "inside bundled build output; module loaders do this legitimately"
            elif c.rule == "BIDI-UNICODE" and ctx not in ("auto", "run") and _ABOUT_BIDI.search(text):
                why = "the file itself discusses bidirectional-text attacks (e.g. a security tool's sample)"
            if why:
                c.severity = REVIEW
                c.notes.append(why)
        strong = {c.rule for c in content if c.severity != SIGNAL}
        if in_build and not ctx and len(strong) < 2:  # shipped output that nothing here runs, single finding
            for c in content:
                if c.severity != SIGNAL and c.rule not in ("B64-URL", "HIDDEN-CODE"):  # disguises, not library habits
                    c.severity = downgrade(c.severity)
                    c.notes.append("in build output / bundled files that nothing here runs")
        if huge:
            hidden = traits.get("obfuscated") or traits.get("padding")
            content.append(Finding(
                "HOOK-RUNS-HUGE", BLOCK if hidden else REVIEW, path, hidden[0] if hidden else 1,
                f"An install hook runs this {f.size / 1048576:.1f} MB file"
                + (" and its code is deliberately obfuscated" if hidden else "")
                + "; install scripts are normally small, and npm worms hide their payload in a big bundle",
                hidden[1] if hidden else "", "trigger"))
        packed = (ctx == "auto" or (ctx == "run" and small_pkg)) and not in_build and _packed_line(text)
        if packed and _ACTS.search(text) and not any(c.severity == BLOCK for c in content):
            content.append(Finding(
                "PACKED-PAYLOAD", REVIEW, path, packed[0],
                f"A file that runs when you install or use this package holds a {len(text) // 1024} KB line made of "
                f"{packed[1]} and writes or executes something; packed payloads look like this", "", "combo"))
        stuffed = kind == "js" and ctx in ("auto", "run") and not in_build and _stuffed_line(text)
        if stuffed:
            line_no, line, by_hand, blob = stuffed
            is_config = bool(data.FRAMEWORK_CONFIG_RE.search(path))
            # Config files are short and written by hand. Other source files may be bundles, so there the line must
            # also hold an encoded blob and have normal code around it; a very big one is a review, not a block.
            if is_config or (by_hand and blob):
                content.append(Finding(
                    "STUFFED-LINE", BLOCK if by_hand and (is_config or len(line) <= STUFFED_BUNDLE) else REVIEW, path, line_no,
                    f"A whole program ({len(line) // 1024 or 1} KB) sits on one line of "
                    + ("a config file" if is_config else "an otherwise normal source file")
                    + "; injected code is added like this so that it is easy to overlook", line[:120], "combo"))
        if kind == "js" and (ctx == "auto" or (ctx == "run" and small_pkg)) and not in_build \
                and _CHILD.search(text) and not any(c.severity == BLOCK for c in content):
            ip = data.public_ips(text, data.IP_LITERAL_RE)
            if ip:
                content.append(Finding(
                    "CHILD-IP", REVIEW, path, _line_of(text, ip),
                    f"A file that runs when you install or use this small package starts programs and hard-codes the "
                    f"address {ip}; remote shells and droppers look like this", "", "combo"))
        if kind == "js" and not in_build:
            hit = js_net_to_exec(text)
            if hit:
                sev = BLOCK if ctx in ("auto", "run") else REVIEW
                content.append(Finding("NET-TO-EXEC", sev, path, hit[0],
                                       f"Takes data from a network response and {hit[1]}: downloads and executes code",
                                       hit[2], "taint"))
        opaque = traits.get("dyn_exec_opaque") if kind == "py" else traits.get("dyn_exec")
        if opaque and (ctx == "auto" or (ctx == "run" and data.FRAMEWORK_CONFIG_RE.search(path))) \
                and not any(c.severity == BLOCK for c in content):
            content.append(Finding("EXEC-IN-AUTORUN", REVIEW, path, opaque[0],
                                   "A file that runs automatically executes dynamically built code; "
                                   "check where that code comes from", opaque[1], "combo"))
        for c in content:
            if ctx and c.severity != SIGNAL:
                reasons = inv.contexts[path][ctx][:2]
                c.notes.append(f"this file runs {('automatically' if ctx == 'auto' else 'when you run the project') if ctx in ('auto', 'run') else 'if invoked'}: "
                               + "; ".join(reasons))
        findings += content

    dlist = deps.collect(repo)
    findings += deps.offline_findings(dlist)
    if online and dlist:
        fs, n = deps.online_findings(dlist)
        findings += fs
        notes += n
    elif not online and dlist:
        notes.append("Dependency popularity / known-malware lookups were skipped (offline mode)")

    strong_by_path: dict[str, set[str]] = {}
    for f in findings:
        if f.severity != SIGNAL:
            strong_by_path.setdefault(f.path, set()).add(f.rule)
    for f in findings:  # test/docs/example/CI folders that nothing triggers don't run when you use the project
        if f.severity != SIGNAL and not inv.best(f.path) and data.LOW_TRUST_DIR_RE.search(f.path):
            # one isolated pattern there is noise; several independent ones in the same file still get a look
            f.severity = downgrade(f.severity) if len(strong_by_path.get(f.path, ())) >= 2 else SIGNAL
            f.notes.append("located in a test/docs/example/CI folder that nothing runs automatically")

    # de-duplicate (same rule, same place)
    uniq: dict = {}
    for f in findings:
        k = f.key()
        if k not in uniq or RANK[f.severity] > RANK[uniq[k].severity]:
            uniq[k] = f
    findings = sorted(uniq.values(), key=lambda f: (-RANK[f.severity], f.path, f.line))
    shown = [f for f in findings if f.severity != SIGNAL]
    signals = [f for f in findings if f.severity == SIGNAL]
    verdict = "block" if any(f.severity == BLOCK for f in shown) else "review" if shown else "safe"
    auto_run = {p: c for p, c in inv.contexts.items() if any(k in c for k in ("auto", "run"))}
    if inv.binaries:
        notes.append(f"{len(inv.binaries)} committed binary file(s) cannot be inspected statically")
    rep = Report(target or repo.name, verdict, shown, signals, auto_run, notes,
                 {"files": len(repo.files), "scanned": scanned, "dependencies": len(dlist)})
    if verdict == "safe" and use_model:
        _second_opinion(repo, rep)
    return rep


_MANIFESTS = ("package.json", "setup.py", "pyproject.toml", "setup.cfg", "PKG-INFO")


def _second_opinion(repo: Repo, rep: Report) -> None:
    """Review-only model for packages the rules found nothing in (repocheck/ml.py). Never blocks."""
    from . import ml
    from .featurize import features
    model = ml.load()
    if not model:
        return
    feat = features(repo, rep)
    feat["is_package"] = any(n in repo.files for n in _MANIFESTS) or any(
        p.count("/") == 1 and p.split("/")[1] in _MANIFESTS for p in repo.files)  # sdist/tarball top folder
    if not ml.applies(feat):
        return
    v = ml.vectorize(feat, [f.rule for f in rep.signals])
    s = ml.score(v, model)
    if s <= model["threshold"]:
        return
    why = ", ".join(ml.describe(k) for k in ml.top_reasons(v, model))
    path = next((f["path"] for f in feat["files"] if f["ctx"]), feat["files"][0]["path"] if feat["files"] else "")
    rep.findings.append(Finding(
        "ML-SECOND-OPINION", REVIEW, path, 1,
        f"No rule matched, but a model trained on known malicious packages scores this package's shape "
        f"{s:.2f} (mainly: {why}); have a look before installing", "", "model"))
    rep.verdict = "review"
