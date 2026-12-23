"""Python analysis with a small taint tracker built on the stdlib `ast` module.

It answers: does data that came from the network, or from decoding a hidden
string, reach exec/eval/compile/pickle or a process launch?
"""

from __future__ import annotations

import ast
import warnings
import re

from .model import BLOCK, REVIEW, Finding, snippet

NET_PREFIXES = ("requests.", "httpx.", "urllib.request.", "urllib2.", "urllib3.", "http.client.", "aiohttp.",
                "pycurl.", "socket.", "websocket.", "websockets.", "ftplib.", "telnetlib.", "wget.", "web3.",
                "tronpy.", "dns.resolver.")
NET_LEAF = {"urlopen", "urlretrieve"}
def _has_blob(node) -> bool:
    """A hard-coded encoded blob inside the expression (not a short key like dct.get("name"))."""
    return any(isinstance(n, ast.Constant) and isinstance(n.value, (str, bytes)) and len(n.value) >= 64
               for n in ast.walk(node))


_OFFICIAL_BOOTSTRAP = re.compile(r"https?://(?:bootstrap\.pypa\.io|downloads\.buildout\.org|peak\.telecommunity\.com)/[\w./-]*$")


def _official_bootstrap(arg) -> bool:
    """exec(urlopen('<official setuptools/buildout bootstrap URL>').read()): every URL is a fixed official one and
    no variable feeds the call."""
    urls = [n.value for n in ast.walk(arg) if isinstance(n, ast.Constant) and isinstance(n.value, str)]
    funcs = {id(n.func) for n in ast.walk(arg) if isinstance(n, ast.Call)}
    names = [n for n in ast.walk(arg) if isinstance(n, ast.Name) and id(n) not in funcs]
    return bool(urls) and not names and all(_OFFICIAL_BOOTSTRAP.match(u) for u in urls)


DESERIALIZE = {"pickle.loads", "marshal.loads", "cPickle.loads", "dill.loads", "cloudpickle.loads"}
DECODE_EXACT = {"bytes.fromhex", "bytearray.fromhex", "codecs.decode", "marshal.loads"}
DECODE_LEAF = ("b64decode", "b32decode", "b85decode", "a85decode", "decodebytes", "unhexlify", "a2b_base64",
               "a2b_hex", "decompress", "fromhex", "decrypt")
EXEC_SINKS = {"exec", "eval", "compile", "builtins.exec", "builtins.eval", "marshal.loads", "pickle.loads",
              "cPickle.loads", "dill.loads", "types.FunctionType", "runpy.run_path", "execfile"}
PROC_PREFIX = ("subprocess.", "os.system", "os.popen", "os.startfile", "os.exec", "os.spawn", "pty.spawn",
               "commands.getoutput", "asyncio.create_subprocess")
WRITE_LEAF = {"write", "write_bytes", "write_text"}
STR_METHODS = {"encode", "decode", "replace", "strip", "lstrip", "rstrip", "join", "split", "rsplit", "lower",
               "upper", "translate", "format", "swapcase", "zfill", "removeprefix", "removesuffix", "casefold",
               "splitlines", "partition", "rpartition", "center", "ljust", "rjust"}
# Calls whose result no longer carries the content of their input.
SANITIZERS = {"dumps", "dump", "len", "repr", "hash", "id", "isinstance", "type", "bool", "int", "float",
              "exists", "isfile", "isdir", "startswith", "endswith", "status_code", "raise_for_status"}

_SPY = re.compile(r"\bpyperclip\b|\bpynput\b|ImageGrab|pyautogui\.screenshot|\bkeyboard\.on_press|\bmss\b|win32clipboard")
_ENV_DUMP = re.compile(r"json\.dumps\s*\(\s*(?:dict\()?os\.environ|str\s*\(\s*os\.environ\s*\)|"
                       r"\b(?:data|json|params|payload)\s*=\s*(?:dict\()?os\.environ\b|dict\s*\(\s*os\.environ\s*\)\s*\)")
_REGEX_NET = re.compile(r"\brequests\.|urlopen|urlretrieve|http\.client|\bhttpx\b|\bsocket\.socket\b|\baiohttp\b")
_REGEX_EXEC = re.compile(r"(?<![\w.])(exec|eval)\s*\(\s*(?![\"'])")
_REGEX_DECODE = re.compile(r"b64decode|unhexlify|zlib\.decompress|marshal\.loads|codecs\.decode|fromhex")


class _Ctx:
    def __init__(self):
        self.aliases: dict[str, str] = {}
        self.env: dict[str, set[str]] = {}
        self.func_returns: dict[str, set[str]] = {}
        self.scope_of: dict[int, int] = {}   # id(node) -> id(enclosing function) or 0 for module
        self.scope: int = 0
        self.params: dict[int, set[str]] = {}

    def get(self, name: str) -> set[str]:
        own = self.env.get(f"{self.scope}:{name}")
        if own or name.split(".")[0] in self.params.get(self.scope, ()):
            return own or set()
        return self.env.get(f"0:{name}") or set()


def _dotted(node, ctx: _Ctx) -> str | None:
    if isinstance(node, ast.Name):
        return ctx.aliases.get(node.id, node.id)
    if isinstance(node, ast.Attribute):
        base = _dotted(node.value, ctx)
        return f"{base}.{node.attr}" if base else None
    if isinstance(node, ast.Call):
        fn = _dotted(node.func, ctx)
        if fn in ("__import__", "importlib.import_module") and node.args and isinstance(node.args[0], ast.Constant):
            return str(node.args[0].value)
        return f"{fn}()" if fn else None
    return None


def _taint(node, ctx: _Ctx, depth: int = 0) -> set[str]:
    if node is None or depth > 40:
        return set()
    if isinstance(node, ast.Constant):
        v = node.value
        return {"lit"} if isinstance(v, (str, bytes)) and len(v) >= 16 else set()
    if isinstance(node, (ast.Name, ast.Attribute)):
        d = _dotted(node, ctx)
        k = set(ctx.get(d)) if d else set()
        if isinstance(node, ast.Attribute):
            k |= _taint(node.value, ctx, depth + 1)
        return k
    if isinstance(node, ast.Call):
        kinds: set[str] = set()
        name = _dotted(node.func, ctx)
        base = name.replace("()", "") if name else ""
        leaf = base.split(".")[-1] or (node.func.attr if isinstance(node.func, ast.Attribute) else "")
        if leaf in SANITIZERS:
            return set()
        is_method = isinstance(node.func, ast.Attribute)
        if is_method:
            recv = _taint(node.func.value, ctx, depth + 1)
            if leaf not in STR_METHODS:
                recv.discard("lit")  # e.g. re.compile("long pattern").match(x) is not hidden data
            kinds |= recv
        for i, a in enumerate(list(node.args) + [k.value for k in node.keywords]):
            k = _taint(a, ctx, depth + 1)
            if i > 0 or i >= len(node.args) or (is_method and leaf in ("encode", "decode")):
                k.discard("lit")  # options such as encoding names ("raw_unicode_escape")
            kinds |= k
        if base or leaf:
            if base.startswith(NET_PREFIXES) or leaf in NET_LEAF:
                kinds.add("net")
            # decoding only matters when what is decoded was hidden in the source or downloaded
            if (base in DECODE_EXACT or leaf.endswith(DECODE_LEAF)) and kinds & {"lit", "net", "decode"}:
                kinds.add("decode")
            # local file contents: open(...).read(), Path(...).read_text(); not .read() of an unknown object
            if base in ("open", "io.open", "codecs.open", "tokenize.open") or leaf in ("read_text", "read_bytes") \
                    or (leaf == "open" and isinstance(node.func, ast.Attribute)) \
                    or (leaf in ("read", "readlines") and "file" in kinds):
                kinds.add("file")
            kinds |= ctx.func_returns.get(base, set())
        return kinds
    if isinstance(node, (ast.Lambda, ast.FunctionDef, ast.AsyncFunctionDef)):
        return set()
    out: set[str] = set()
    for child in ast.iter_child_nodes(node):
        out |= _taint(child, ctx, depth + 1)
    return out


def _targets(t) -> list:
    if isinstance(t, (ast.Tuple, ast.List)):
        r = []
        for e in t.elts:
            r += _targets(e)
        return r
    return [t]


def analyze_python(path: str, text: str) -> tuple[dict[str, tuple[int, str]], list[Finding]]:
    lines = text.splitlines()

    def ev(lineno: int) -> str:
        return snippet(lines[lineno - 1]) if 0 < lineno <= len(lines) else ""

    traits: dict[str, tuple[int, str]] = {}
    findings: list[Finding] = []

    def put(name, lineno):
        if name not in traits:
            traits[name] = (lineno, ev(lineno))

    for name, rx in (("spy", _SPY), ("env_dump", _ENV_DUMP)):
        m = rx.search(text)
        if m:
            ln = text.count("\n", 0, m.start()) + 1
            put(name, ln)

    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")  # e.g. invalid escape sequences in scanned code
            tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        # Fall back to regexes (python 2 code, or deliberately broken files).
        for name, rx in (("net", _REGEX_NET), ("dyn_exec", _REGEX_EXEC), ("decode", _REGEX_DECODE)):
            m = rx.search(text)
            if m:
                put(name, text.count("\n", 0, m.start()) + 1)
        return traits, findings

    traits["_ast_ok"] = (0, "")
    ctx = _Ctx()
    nodes = list(ast.walk(tree))

    def _assign_scopes(node, scope):
        for child in ast.iter_child_nodes(node):
            ctx.scope_of[id(child)] = scope
            inner = id(child) if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)) else scope
            if inner != scope:
                a = child.args
                ctx.params[inner] = {x.arg for x in a.posonlyargs + a.args + a.kwonlyargs} | \
                    {x.arg for x in (a.vararg, a.kwarg) if x}
            _assign_scopes(child, inner)
    _assign_scopes(tree, 0)
    for n in nodes:
        if isinstance(n, ast.Import):
            for a in n.names:
                ctx.aliases[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
        elif isinstance(n, ast.ImportFrom) and n.module:
            for a in n.names:
                ctx.aliases[a.asname or a.name] = f"{n.module}.{a.name}"

    assigns = [n for n in nodes if isinstance(n, (ast.Assign, ast.AnnAssign, ast.AugAssign, ast.With, ast.AsyncWith,
                                                   ast.For, ast.AsyncFor, ast.NamedExpr))]
    funcs = [n for n in nodes if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
    for _ in range(4):  # propagate to a fixed point (bounded)
        for n in assigns:
            if isinstance(n, (ast.With, ast.AsyncWith)):
                pairs = [(i.optional_vars, i.context_expr) for i in n.items if i.optional_vars is not None]
            elif isinstance(n, (ast.For, ast.AsyncFor)):
                pairs = [(n.target, n.iter)]
            elif isinstance(n, ast.Assign):
                pairs = [(t, n.value) for t in n.targets]
            elif isinstance(n, ast.NamedExpr):
                pairs = [(n.target, n.value)]
            else:
                pairs = [(n.target, n.value)]
            ctx.scope = ctx.scope_of.get(id(n), 0)
            for tgt, val in pairs:
                k = _taint(val, ctx)
                if not k:
                    continue
                for t in _targets(tgt):
                    d = _dotted(t, ctx) if isinstance(t, (ast.Name, ast.Attribute)) else None
                    if d:
                        key = f"{ctx.scope}:{d}"
                        ctx.env[key] = ctx.env.get(key, set()) | k
        for f in funcs:
            k: set[str] = set()
            for r in ast.walk(f):
                if isinstance(r, ast.Return):
                    ctx.scope = ctx.scope_of.get(id(r), 0)
                    k |= _taint(r.value, ctx)
            if k:
                ctx.func_returns[f.name] = ctx.func_returns.get(f.name, set()) | k

    wrote_net = None
    for n in nodes:
        if not isinstance(n, ast.Call):
            continue
        name = _dotted(n.func, ctx)
        if not name:
            continue
        base = name.replace("()", "")
        leaf = base.split(".")[-1]
        ln = getattr(n, "lineno", 1)
        ctx.scope = ctx.scope_of.get(id(n), 0)
        if base.startswith(NET_PREFIXES) or leaf in NET_LEAF:
            put("net", ln)
            if base.startswith(("socket.", "websocket", "websockets.")):
                put("socket", ln)
        if base in DECODE_EXACT or leaf.endswith(DECODE_LEAF):
            put("decode", ln)
        if base == "pty.spawn" or (base == "os.dup2" and len(n.args) >= 2
                                   and "fileno" in (ast.get_source_segment(text, n.args[0]) or "")
                                   and isinstance(n.args[1], ast.Constant) and n.args[1].value in (0, 1, 2)):
            put("revshell_spawn", ln)
        if base in EXEC_SINKS and n.args:
            arg = n.args[0]
            if isinstance(arg, ast.Constant):
                continue
            k = _taint(arg, ctx)
            if "net" in k and _official_bootstrap(arg):
                put("dyn_exec", ln)  # old buildout/setuptools bootstrap.py: exec(urlopen('https://bootstrap.pypa.io/…'))
                continue
            if "net" in k and base in DESERIALIZE and base != "marshal.loads":
                findings.append(Finding("PY-LOADER", REVIEW, path, ln,
                                        f"Unpickles data downloaded from the internet with {base}() (runs code if the "
                                        "server is hostile; data tools do this to fetch models or tables)", ev(ln), "taint"))
            elif "net" in k:
                findings.append(Finding("PY-LOADER", BLOCK, path, ln,
                                        f"Passes data downloaded from the internet into {base}() (runs it as code)", ev(ln), "taint"))
            elif "decode" in k and (base not in DESERIALIZE or "net" in k or _has_blob(arg)):
                # unpickling decoded data from storage/a database is a normal job-store pattern;
                # unpickling a hard-coded or downloaded blob is not
                findings.append(Finding("PY-DECODE-EXEC", BLOCK, path, ln,
                                        f"Decodes hidden data and passes it to {base}() (runs it as code)", ev(ln), "taint"))
            elif "file" not in k and base not in ("compile", "execfile", "runpy.run_path"):
                put("dyn_exec_opaque", ln)  # executes code of unknown origin (not a local file read)
            put("dyn_exec", ln)
        if base.startswith(PROC_PREFIX):
            put("proc_exec", ln)
            k = set()
            for a in list(n.args) + [kw.value for kw in n.keywords]:
                k |= _taint(a, ctx)
            if "decode" in k:
                findings.append(Finding("PY-RUN-DECODED", BLOCK, path, ln,
                                        "Runs a system command that was hidden in encoded form", ev(ln), "taint"))
            elif "net" in k:
                findings.append(Finding("PY-RUN-REMOTE", REVIEW, path, ln,
                                        "Runs a system command built from data downloaded from the internet", ev(ln), "taint"))
        if leaf in WRITE_LEAF and n.args and "net" in _taint(n.args[0], ctx):
            wrote_net = ln
            put("file_write", ln)
        if leaf == "urlretrieve":
            wrote_net = ln
            put("file_write", ln)
        if base in ("os.chmod", "os.startfile") or base.startswith("subprocess."):
            put("chmod_exec", ln)
    if wrote_net is None:
        traits.pop("file_write", None)
    elif re.search(r"os\.startfile\s*\(|\.exe[\"']|\.msi[\"']|\.scr[\"']", text):
        put("download_start", wrote_net)
    return traits, findings
