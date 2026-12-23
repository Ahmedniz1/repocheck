"""Code-free feature report for evaluation diagnostics.

For each code file, record WHICH items from a fixed vocabulary appear (API names, host families,
install hooks), never the code itself. This lets us study what missed malware does without the
malware ever leaving the disposable VM.
"""

from __future__ import annotations

import json
import posixpath
import re

CODE_EXT = {".js", ".cjs", ".mjs", ".ts", ".py", ".sh", ".ps1", ".bat", ".cmd"}

VOCAB = {
    # who/where am I (reconnaissance)
    "id:hostname": r"os\.hostname\(|socket\.gethostname\(|platform\.node\(|\bgethostname\b",
    "id:username": r"os\.userInfo\(|getpass\.getuser\(|os\.getlogin\(|\bwhoami\b|USERNAME|process\.env\.USER\b",
    "id:homedir": r"os\.homedir\(|expanduser\(|Path\.home\(|process\.env\.HOME\b",
    "id:cwd": r"process\.cwd\(|os\.getcwd\(|__dirname",
    "id:netif": r"networkInterfaces\(|ifconfig|ipconfig|get_mac|uuid\.getnode",
    "id:osinfo": r"os\.(?:platform|type|release|arch)\(|platform\.(?:system|platform|release)\(|sys\.platform",
    "id:pkgjson": r"package\.json|npm_package_|process\.env\.npm_",
    # transport
    "net:http_js": r"https?\.(?:request|get)\(|\bfetch\(|axios|node-fetch|got\(|XMLHttpRequest",
    "net:http_py": r"requests\.(?:get|post|put)|urllib\.request|urlopen|http\.client|httpx\.",
    "net:dns": r"dns\.(?:lookup|resolve\w*)\(|dns\.promises|nslookup|dig\s|resolver\.query|dns\.resolver",
    "net:socket": r"net\.(?:connect|Socket|createConnection)|socket\.socket\(|tls\.connect",
    "net:curl": r"\bcurl\b|\bwget\b|Invoke-WebRequest|\biwr\b",
    "net:post": r"method\s*:\s*['\"]POST|\.post\(|requests\.post",
    # destinations
    "host:oob": r"oastify|burpcollaborator|interact\.sh|interactsh|oast\.(?:pro|live|site|online|fun|me)|canarytokens|dnslog|ceye\.io|requestrepo",
    "host:webhook": r"webhook\.site|pipedream|requestbin|hookbin|beeceptor|discord(?:app)?\.com/api/webhooks|api\.telegram\.org",
    "host:tunnel": r"ngrok|trycloudflare|serveo|localtunnel|loca\.lt",
    "host:paste": r"pastebin|paste\.ee|hastebin|jsonkeeper|npoint\.io|glitch\.me|herokuapp|vercel\.app|workers\.dev",
    "host:raw_ip": r"https?://\d{1,3}(?:\.\d{1,3}){3}",
    "host:ip_literal": r"['\"]\d{1,3}(?:\.\d{1,3}){3}['\"]",
    # encoding
    "enc:hex": r"toString\(\s*['\"]hex|\.hex\(\)|hexlify|bytes\.fromhex",
    "enc:b64": r"base64|btoa\(|atob\(|b64encode|b64decode",
    "enc:json": r"JSON\.stringify|json\.dumps",
    # execution
    "exec:child": r"child_process|execSync|spawnSync|\bspawn\(|\bexec\(",
    "exec:py": r"subprocess\.|os\.system\(|os\.popen\(",
    "exec:eval": r"\beval\(|new Function\(|\bexec\(compile",
    # data
    "data:env": r"process\.env\b|os\.environ",
    "data:secrets": r"\.ssh|id_rsa|\.npmrc|\.aws|\.git-credentials|\.docker/config|wallet|keychain|Login Data|Cookies",
    "data:etc": r"/etc/passwd|/etc/hosts|/proc/",
    "data:fsread": r"readFileSync|readFile\(|open\([^)]*['\"]r",
    # python install hooks
    "py:cmdclass": r"cmdclass|class\s+\w+\(\s*(?:install|develop|egg_info|build_py)\s*\)",
    "py:setup_call": r"\bsetup\(",
    "py:import_time": r"^(?:import|from)\s",
}
_VOCAB = {k: re.compile(v, re.M) for k, v in VOCAB.items()}
# Extra vocabulary for one-line install-hook commands in package.json.
HOOK_VOCAB = {
    "sh:id_subst": r"\$\((?:whoami|hostname|id|pwd|uname)|`(?:whoami|hostname|id|pwd|uname)|\$\{?(?:USER|HOSTNAME|HOME|PWD)\b|%(?:USERNAME|COMPUTERNAME|USERDOMAIN)%",
    "sh:nslookup_ping": r"\bnslookup\b|\bping\b|\bdig\b|\bhost\s",
    "sh:node_inline": r"\bnode\s+-(?:e|p)\b|\bnode\s+--eval",
    "sh:py_inline": r"\bpython3?\s+-c\b",
    "sh:node_file": r"\bnode\s+[\w./-]+\.(?:c|m)?js",
    "sh:pipe_sh": r"\|\s*(?:ba|z)?sh\b",
    "sh:npm_lifecycle_only": r"^\s*(?:npm run|tsc|node-gyp|husky|prebuild-install|node-pre-gyp)",
}
_HOOK_VOCAB = {k: re.compile(v) for k, v in {**VOCAB, **HOOK_VOCAB}.items()}
LINE_VOCAB = re.compile(r"exec|eval|compile|__import__|chr\(|ord\(|join|lambda|import|b64|base64|zlib|marshal|"
                        r"fromhex|decode|codecs|install_requires|long_description|description|subprocess|system|urlopen|"
                        r"requests|socket|open\(|write|http|\\x[0-9a-f]{2}|\[\s*\d+\s*,")


from collections import Counter  # noqa: E402
from repocheck.scan import _ACTS, _packed_line  # noqa: E402


def line_profile(text: str) -> dict | None:
    """Describe the longest line without copying it: length, character mix, vocabulary words present."""
    lines = text.splitlines()
    if not lines:
        return None
    i, line = max(enumerate(lines, 1), key=lambda x: len(x[1]))
    if len(line) < 300:
        return None
    n = len(line)
    return {"line": i, "len": n, "lead_ws": len(line) - len(line.lstrip()),
            "ws": round(sum(c.isspace() for c in line) / n, 2),
            "b64": round(sum(c.isalnum() or c in "+/=" for c in line) / n, 2),
            "digits": round(sum(c.isdigit() for c in line) / n, 2),
            "hex": round(len(re.findall(r"\\x[0-9a-fA-F]{2}", line)) * 4 / n, 2),
            "alnum": round(sum(c.isalnum() for c in line) / n, 2),
            "top_sym": [(c, round(k / n, 2)) for c, k in Counter(ch for ch in line if not ch.isalnum()).most_common(6)],
            "acts": sorted({m.group(0) for m in _ACTS.finditer(text)})[:6],
            "packed": bool(_packed_line(text)),
            "quote_start": line.lstrip()[:1] in ("'", '"') or bool(re.match(r"\s*\w+\s*=\s*[rbuf]*['\"]", line)),
            "words": sorted({m.group(0)[:16] for m in LINE_VOCAB.finditer(line)})[:20]}


HOOK_NAMES = ("preinstall", "install", "postinstall", "prepare", "preuninstall", "prepublish")


def features(repo, rep) -> dict:
    ctx = {p: sorted(c) for p, c in rep.auto_run.items()}
    files = []
    for path, f in repo.files.items():
        ext = posixpath.splitext(path)[1].lower()
        if ext not in CODE_EXT or f.data is None:
            continue
        text = f.text
        feats = sorted(k for k, rx in _VOCAB.items() if rx.search(text))
        if feats:
            item = {"path": path[-80:], "ctx": ctx.get(path, []), "kb": f.size // 1024, "f": feats}
            if ctx.get(path):
                lp = line_profile(text)
                if lp:
                    item["longest"] = lp
            files.append(item)
    files.sort(key=lambda x: (not x["ctx"], -len(x["f"])))
    hooks, hook_f = [], set()
    pjs = sorted((p for p in repo.files if posixpath.basename(p) == "package.json"), key=lambda p: (p.count("/"), p))
    pj = repo.files.get(pjs[0]) if pjs else None
    if pj and pj.data:
        try:
            scripts = (json.loads(pj.text).get("scripts") or {})
            hooks = sorted(k for k in scripts if k in HOOK_NAMES)
            for k in hooks:
                hook_f |= {name for name, rx in _HOOK_VOCAB.items() if rx.search(str(scripts[k]))}
        except Exception:
            hooks = ["<unparseable package.json>"]
    layout = {}
    if not files:  # no code files: what IS in the package (extensions / well-known names only)
        for p in repo.files:
            b = posixpath.basename(p)
            ext = posixpath.splitext(b)[1].lower()
            key = b if b in ("package.json", "README.md", "readme.md", "LICENSE", "setup.py", "setup.cfg",
                             "pyproject.toml", "PKG-INFO") else (ext or "<no ext>")
            layout[key] = layout.get(key, 0) + 1
    return {"hooks": hooks, "hook_f": sorted(hook_f), "has_setup_py": any(posixpath.basename(p) == "setup.py" for p in repo.files),
            "n_code": len(files), "layout": layout, "files": files[:25]}
