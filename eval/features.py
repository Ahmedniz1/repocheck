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
            files.append({"path": path[-80:], "ctx": ctx.get(path, []), "kb": f.size // 1024, "f": feats})
    files.sort(key=lambda x: (not x["ctx"], -len(x["f"])))
    hooks = []
    pj = repo.files.get("package.json")
    if pj and pj.data:
        try:
            scripts = (json.loads(pj.text).get("scripts") or {})
            hooks = sorted(k for k in scripts if k in ("preinstall", "install", "postinstall", "prepare", "preuninstall"))
        except Exception:
            hooks = ["<unparseable package.json>"]
    return {"hooks": hooks, "has_setup_py": "setup.py" in repo.files, "n_code": len(files), "files": files[:25]}
