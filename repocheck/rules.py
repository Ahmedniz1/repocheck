"""Content rules: shell commands, JS/TS code, and language-agnostic text checks.

Each analyzer returns per-file *traits* (with the first line where each was seen)
plus any findings that stand on their own. `combine()` turns trait combinations
into findings: e.g. `net` + `dyn_exec` in one file is a loader.
"""

from __future__ import annotations

import base64
import binascii
import os
import re
import shlex

from . import data
from .model import BLOCK, REVIEW, SIGNAL, Finding, snippet

# ====================================================================== shell
_I = re.IGNORECASE
SHELL_RULES = [
    ("SH-PIPE-EXEC", "Downloads a script and pipes it straight into an interpreter",
     re.compile(r"\b(curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b[^|\n]*\|\s*(sudo\s+)?"
                r"(sh|bash|zsh|dash|ksh|node|nodejs|bun|deno|python[23]?|perl|ruby|php|iex|invoke-expression|pwsh|powershell)\b", _I)),
    ("SH-SUBST-EXEC", "Runs the output of a download as code",
     re.compile(r"\b(sh|bash|zsh|source|eval|node|python3?)\s+(-c\s+)?[\"']?(<\(|\$\(|`)\s*(curl|wget)\b", _I)),
    ("PS-DOWNLOAD-EXEC", "PowerShell download-and-execute cradle",
     re.compile(r"(\biex\b|invoke-expression)[^\n]*(downloadstring|downloaddata|net\.webclient|\biwr\b|\birm\b|"
                r"invoke-webrequest|invoke-restmethod)|(downloadstring|net\.webclient|invoke-webrequest|invoke-restmethod|\biwr\b|\birm\b)"
                r"[^\n]*\|\s*(iex|invoke-expression)\b", _I)),
    ("PS-ENCODED", "Runs a base64-encoded (hidden) PowerShell command",
     re.compile(r"\b(powershell|pwsh)(\.exe)?\b[^\n]*\s-(e|ec|enc|encodedcommand)\s+[A-Za-z0-9+/=]{20,}", _I)),
    ("SH-DOWNLOAD-RUN", "Downloads a file and then runs it",
     re.compile(r"\b(curl|wget|iwr|invoke-webrequest|certutil|bitsadmin)\b[^\n]*(&&|;|\|\|)[^\n]*"
                r"(chmod\s+\+?[0-7]*x|\bsh\s|\bbash\s|\bnode\s|\bpython3?\s|\s\./|\bstart\s|start-process|"
                r"cmd(\.exe)?\s*/c|msiexec|rundll32|regsvr32)", _I)),
    ("SH-LOLBIN", "Uses a Windows system tool commonly abused to fetch or run payloads",
     re.compile(r"\bmshta(\.exe)?\s+(https?:|javascript:|vbscript:)|\bregsvr32\b[^\n]*/i:\s*https?:|"
                r"\brundll32\b[^\n]*javascript:|\bcertutil\b[^\n]*-urlcache|\bbitsadmin\b[^\n]*/transfer", _I)),
    ("SH-B64-EXEC", "Decodes base64 and runs the result",
     re.compile(r"base64\s+(-d|--decode|-D)\b[^\n]*\|\s*(sh|bash|zsh|python3?|node|perl)\b|"
                r"\becho\s+[\"']?[A-Za-z0-9+/=]{40,}[\"']?\s*\|\s*base64\s+(-d|--decode|-D)", _I)),
    ("SH-INLINE-NET", "Runs inline code that talks to the network",
     re.compile(r"\b(node|bun|deno)\s+(-e|--eval|-p)\b[^\n]*(fetch\(|require\([\"'](?:node:)?(?:https?|net|dns)[\"']|"
                r"https?://[^\n]*(child_process|\bexec|spawn|eval\(|Function\(|\.get\(|request\())|"
                r"\bpython3?\s+-c\b[^\n]*(urllib|requests|http\.client|socket)", _I)),
    ("SH-ENV-EXFIL", "Sends all your environment variables (API keys and tokens live there) over the network",
     re.compile(r"(?:^|[;&|(]\s*)(?:env|printenv|export\s+-p|set|(?:get-childitem|gci|ls|dir)\s+env:)\s*\|[^\n]*"
                r"\b(?:curl|wget|nc|ncat|iwr|irm|invoke-webrequest|invoke-restmethod)\b|"
                r"\b(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b[^\n]*(?:\$\(\s*(?:env|printenv)\s*[|)]|`\s*(?:env|printenv)\s*[|`])", _I)),
    ("SH-REVERSE-SHELL", "Opens a reverse shell (gives a remote machine control of this one)",
     re.compile(r"/dev/tcp/\S+/\d+|\bnc(at)?\s+[^\n]*\s-(e|c)\s|\bsocat\b[^\n]*exec:", _I)),
    ("SH-PERSIST", "Makes something start automatically with the system (persistence)",
     re.compile(r"\breg(\.exe)?\s+add\s+[^\n]*\\CurrentVersion\\Run|"
                r"(new|set)-itemproperty[^\n]*CurrentVersion\\Run|\bschtasks(\.exe)?\s+/create|"
                r"\\Start Menu\\Programs\\Startup|\blaunchctl\s+(load|bootstrap)|\(crontab\s+-l|\|\s*crontab\s+-", _I)),
    ("SH-DEFENDER", "Disables or excludes paths from antivirus scanning",
     re.compile(r"set-mppreference[^\n]*-disable|add-mppreference[^\n]*-exclusion|"
                r"\bsc(\.exe)?\s+(stop|config)\s+windefend", _I)),
]

# One-line install-time recon (dependency confusion): send who/where you are to the attacker's server.
_SH_NET_TOOL = re.compile(r"\b(?:curl|wget|nslookup|ping|dig|host|nc|ncat|iwr|irm|invoke-webrequest|invoke-restmethod|resolve-dnsname)\b", _I)
_SH_ID_SUBST = re.compile(r"\$\(\s*(?:whoami|hostname|id|uname|pwd)\b|`\s*(?:whoami|hostname|id|uname|pwd)\b|"
                          r"\$\{?(?:USER|USERNAME|HOSTNAME|LOGNAME)\b|%(?:USERNAME|COMPUTERNAME|USERDOMAIN)%|"
                          r"\$env:(?:USERNAME|COMPUTERNAME)|/etc/(?:passwd|shadow|hosts)\b", _I)

_SH_INLINE = re.compile(r"\b(?:node|bun|deno)\s+(?:-e|--eval|-p)\b|\bpython3?\s+-c\b", _I)

CONTEXT_SEVERITY = {"auto": BLOCK, "run": BLOCK, "manual": REVIEW, "agent-doc": REVIEW, "container": SIGNAL}
CONTEXT_WORDS = {
    "auto": "runs automatically",
    "run": "runs when you start/build/test the project",
    "manual": "runs if you execute this script",
    "agent-doc": "an AI coding agent may be told to run this",
    "container": "runs inside a container build",
}


def analyze_command(cmd: str, path: str, line: int, context: str, where: str = "") -> tuple[list[Finding], list[tuple[str, str | None]]]:
    """Check a command string. Returns findings and (file token, interpreter) references."""
    findings: list[Finding] = []
    sev = CONTEXT_SEVERITY.get(context, REVIEW)
    for rid, title, rx in SHELL_RULES:
        m = rx.search(cmd)
        if m:
            label = f"{title} ({where + ': ' if where else ''}{CONTEXT_WORDS.get(context, context)})"
            f = Finding(rid, sev, path, line, label, snippet(cmd, m.start()), "shell")
            if rid in ("SH-PIPE-EXEC", "SH-SUBST-EXEC") and data.KNOWN_INSTALLER_HOSTS.search(cmd + " "):
                f.severity = SIGNAL  # official installer (rustup, uv, nvm…), not attacker infrastructure
                f.notes.append("downloads from a well-known official installer")
            findings.append(f)
    if context in ("auto", "run") and _SH_NET_TOOL.search(cmd):
        idm = _SH_ID_SUBST.search(cmd)
        hostm = data.EXFIL_HOST_RE.search(cmd)
        if idm:
            findings.append(Finding("SH-RECON-EXFIL", BLOCK, path, line,
                                    f"Sends your username/hostname/system files to a server ({where + ': ' if where else ''}"
                                    f"{CONTEXT_WORDS[context]})", snippet(cmd, idm.start()), "shell"))
        elif context == "auto" and not hostm and data.public_ips(cmd, data.SH_IP_RE):
            ip = data.public_ips(cmd, data.SH_IP_RE)
            findings.append(Finding("SH-RAW-IP", REVIEW, path, line,
                                    f"An install hook contacts a bare IP address ({ip}; {where + ': ' if where else ''}"
                                    f"{CONTEXT_WORDS[context]}); real packages download from named hosts",
                                    snippet(cmd, cmd.find(ip)), "shell"))
        elif hostm:
            findings.append(Finding("SH-EXFIL-HOST", REVIEW, path, line,
                                    f"Contacts a webhook/out-of-band data-catching endpoint ({hostm.group(0).strip('./')}; "
                                    f"{where + ': ' if where else ''}{CONTEXT_WORDS[context]})", snippet(cmd, hostm.start()), "shell"))
    if context == "auto" and _SH_INLINE.search(cmd) and not _SH_NET_TOOL.search(cmd):
        hostm = data.EXFIL_HOST_RE.search(cmd)
        if hostm:
            findings.append(Finding("SH-EXFIL-HOST", REVIEW, path, line,
                                    f"Inline code contacts a webhook/out-of-band data-catching endpoint ({hostm.group(0).strip('./')}; "
                                    f"{where + ': ' if where else ''}{CONTEXT_WORDS[context]})", snippet(cmd, hostm.start()), "shell"))
    return findings, command_file_refs(cmd)


_SEGMENT_SPLIT = re.compile(r"&&|\|\||[;|&\n]")


def command_file_refs(cmd: str) -> list[tuple[str, str | None]]:
    refs: list[tuple[str, str | None]] = []
    for seg in _SEGMENT_SPLIT.split(cmd):
        seg = seg.strip()
        if not seg:
            continue
        try:
            toks = shlex.split(seg, posix=True)
        except ValueError:
            toks = seg.split()
        toks = [t for t in toks if "=" not in t.split("/")[0] or t.startswith(("./", "../"))]
        if not toks:
            continue
        exe = os.path.basename(toks[0].replace("\\", "/")).lower()
        exe = re.sub(r"\.(exe|cmd|bat)$", "", exe)
        if exe in ("npx", "pnpx", "bunx") and len(toks) > 1:
            toks = toks[1:]
            exe = os.path.basename(toks[0]).lower()
        if exe in data.INTERPRETERS or exe in ("nodemon", "ts-node-dev", "electron", "deno"):
            # the first non-option token is the program; options that take a value skip it
            # (powershell -ExecutionPolicy Bypass -File x.ps1, cscript //nologo x.vbs, python -u x.py)
            skip = False
            for t in toks[1:8]:
                tl = t.lower()
                if skip:
                    skip = False
                    continue
                if t.startswith(("-", "/")) and not t.startswith(("./", "/.")) or t in ("run", "--"):
                    skip = tl in ("-executionpolicy", "-ep", "-exec", "-windowstyle", "-w", "-m", "-c", "-command",
                                  "--require", "-r", "--import", "--loader", "-e", "--eval")
                    if tl in ("-m", "-c", "-command", "-e", "--eval"):
                        break  # runs a module / inline code, not a file from here
                    continue
                refs.append((t, exe))
                break
        elif re.match(r"^\.{0,2}/?[\w./\\-]+\.(sh|bash|ps1|bat|cmd|py|js|mjs|cjs|ts|vbs|exe)$", toks[0], re.I):
            refs.append((toks[0], None))
    return refs


# ========================================================================= JS
_STR_CAT = re.compile(r"([\"'])((?:\\.|(?!\1)[^\\\n])*)\1\s*\+\s*([\"'])((?:\\.|(?!\3)[^\\\n])*)\3")
_HEX_ESC = re.compile(r"\\x([0-9a-fA-F]{2})|\\u([0-9a-fA-F]{4})")


def normalize_js_line(line: str) -> str:
    """Fold 'a'+'b' string concatenation and decode \\xNN escapes, so `global['ev'+'al']` reads as eval."""
    if "\\x" in line or "\\u" in line:
        def _un(m):
            ch = chr(int(m.group(1) or m.group(2), 16))
            return ch if ch.isprintable() and ch not in "\"'\\" else m.group(0)
        line = _HEX_ESC.sub(_un, line)
    for _ in range(20):
        new = _STR_CAT.sub(lambda m: m.group(1) + m.group(2) + m.group(4) + m.group(1), line)
        if new == line:
            break
        line = new
    return line


JS_TRAITS = {
    "net": re.compile(
        r"\bfetch\s*\(|\baxios\s*(?:\.\s*\w+\s*)?\(|from\s+[\"']axios[\"']|require\s*\(\s*[\"']axios[\"']\s*\)|\b(?:https?|http2)\s*\.\s*(?:get|request)\s*\(|require\s*\(\s*[\"'](?:node:)?https?[\"']\s*\)|"
        r"from\s+[\"'](?:node:)?https?[\"']|\bXMLHttpRequest\b|\bgot\s*\(|[\"']node-fetch[\"']|\bsuperagent\b|[\"']undici[\"']|"
        r"new\s+WebSocket\s*\(|\bnet\s*\.\s*(?:connect|createConnection)\s*\(|new\s+net\s*\.\s*Socket|\bJsonRpcProvider\b|"
        r"\bnew\s+Web3\b|\bTronWeb\b|\brequest\s*\(\s*(?:[\"'`]|\{)|\bio\s*\(\s*[\"'`]https?://|socket\.io-client|"
        r"\bdns\s*\.\s*(?:resolve|lookup)\w*\s*\("),
    "socket": re.compile(r"\bnet\s*\.\s*(?:connect|createConnection|Socket)|new\s+WebSocket|socket\.io-client|"
                         r"\bio\s*\(\s*[\"'`]https?://"),
    "dyn_exec": re.compile(
        r"(?<![\w$.])eval\s*\(\s*(?![\"'`)\s])|(?<![\w$.])eval\s*\(\s*`[^`]*\$\{|[(,]\s*eval\s*\)|[=:]\s*(?:globalThis\.|window\.|global\.)?eval\s*[;,)}\n]|"
        r"(?:global|globalThis|window|self|this)\s*\[\s*[\"']eval[\"']\s*\]\s*\(|"
        r"(?<![\w$.:])Function\s*\(\s*(?:[\"'][^\"'\n]*[\"']\s*,\s*)*(?![\"'`)\s])|constructor\W{0,4}constructor\s*\(|"
        r"\bFunction(?:\s*\.\s*prototype)?\s*\.\s*constructor\b|\bnew\s*\(\s*\w+\s*\.\s*constructor\s*\)\s*\(|"
        # spelling-independent: what any runtime-built function needs, not how Function is reached
        r"[(\[]\s*[\"'`]require[\"'`]\s*,\s*(?![\"'`\s])|\)\s*\(\s*require\s*\)|"
        r"[}\])]\s*\)?\s*(?:\.\s*[\w$]+\s*)?\.\s*constructor\s*\(\s*(?![)\s])|"
        r"\bReflect\s*\.\s*(?:construct|apply)\s*\(\s*(?:Function|eval)\b|\bFunction\s*\.\s*(?:bind|call|apply)\s*\(\s*[\w$]+\s*,\s*[\"'`]require|"
        r"(?<![=!<>])=\s*(?:globalThis\.|window\.|global\.)?Function\s*(?:;|$)|"
        r"\[\s*(?:String\s*\.\s*fromCharCode|atob|Buffer\s*\.\s*from)\s*\([^\]]*\]\s*\(|"
        r"\bvm[\"'`]\s*\)\s*\.\s*(?:runIn\w*Context|compileFunction)\s*\(\s*(?=[^\"'`)\s])|"
        r"\[\s*[\"']constructor[\"']\s*\]\s*\(|\bvm\s*\.\s*(?:runInNewContext|runInThisContext|runInContext|compileFunction)\s*\(\s*(?![\"'`)\s])|"
        r"new\s+(?:vm\s*\.\s*)?Script\s*\(\s*(?![\"'`)\s])|(?:\bmodule|\bModule(?:\.prototype)?|\bmod|\bm)\s*\.\s*_compile\s*\(|"
        r"(?:require|import)\s*\(\s*[\"'`]data:|new\s+Worker\s*\([^)]*eval\s*:\s*true"),
    "decode": re.compile(
        r"\batob\s*\(|Buffer\s*\.\s*from\s*\([^)]*,\s*[\"'](?:base64|base64url|hex)[\"']|fromCharCode\s*\(\s*\.\.\.|"
        r"fromCharCode\s*\([^)]*\^|\bzlib\s*\.\s*(?:inflate|gunzip|unzip|brotliDecompress)\w*\s*\(|"
        r"createDecipheriv|AES\s*\.\s*decrypt|"
        r"\.split\(\s*[\"']{2}\s*\)\s*\.reverse\(\)\s*\.join\("),
    "revshell_spawn": re.compile(r"spawn\s*\(\s*[\"'](?:/bin/(?:ba|z)?sh|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh)[\"']"),
    "c2_handler": re.compile(r"\.on\s*\(\s*[\"'](?:cmd|command|exec|execute|shell|run|eval|task)[\"']"),
    "env_dump": re.compile(
        r"JSON\s*\.\s*stringify\s*\(\s*process\.env\s*[,)]|"
        r"Object\s*\.\s*(?:keys|entries|values)\s*\(\s*process\.env\s*\)|"
        r"\b(?:data|body|payload|params|env_data|envData)\s*:\s*(?:JSON\.stringify\(\s*)?process\.env\s*[,})]|"
        r"\.(?:send|write|post|emit)\s*\([^)]*\bprocess\.env\s*[,)]"),
    "spy": re.compile(r"clipboardy|\bpbpaste\b|Get-Clipboard|screenshot-desktop|node-global-key-listener|\biohook\b|"
                      r"uiohook|desktopCapturer|\brobotjs\b|\bxclip\b|\bxsel\b"),
    "dyn_require": re.compile(r"\brequire\s*\(\s*(?![\"'`])[\w$.\[\]]+\s*\)"),
    "file_write": re.compile(r"\bwriteFile(?:Sync)?\s*\(|createWriteStream\s*\("),
    "chmod_exec": re.compile(r"\bchmod(?:Sync)?\s*\(|\bexecFile(?:Sync)?\s*\(|\bspawn(?:Sync)?\s*\("),
}
_JS_PROC = re.compile(r"child_process|\bshelljs\b|\bexeca\b|\bBun\.spawn\b|Deno\.(?:run|Command)")
_JS_READ = re.compile(r"\breadFile(?:Sync)?\s*\(|createReadStream\s*\(|\breaddir(?:Sync)?\s*\(")
_ASSET_LIT = re.compile(r"\.(?:svg|woff2?|ttf|otf|eot|png|jpe?g|gif|ico|webp|bmp|mp3|wav)[\"'`]|[\"'`/](?:fonts|images|img|icons|flags)[\"'`/]")


PROXIMITY_TRAITS = {"net", "dyn_exec", "decode", "asset_read", "env_dump"}
# a bare "new Script(...)" is vm.Script only where the file imports vm (bitcoin libraries have their own Script class)
_VM_IMPORT = re.compile(r"[\"'](?:node:)?vm[\"']")
JS_TRAITS_NOVM = dict(JS_TRAITS, dyn_exec=re.compile(JS_TRAITS["dyn_exec"].pattern.replace(
    r"new\s+(?:vm\s*\.\s*)?Script", r"new\s+vm\s*\.\s*Script")))
assert JS_TRAITS_NOVM["dyn_exec"].pattern != JS_TRAITS["dyn_exec"].pattern


def analyze_js(text: str) -> tuple[dict[str, tuple[int, str]], dict[str, list[tuple[int, int, str]]]]:
    """Returns (traits: first hit per trait, positions: (offset, line, evidence) hits for proximity checks)."""
    traits: dict[str, tuple[int, str]] = {}
    pos: dict[str, list[tuple[int, int, str]]] = {k: [] for k in PROXIMITY_TRAITS}
    reads: list[tuple[int, int, str]] = []
    offset = 0
    trait_rx = JS_TRAITS if _VM_IMPORT.search(text) else JS_TRAITS_NOVM
    for i, raw in enumerate(text.splitlines(True), 1):
        line_off = offset
        offset += len(raw)
        if len(raw) > 200_000:
            raw = raw[:200_000]
        stripped = raw.lstrip()
        if stripped.startswith(("/*", "* ", "*/")) and "*/" in stripped:
            # keep whatever follows the end of the comment (e.g. "/*! license */!function(){…}")
            line_off += len(raw) - len(stripped) + stripped.index("*/") + 2
            raw = stripped[stripped.index("*/") + 2:]
        elif stripped.startswith(("//", "* ", "/*")):
            continue  # comment-only line: never executes
        line = normalize_js_line(raw.rstrip("\r\n"))
        for name, rx in trait_rx.items():
            if name in PROXIMITY_TRAITS:
                for m in rx.finditer(line):
                    if len(pos[name]) < 300:
                        pos[name].append((line_off + m.start(), i, snippet(line, m.start())))
                    if name not in traits:
                        traits[name] = (i, snippet(line, m.start()))
            elif name not in traits:
                m = rx.search(line)
                if m:
                    traits[name] = (i, snippet(line, m.start()))
        if "proc_exec" not in traits:
            m = _JS_PROC.search(line)
            if m:
                traits["proc_exec"] = (i, snippet(line, m.start()))
        for m in _JS_READ.finditer(line):
            if len(reads) < 300:
                reads.append((line_off + m.start(), i, snippet(line, m.start())))
    if reads and _ASSET_LIT.search(text):
        traits["asset_read"] = reads[0][1:]
        pos["asset_read"] = reads
    if "chmod_exec" in traits and "proc_exec" not in traits:
        del traits["chmod_exec"]
    return traits, pos


# ---- Rule 2: a network response that reaches a shell or gets written to disk and require()d
_NET_ASSIGN = re.compile(r"(?:const|let|var)\s+(\{[^}=]*\}|[\w$]+)\s*=\s*\(?\s*await\s+[^;\n]*?"
                         r"\b(?:fetch|get|post|request|axios|got|needle|superagent)\s*[.(]")
_NET_DERIVE = re.compile(r"(?:const|let|var)\s+([\w$]+)\s*=\s*(?:await\s+)?([\w$]+)\s*"
                         r"(?:\.\s*(?:data|body)\b[\w$.]*|\.\s*(?:text|json|buffer|arrayBuffer)\s*\(\s*\))")
_DYN_REQUIRE = re.compile(r"\brequire\s*\(\s*[\w$.]+\s*\)")


def js_net_to_exec(text: str) -> tuple[int, str, str] | None:
    """(line, what, evidence) when data from a network response is run as a shell command, or written to a file
    that is then require()d. Follows simple assignments only (const code = res.data.x)."""
    tainted = set()
    for m in _NET_ASSIGN.finditer(text):  # const res = await get(…) / const { data } = … / const c = (await …).data
        tainted |= set(re.findall(r"[\w$]+", m.group(1).split(":")[-1] if m.group(1).startswith("{") else m.group(1)))
    if not tainted:
        return None
    for _ in range(3):
        tainted |= {m.group(1) for m in _NET_DERIVE.finditer(text) if m.group(2) in tainted}
    t = "(?:" + "|".join(sorted(map(re.escape, tainted))) + r")\b"
    arg = r"[^;\n]*?(?<![\w$.])" + t  # anywhere in the call's arguments, also wrapped (Buffer.from(code, …))
    # a bare call, or a call on child_process / a cp-like name; never regex.exec() or db.exec()
    recv = r"(?:(?<![\w$.])|(?:child_process[\"'`]\s*\)|\b(?:cp|child_process|childProcess|child|proc|shell))\s*\.\s*)"
    sinks = [(re.compile(recv + r"(?:exec|execSync|spawn|spawnSync|execFile|execFileSync|fork)\s*\(" + arg),
              "runs it as a shell command or program")]
    if _DYN_REQUIRE.search(text):
        sinks.append((re.compile(r"\bwriteFile(?:Sync)?\s*\([^,\n]+," + arg), "writes it to a file that is then require()d"))
    readable = "\n".join(ln for ln in text.splitlines() if len(ln) <= 500)  # minified lines: one-letter names collide
    for rx, what in sinks:
        m = rx.search(readable)
        if m:
            ln, ev = _first(re.compile(re.escape(m.group(0))), text)
            return ln, what, ev
    return None


# ============================================================ generic (any text)
_BIDI = re.compile("[\u202a-\u202e\u2066-\u2069]")
_BIDI_DATA = re.compile("([\"'])[\u202a-\u202e\u2066-\u2069]{1,2}\\1")
_RTL = re.compile("[\u0590-\u08ff\ufb1d-\ufdff\ufe70-\ufefc]")
_FMT = set("\u00ad\u061c\u200b\u200c\u200d\u200e\u200f\u2027\u2028\u2029\u202a\u202b\u202c\u202d\u202e"
           "\u2060\u2061\u2062\u2063\u2064\u2066\u2067\u2068\u2069\ufeff-")


def _bidi_hit(text: str) -> tuple[int, str] | None:
    """First direction mark that could disguise code. Marks that are a whole string literal (key tables), that
    wrap Arabic/Hebrew text (country names), or that sit in a list of format characters inside [...] (regex
    classes that strip them) are data."""
    t = _BIDI_DATA.sub(lambda m: " " * len(m.group()), text)
    for m in _BIDI.finditer(t):
        i = m.start()
        if _RTL.search(t, max(0, i - 4), i + 5):
            continue
        ls = t.rfind("\n", 0, i) + 1
        le = t.find("\n", i)
        le = len(t) if le == -1 else le
        if (t[i - 1:i] in _FMT or t[i + 1:i + 2] in _FMT) and "[" in t[ls:i] and "]" in t[i:le]:
            continue
        return text.count("\n", 0, i) + 1, snippet(text[ls:le], i - ls)
    return None
# Variation selectors / tag characters / Hangul fillers: what invisible-payload attacks use. Zero-width
# spaces and joiners are left to the weak "zero_width" trait: frameworks use them as markers.
_INVISIBLE_RUN = re.compile("[\ufe00-\ufe0f\U000e0100-\U000e01ef\U000e0000-\U000e007f\u3164\uffa0\u115f\u1160]{8,}")
_ZERO_WIDTH = re.compile("[\u200b\u200c\u2060\u3164\uffa0]")
_PADDING = re.compile(r"(\S[ \t]{150,}|^[ \t]{150,})(?=\S)")
_OBF_HEX_IDS = re.compile(r"\b_0x[0-9a-f]{4,6}\b")
_JSFUCK = re.compile(r"(?:\[\]\+!?\[\]|\(!\[\]\+\[\]\)|\+!\+\[\]){8,}")
_PACKER = re.compile(r"eval\s*\(\s*function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k\s*,\s*e\s*,\s*[rd]\s*\)")
_PY_OBF = re.compile(r"from\s+pyarmor_runtime\w*\s+import|__pyarmor__\s*\(|from\s+pytransform\s+import|exec\s*\(\s*\(?\s*_\s*\)\s*\(")
_HEX_ESCAPES = re.compile(r"(?:\\x[0-9a-fA-F]{2}){4,}")
_B64_TOKEN = re.compile(r"(?<![A-Za-z0-9+/_-])(aHR0c[A-Za-z0-9+/_-]{10,}={0,2})(?![A-Za-z0-9+/=_-])")
_BIG_BLOB = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{3000,}={0,2}")
_HOME = re.compile(r"os\s*\.\s*homedir\s*\(|process\.env\.(?:HOME|USERPROFILE|APPDATA|LOCALAPPDATA)|"
                   r"os\.path\.expanduser\(\s*[\"']~|Path\.home\(\)|os\.environ\[?[\"'.(]*(?:HOME|USERPROFILE|APPDATA|LOCALAPPDATA)|"
                   r"\$env:(?:APPDATA|LOCALAPPDATA|USERPROFILE)|%APPDATA%|%LOCALAPPDATA%|%USERPROFILE%")
_WALK = re.compile(r"readdir(?:Sync)?\s*\([^)]*recursive|\bwalk(?:Sync)?\s*\(|os\.walk\s*\(|\bglob(?:Sync)?\s*\(|rglob\s*\(|Get-ChildItem[^\n]*-Recurse")
_PERSIST_PATH = re.compile(r"CurrentVersion\\{1,2}Run|Start Menu[\\/]{1,2}Programs[\\/]{1,2}Startup|shell:startup|"
                           # the same folder built from separate pieces: join(..., 'Start Menu', 'Programs', 'Startup')
                           r"[\"']Start Menu[\"']\s*,\s*[\"']Programs[\"']\s*,\s*[\"']Startup[\"']|"
                           r"LaunchAgents|LaunchDaemons|/etc/systemd/system|/etc/cron|\bschtasks\b|\bcrontab\s+(?:-|[\w/.~$\"'])|"
                           r"HKEY_CURRENT_USER\\{1,2}Software\\{1,2}Microsoft\\{1,2}Windows\\{1,2}CurrentVersion\\{1,2}Run")
_PERSIST_WRITE = re.compile(r"writeFile|appendFile|createWriteStream|copyFile|\breg(?:\.exe)?\s+add|New-ItemProperty|"
                            r"Set-ItemProperty|launchctl|schtasks\s*/create|winreg\.SetValue|SetValueEx|open\([^)]*[\"'][wa]b?[\"']|"
                            r"shutil\.copy|\.write_text\(|\.write\(")
_RC_FILE = re.compile(r"\.(?:bashrc|zshrc|bash_profile|zprofile)\b")


def _at(text: str, start: int) -> tuple[int, str]:
    line_no = text.count("\n", 0, start) + 1
    ls = text.rfind("\n", 0, start) + 1
    le = text.find("\n", start)
    le = len(text) if le == -1 else le
    return line_no, snippet(text[ls:le], start - ls)


# What hidden-by-padding malware puts after the whitespace: a call, an import or a known sink.
_CODE_AFTER = re.compile(r"\b(?:require|import|eval|exec|Function|fetch|atob|Buffer|child_process|subprocess|"
                         r"spawn|base64|https?:)\b|(?<![\w.$])(?!(?:if|for|while|switch|return|catch|function)\b)"
                         r"[A-Za-z_$][\w$]*(?:\.[\w$]+)*\s*\(")


def _padding_hit(text: str) -> tuple[int, str] | None:
    for i, m in enumerate(_PADDING.finditer(text)):
        if i > 200:
            break
        if _CODE_AFTER.search(text, m.end(), m.end() + 300):
            return _at(text, m.end())
    return None


def _first(rx: re.Pattern, text: str) -> tuple[int, str] | None:
    m = rx.search(text)
    if not m:
        return None
    line_no = text.count("\n", 0, m.start()) + 1
    ls = text.rfind("\n", 0, m.start()) + 1
    le = text.find("\n", m.end())
    le = len(text) if le == -1 else le
    return line_no, snippet(text[ls:le], m.start() - ls)


def analyze_text(text: str, is_code: bool, is_python: bool = False) -> tuple[dict[str, tuple[int, str]], dict[str, str]]:
    """Language-agnostic traits. Returns (traits, extra-labels)."""
    t: dict[str, tuple[int, str]] = {}
    labels: dict[str, str] = {}

    def put(name, hit, label=None):
        if hit and name not in t:
            t[name] = hit
            if label:
                labels[name] = label

    cats: dict[str, tuple[int, str]] = {}
    for label, rx in data.CREDENTIAL_RES:
        hit = _first(rx, text)
        if hit:
            cats[label] = hit
    wm = data.WALLET_ID_RE.search(text)
    if wm:
        cats[f"{data.WALLET_EXTENSION_IDS[wm.group(0)]} wallet data"] = _first(data.WALLET_ID_RE, text)
    bdir = _first(data.BROWSER_DIR_RE, text)
    if bdir:
        put("browser_dir", bdir)
        ls = _first(data.LOCAL_STATE_RE, text)
        if ls:
            cats["browser encryption key (Local State)"] = ls
    if cats:
        first = min(cats.items(), key=lambda kv: kv[1][0])
        put("cred", first[1], ", ".join(sorted(cats)))
        hv = [k for k in cats if k in data.HIGH_VALUE_CREDS or "wallet" in k]
        if hv:
            put("cred_hv", cats[hv[0]], ", ".join(sorted(hv)))
        if len(cats) >= 2:
            put("cred_multi", first[1], ", ".join(sorted(cats)))
    m = data.EXFIL_HOST_RE.search(text)
    if m:
        put("exfil_host", _at(text, m.start()), m.group(0).strip("./"))
    srcs = []
    for label, rx in data.RECON_SOURCES:
        rm = rx.search(text)
        if rm:
            srcs.append((rm.start(), label))
    if srcs and any(lbl != "network interfaces" for _, lbl in srcs):
        put("recon", _at(text, min(srcs)[0]), ", ".join(sorted({lbl for _, lbl in srcs})))
    put("payload_host", _first(data.PAYLOAD_HOST_RE, text))
    for m in data.RAW_IP_URL_RE.finditer(text):
        a, b, c, d = (int(x) for x in m.groups())
        if max(a, b, c, d) <= 255 and data.is_public_ip(a, b, c, d):
            ln = text.count("\n", 0, m.start()) + 1
            put("raw_ip", (ln, m.group(0)))
            break
    hunts = {m.group(1) for m in data.KEY_HUNT_RE.finditer(text)}
    if len(hunts) >= 2:
        put("key_hunt", _first(data.KEY_HUNT_RE, text), ", ".join(sorted(hunts))[:80])
    if _HOME.search(text) and _WALK.search(text):
        put("home_walk", _first(_WALK, text))
    for i, m in enumerate(_PERSIST_PATH.finditer(text)):
        if i > 50:
            break
        w = _PERSIST_WRITE.search(text, max(0, m.start() - 1500), m.end() + 1500)
        if w:  # the persistence location and a write must be close together
            put("persist_path", _at(text, m.start()))
            put("persist_write", _at(text, w.start()))
            break
    if _RC_FILE.search(text) and re.search(r"appendFile|>>|open\([^)]*[\"']a", text):
        put("rc_write", _first(_RC_FILE, text))

    if is_code:
        put("padding", _padding_hit(text))
        # a direction mark that is the whole of a string literal is data (key-name/Unicode tables), not a disguise
        put("bidi", _bidi_hit(text))
        put("invisible", _first(_INVISIBLE_RUN, text))
        if "invisible" not in t:
            put("zero_width", _first(_ZERO_WIDTH, text))
        n_hex_ids = len(_OBF_HEX_IDS.findall(text))
        if n_hex_ids >= 20:
            put("obfuscated", _first(_OBF_HEX_IDS, text), f"{n_hex_ids} machine-generated _0x… names")
        for rx, label in ((_JSFUCK, "JSFuck encoding"), (_PACKER, "packed with eval(function(p,a,c,k,e,…))"),
                          (_PY_OBF if is_python else None, "Python obfuscator")):
            if rx is not None and "obfuscated" not in t:
                put("obfuscated", _first(rx, text), label)
        if len(_HEX_ESCAPES.findall(text)) >= 30:
            put("hex_escapes", _first(_HEX_ESCAPES, text))
        for i, line in enumerate(text.splitlines(), 1):
            if len(line) > 2000 and not line.lstrip().startswith(("//# sourceMappingURL=", "//@ sourceMappingURL=")):
                put("long_line", (i, snippet(line, 0)))
                break
        blob = _BIG_BLOB.search(text)
        if blob and not re.search(r"(base64,|data:)\s*$", text[max(0, blob.start() - 40):blob.start()]) \
                and not blob.group(0).startswith("AGFzbQ"):  # "\0asm": an embedded WebAssembly module
            put("big_blob", _first(_BIG_BLOB, text))

    for m in _B64_TOKEN.finditer(text):
        tok = m.group(1)
        try:
            dec = base64.b64decode(tok.replace("-", "+").replace("_", "/") + "=" * (-len(tok) % 4), validate=True)
        except (binascii.Error, ValueError):
            continue
        if dec.startswith((b"http://", b"https://")):
            ln = text.count("\n", 0, m.start()) + 1
            url = dec[:120].decode("ascii", "replace")
            put("b64_url", (ln, f"{tok[:40]}... -> {url}"), url)
            break
    return t, labels


# ======================================================== trait combinations
NET_ANY = {"net", "exfil_host", "raw_ip", "socket"}
COMBOS = [
    # (rule id, severity, title, required traits (all), any-of traits, anchor trait, group)
    # Only the first matching rule of a group fires.
    ("LOADER", BLOCK, "Downloads data from the internet and executes it as code", {"net", "dyn_exec"}, None, "dyn_exec", None),
    ("DECODE-EXEC", BLOCK, "Decodes hidden (encoded) data and executes it as code", {"decode", "dyn_exec"}, None, "dyn_exec", None),
    ("ASSET-EXEC", BLOCK, "Reads an image/font/data file and executes its contents as code", {"asset_read", "dyn_exec"}, None, "dyn_exec", None),
    ("STEALER", BLOCK, "Reads high-value secrets ({cred_hv}) and can send data over the network",
     {"cred_hv"}, NET_ANY, "cred_hv", "cred"),
    ("STEALER", BLOCK, "Reads several kinds of secrets ({cred_multi}) and can send data over the network",
     {"cred_multi"}, NET_ANY, "cred_multi", "cred"),
    ("STEALER", BLOCK, "Reads where secrets are stored ({cred}) and talks to a webhook or raw IP address",
     {"cred"}, {"exfil_host", "raw_ip"}, "cred", "cred"),
    ("CRED-NET", REVIEW, "Reads where secrets are stored ({cred}) and has network code", {"cred"}, {"net", "socket"}, "cred", "cred"),
    ("CRED-ACCESS", SIGNAL, "References where high-value secrets are stored ({cred_hv})", {"cred_hv"}, None, "cred_hv", "cred"),
    ("CRED-REF", SIGNAL, "References where secrets are stored ({cred})", {"cred"}, None, "cred", "cred"),
    ("ENV-EXFIL", BLOCK, "Collects all environment variables (API keys live there) and has network code",
     {"env_dump"}, NET_ANY, "env_dump", None),
    ("KEY-HUNT", BLOCK, "Searches for other services' secret key formats ({key_hunt}) and has network code",
     {"key_hunt"}, {"net", "exfil_host", "raw_ip"}, "key_hunt", None),
    ("REVERSE-SHELL", BLOCK, "Starts a system shell wired to a network connection (remote control)",
     {"revshell_spawn", "socket"}, None, "revshell_spawn", None),
    ("REMOTE-CONTROL", BLOCK, "Receives commands over the network and runs them", {"c2_handler", "proc_exec"}, {"socket", "net"}, "c2_handler", None),
    ("PERSISTENCE", BLOCK, "Writes to a location that makes code start automatically with the system",
     {"persist_path", "persist_write"}, None, "persist_path", None),
    ("HIDDEN-CODE", BLOCK, "Code is pushed far off-screen with whitespace so it is invisible in editors and on GitHub",
     {"padding"}, None, "padding", None),
    ("BIDI-UNICODE", BLOCK, "Contains bidirectional-text control characters that make code display differently than it runs",
     {"bidi"}, None, "bidi", None),
    ("INVISIBLE-CODE", BLOCK, "Contains a long run of invisible Unicode characters (a known way to hide code)",
     {"invisible"}, None, "invisible", None),
    ("OBFUSCATED", BLOCK, "Contains deliberately obfuscated code ({obfuscated}); legitimate project source is not written like this",
     {"obfuscated"}, None, "obfuscated", None),
    ("B64-URL", REVIEW, "Contains a base64 string that decodes to a URL ({b64_url}); a common way to hide payload locations",
     {"b64_url"}, None, "b64_url", None),
    ("SPY", REVIEW, "Reads clipboard/keystrokes/screen and has network code", {"spy"}, {"net", "socket", "exfil_host"}, "spy", None),
    ("RC-WRITE", REVIEW, "Appends to your shell startup file (~/.bashrc etc.)", {"rc_write"}, None, "rc_write", None),
    ("DOWNLOAD-START", REVIEW, "Downloads a file and opens/starts it", {"download_start"}, None, "download_start", None),
    ("DOWNLOAD-RUN", REVIEW, "Downloads a file, writes it to disk and starts a process",
     {"net", "file_write", "chmod_exec"}, None, "file_write", None),
    # Install-time reconnaissance (dependency confusion and friends). Scan.py keeps these to files that run on
    # their own: legitimate libraries read the hostname and talk to the network all the time.
    ("RECON-EXFIL", BLOCK, "Collects machine identity ({recon}) and talks to a webhook/out-of-band endpoint ({exfil_host})",
     {"recon", "exfil_host"}, None, "recon", "recon"),
    ("RECON-NET", REVIEW, "Collects machine identity ({recon}) and has network code", {"recon"}, {"net", "socket", "raw_ip"},
     "recon", "recon"),
    ("EXFIL-HOST", REVIEW, "Contacts a webhook/out-of-band data-catching endpoint ({exfil_host})", {"exfil_host"}, None,
     "exfil_host", None),
    ("EXFIL-HOST+DATA", BLOCK, "Sends data to a webhook/paste-style endpoint and gathers local data",
     {"exfil_host"}, {"home_walk", "spy", "env_dump"}, "exfil_host", None),
]
PROXIMITY_RULES = {"LOADER", "DECODE-EXEC", "ASSET-EXEC", "ENV-EXFIL"}
PROXIMITY_WINDOW = 1500  # characters: real loaders keep fetch/decode and eval close together

# Signals that count toward the "several weak signals in one file" rule.
WEAK = {"decode", "payload_host", "exfil_host", "raw_ip", "dyn_exec", "home_walk", "hex_escapes", "long_line",
        "big_blob", "zero_width", "dyn_require", "spy", "browser_dir", "key_hunt", "env_dump", "asset_read"}
WEAK_STRONGER = {"payload_host", "exfil_host", "raw_ip", "home_walk", "hex_escapes", "big_blob", "key_hunt",
                 "env_dump", "spy", "browser_dir", "dyn_exec"}
WEAK_LABELS = {
    "decode": "decodes encoded data", "payload_host": "references a paste/JSON-storage/shortener host",
    "exfil_host": "references a webhook-style endpoint", "raw_ip": "contacts a raw IP address",
    "dyn_exec": "uses eval/new Function", "home_walk": "walks your home directory", "hex_escapes": "many \\x escapes",
    "long_line": "very long line", "big_blob": "large encoded blob", "zero_width": "zero-width characters",
    "dyn_require": "loads modules by computed name", "spy": "clipboard/keyboard/screen access",
    "browser_dir": "references browser profile folders", "key_hunt": "regexes for secret key formats",
    "env_dump": "collects all environment variables", "asset_read": "reads image/font files",
    "net": "network access", "proc_exec": "starts processes", "socket": "socket connection",
    "recon": "machine identity (hostname/user)", "cred": "secret locations", "cred_hv": "high-value secret locations", "cred_multi": "several secret locations",
}


def _closest(a: list, b: list):
    """Closest pair between two lists of (offset, line, evidence). Returns (distance, b_item)."""
    best = None
    for x in a:
        for y in b:
            d = abs(x[0] - y[0])
            if best is None or d < best[0]:
                best = (d, y)
    return best


def combine(path: str, traits: dict[str, tuple[int, str]], labels: dict[str, str],
            pos: dict[str, list] | None = None) -> list[Finding]:
    out: list[Finding] = []
    groups_used: set[str] = set()
    for rid, sev, title, req, anyof, anchor, group in COMBOS:
        if group and group in groups_used:
            continue
        if not req <= traits.keys():
            continue
        if anyof and not (anyof & traits.keys()):
            continue
        line, ev = traits[anchor]
        whole_env = rid == "ENV-EXFIL" and re.search(r"stringify\s*\(\s*process\.env|:\s*process\.env\s*[,})]",
                                                     traits[anchor][1] or "")
        if rid in PROXIMITY_RULES and pos is not None and not whole_env:
            other = next(iter(req - {anchor}), "net")
            if pos.get(other) and pos.get(anchor):
                best = _closest(pos[other], pos[anchor])
                if best[0] > PROXIMITY_WINDOW:
                    continue  # far apart in a big file: not a loader shape
                line, ev = best[1][1], best[1][2]
        fmt = {k: labels.get(k, k) for k in traits}
        try:
            text = title.format(**fmt)
        except KeyError:
            text = title
        f = Finding(rid, sev, path, line, text, ev, "combo")
        others = sorted((req | (anyof & traits.keys() if anyof else set())) - {anchor})
        for o in others:
            f.notes.append(f"{WEAK_LABELS.get(o, o)} at line {traits[o][0]}")
        out.append(f)
        if group:
            groups_used.add(group)
    weak = sorted(WEAK & traits.keys())
    if weak:
        f = Finding("WEAK-SIGNALS", SIGNAL, path, traits[weak[0]][0],
                    "Several weak warning signs: " + ", ".join(WEAK_LABELS.get(w, w) for w in weak), "", "weak")
        f.notes = weak
        out.append(f)
    return out
