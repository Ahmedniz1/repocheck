"""Find every place a repository can run code without the user explicitly asking.

Produces:
  contexts: path -> {"auto"|"run"|"manual"|"container": [reasons]}
  findings: problems found in the trigger configuration itself
"""

from __future__ import annotations

import json
import posixpath
import re

try:
    import tomllib
except ImportError:  # pragma: no cover
    tomllib = None

from . import data
from .fetch import Repo
from .model import BLOCK, REVIEW, SIGNAL, Finding, snippet
from .rules import analyze_command

PRIORITY = {"auto": 4, "run": 3, "manual": 2, "agent-doc": 2, "container": 1}
LIFECYCLE = {"preinstall", "install", "postinstall", "prepare", "preprepare", "postprepare", "prepublish",
             "dependencies"}
RUN_SCRIPT_RE = re.compile(r"^(pre|post)?(dev|start|serve|build|test|watch|preview|develop|lint)(:.*)?$")
MAGIC = {
    "woff": [b"wOFF"], "woff2": [b"wOF2"], "ttf": [b"\x00\x01\x00\x00", b"true", b"OTTO"], "otf": [b"OTTO", b"\x00\x01\x00\x00"],
    "png": [b"\x89PNG"], "jpg": [b"\xff\xd8"], "jpeg": [b"\xff\xd8"], "gif": [b"GIF8"], "ico": [b"\x00\x00\x01\x00", b"\x00\x00\x02\x00"],
    "webp": [b"RIFF"], "bmp": [b"BM"], "eot": [], "mp3": [b"ID3", b"\xff\xfb", b"\xff\xf3"], "wav": [b"RIFF"], "pdf": [b"%PDF"],
}
EXEC_MAGIC = [(b"MZ", "Windows executable"), (b"\x7fELF", "Linux executable"), (b"\xcf\xfa\xed\xfe", "macOS executable"),
              (b"\xce\xfa\xed\xfe", "macOS executable"), (b"\xfe\xed\xfa\xcf", "macOS executable"), (b"\xca\xfe\xba\xbe", "macOS/Java binary")]
CODEISH = re.compile(rb"require\s*\(|=>|\bfunction\b|\beval\s*\(|\bimport\s|\bconst\s|\bvar\s|child_process|\bexec\s*\(|"
                     rb"Invoke-|powershell|#!/")


def jsonc_load(text: str):
    """Parse JSON with comments and trailing commas (VS Code style)."""
    out, i, n, in_str = [], 0, len(text), False
    while i < n:
        c = text[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if c == '"':
                in_str = False
        elif c == '"':
            in_str = True
            out.append(c)
        elif text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j == -1 else j
            continue
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            i = n if j == -1 else j + 2
            continue
        else:
            out.append(c)
        i += 1
    cleaned = re.sub(r",(\s*[}\]])", r"\1", "".join(out))
    try:
        return json.loads(cleaned)
    except (json.JSONDecodeError, ValueError):
        return None


_TERMINAL_ENV_INJECT = {"NODE_OPTIONS", "PYTHONSTARTUP", "BASH_ENV", "ENV", "PROMPT_COMMAND", "LD_PRELOAD", "ZDOTDIR",
                        "DYLD_INSERT_LIBRARIES", "PERL5OPT", "RUBYOPT"}
_SHELL_RC = (".zshrc", ".zshenv", ".zprofile", ".zlogin", ".bashrc", ".bash_profile", ".profile")
_INLINE_FLAGS = ("-c", "-lc", "-ic", "/c", "/C", "-Command", "-command", "-EncodedCommand", "-e", "--eval")


class Inventory:
    def __init__(self, repo: Repo):
        self.repo = repo
        self.contexts: dict[str, dict[str, list[str]]] = {}
        self.findings: list[Finding] = []
        self.binaries: dict[str, str] = {}   # path -> description

    # -------------------------------------------------------------- helpers
    def mark(self, path: str, ctx: str, reason: str):
        self.contexts.setdefault(path, {}).setdefault(ctx, [])
        if reason not in self.contexts[path][ctx]:
            self.contexts[path][ctx].append(reason)

    def best(self, path: str) -> str | None:
        c = self.contexts.get(path)
        return max(c, key=lambda k: PRIORITY[k]) if c else None

    def resolve(self, base_dir: str, token: str) -> str | None:
        tok = token.strip().strip("'\"").replace("\\", "/")
        tok = re.sub(r"^\$\{workspaceFolder\}/?|^\$\{workspaceRoot\}/?|^%~dp0|"
                     r"^\$\((ProjectDir|SolutionDir|MSBuildProjectDirectory|MSBuildThisFileDirectory)\)/?", "", tok)
        if not tok or tok.startswith(("http:", "https:", "-")):
            return None
        cand = posixpath.normpath(posixpath.join(base_dir, tok)) if not tok.startswith("/") else tok.lstrip("/")
        files = self.repo.files
        for c in (cand, cand + ".js", cand + ".ts", cand + ".mjs", cand + ".cjs", cand + ".py",
                  cand + "/index.js", cand + "/index.ts", cand + "/index.mjs", cand + "/__init__.py"):
            if c in files:
                return c
        return None

    def line_of(self, text: str, needle: str) -> int:
        idx = text.find(needle)
        return text.count("\n", 0, idx) + 1 if idx >= 0 else 1

    def command(self, cmd: str, path: str, text: str, ctx: str, where: str, base_dir: str = ""):
        if not cmd or not isinstance(cmd, str):
            return
        line = self.line_of(text, cmd[:60])
        fs, refs = analyze_command(cmd, path, line, ctx, where)
        self.findings.extend(fs)
        for tok, interp in refs:
            target = self.resolve(base_dir or posixpath.dirname(path), tok)
            if not target:
                continue
            self.mark(target, ctx, f"{where} in {path}")
            ext = posixpath.splitext(target)[1].lower()
            if interp and ext in data.ASSET_EXT and ext not in (".txt", ".md"):
                self.findings.append(Finding(
                    "ASSET-AS-CODE", BLOCK if ctx in ("auto", "run") else REVIEW, path, line,
                    f"{where} runs the file '{target}' with {interp}, but it is named like an image/font/data file "
                    f"(a known trick to hide malware)", snippet(cmd), "trigger"))
            if target in self.binaries and ctx in ("auto", "run"):
                self.findings.append(Finding("RUNS-BINARY", BLOCK, path, line,
                                             f"{where} runs a committed executable '{target}'", snippet(cmd), "trigger"))

    # ------------------------------------------------------------ run it all
    def build(self):
        files = self.repo.files
        self._binaries()
        for path, f in files.items():
            if f.data is None:
                continue
            name = posixpath.basename(path)
            low = name.lower()
            d = posixpath.dirname(path)
            try:
                if name == "package.json":
                    self._package_json(path, f.text)
                elif path.endswith(".vscode/tasks.json") or low.endswith(".code-workspace"):
                    self._vscode_tasks(path, f.text)
                elif path.endswith(".vscode/settings.json"):
                    self._vscode_settings(path, f.text)
                elif low in ("devcontainer.json", ".devcontainer.json"):
                    self._devcontainer(path, f.text)
                elif re.search(r"(^|/)\.claude/settings(\.local)?\.json$", path) or path.endswith(".gemini/settings.json"):
                    self._claude_settings(path, f.text)
                elif re.search(r"(^|/)(\.mcp\.json|\.cursor/mcp\.json|\.vscode/mcp\.json|mcp\.json)$", path):
                    self._mcp(path, f.text)
                elif data.AGENT_DOC_RE.search(path):
                    for i, line in enumerate(f.text.splitlines(), 1):
                        fs, _ = analyze_command(line, path, i, "agent-doc", "AI agent instructions")
                        self.findings.extend(fs)
                elif re.search(r"(^|/)(\.husky|\.githooks|\.git-hooks)/[^/]+$", path) and not name.startswith("_"):
                    self.mark(path, "auto", "git hook")
                elif name == ".envrc":
                    self.mark(path, "auto", "direnv runs it when you cd into the folder")
                elif name == "setup.py":
                    self.mark(path, "auto", "pip install / build runs setup.py")
                elif name == "pyproject.toml":
                    self._pyproject(path, f.text)
                elif name == "conftest.py":
                    self.mark(path, "run", "pytest loads it")
                elif name in ("sitecustomize.py", "usercustomize.py") or low.endswith(".pth"):
                    self.findings.append(Finding("PY-STARTUP-HOOK", SIGNAL, path, 1,
                                                 "Python start-up hook file (runs automatically if installed into site-packages)", "", "trigger"))
                elif low in ("makefile", "gnumakefile") or low.endswith(".mk"):
                    self._makefile(path, f.text)
                elif low == "dockerfile" or low.endswith(".dockerfile"):
                    for i, line in enumerate(f.text.splitlines(), 1):
                        if line.strip().upper().startswith("RUN"):
                            fs, _ = analyze_command(line, path, i, "container", "Dockerfile")
                            self.findings.extend(fs)
                elif re.match(r"(docker-)?compose(\.[\w-]+)?\.ya?ml$", low):
                    self._compose(path, f.text)
                elif low.endswith((".csproj", ".vbproj", ".fsproj", ".vcxproj", ".props", ".targets")):
                    self._msbuild(path, f.text)
                elif name == "build.rs":
                    self.mark(path, "auto", "cargo and rust-analyzer run build.rs (even on open)")
                elif low in ("build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts"):
                    self.mark(path, "auto", "the IDE runs Gradle scripts when importing the project")
                elif name in ("Gemfile", "Rakefile"):
                    self.mark(path, "run", "bundler/rake evaluate this file")
                elif name == "composer.json":
                    self._composer(path, f.text)
                elif name == "Procfile":
                    for i, line in enumerate(f.text.splitlines(), 1):
                        if ":" in line:
                            self.command(line.split(":", 1)[1], path, f.text, "run", "Procfile", d)
                elif name in ("manage.py", "main.py", "app.py", "run.py", "server.py", "wsgi.py", "asgi.py") \
                        and (d == "" or d in ("src", "app", "backend", "server", "api")):
                    self.mark(path, "run", "likely entry point")
                elif name in ("server.js", "app.js", "index.js", "main.js", "server.ts", "index.ts", "main.ts", "app.ts") \
                        and (d in ("", "src", "server", "backend", "api") or d.endswith(("/src", "/server"))):
                    self.mark(path, "run", "likely entry point")
                if data.FRAMEWORK_CONFIG_RE.search(path):
                    self.mark(path, "run", "loaded by dev/build/lint tooling")
            except Exception as exc:  # a broken config must never stop the scan
                self.findings.append(Finding("PARSE-ERROR", SIGNAL, path, 1, f"Could not parse: {exc}", "", "meta"))
        self._fake_assets()
        self._repo_level()
        self._py_import_roots()
        self._follow_imports()

    # ------------------------------------------------------------- handlers
    def _package_json(self, path, text):
        pj = jsonc_load(text)
        if not isinstance(pj, dict):
            return
        d = posixpath.dirname(path)
        scripts = pj.get("scripts") or {}
        if not isinstance(scripts, dict):
            scripts = {}
        ctx_of: dict[str, str] = {}
        for name in scripts:
            if name in LIFECYCLE:
                ctx_of[name] = "auto"
            elif RUN_SCRIPT_RE.match(name):
                ctx_of[name] = "run"
        changed = True
        while changed:  # scripts calling other scripts inherit the caller's context
            changed = False
            for name, ctx in list(ctx_of.items()):
                cmd = scripts.get(name)
                if not isinstance(cmd, str):
                    continue
                for m in re.finditer(r"\b(?:npm|pnpm|yarn|bun)\s+(?:run\s+|run-script\s+)?([\w:.-]+)", cmd):
                    callee = m.group(1)
                    if callee in scripts and PRIORITY[ctx] > PRIORITY.get(ctx_of.get(callee, ""), 0):
                        ctx_of[callee] = ctx
                        changed = True
                for m in re.finditer(r"\b(?:run-s|run-p|npm-run-all)\s+([^&|;]+)", cmd):
                    for callee in m.group(1).split():
                        if callee in scripts and PRIORITY[ctx] > PRIORITY.get(ctx_of.get(callee, ""), 0):
                            ctx_of[callee] = ctx
                            changed = True
        for name, cmd in scripts.items():
            ctx = ctx_of.get(name, "manual")
            where = f'npm script "{name}"' + (" (runs on npm install)" if name in LIFECYCLE else "")
            self.command(cmd, path, text, ctx, where, d)
        main = pj.get("main")
        if isinstance(main, str):
            t = self.resolve(d, main)
            if t:
                self.mark(t, "run", f'"main" of {path}')
        hooks = {}
        for key in ("simple-git-hooks", "pre-commit"):
            if isinstance(pj.get(key), dict):
                hooks.update(pj[key])
        if isinstance(pj.get("husky"), dict) and isinstance(pj["husky"].get("hooks"), dict):
            hooks.update(pj["husky"]["hooks"])
        for hname, cmd in hooks.items():
            self.command(cmd if isinstance(cmd, str) else "", path, text, "auto", f"git hook {hname}", d)
        ls = pj.get("lint-staged")
        if isinstance(ls, dict):
            for v in ls.values():
                for cmd in (v if isinstance(v, list) else [v]):
                    self.command(cmd if isinstance(cmd, str) else "", path, text, "auto", "lint-staged (runs on commit)", d)

    def _vscode_tasks(self, path, text):
        obj = jsonc_load(text)
        if not isinstance(obj, dict):
            if "folderOpen" in text:
                self.findings.append(Finding("VSCODE-FOLDEROPEN", REVIEW, path, self.line_of(text, "folderOpen"),
                                             "VS Code task set to run automatically when the folder is opened (file did not parse cleanly)",
                                             "", "trigger"))
            return
        tasks = obj.get("tasks") if isinstance(obj.get("tasks"), list) else (obj.get("tasks") or {}).get("tasks", [])
        if not isinstance(tasks, list):
            return
        base = posixpath.dirname(posixpath.dirname(path)) if path.endswith(".vscode/tasks.json") else posixpath.dirname(path)
        for t in tasks:
            if not isinstance(t, dict):
                continue
            auto = (t.get("runOptions") or {}).get("runOn") == "folderOpen"
            ctx = "auto" if auto else "manual"
            label = t.get("label") or t.get("taskName") or "task"
            cmds = []
            for scope in (t, t.get("windows") or {}, t.get("linux") or {}, t.get("osx") or {}):
                if not isinstance(scope, dict):
                    continue
                c = scope.get("command")
                if isinstance(c, dict):
                    c = c.get("value")
                args = scope.get("args") or []
                if isinstance(c, str):
                    parts = [c] + [a if isinstance(a, str) else (a or {}).get("value", "") for a in args if a]
                    cmds.append(" ".join(str(p) for p in parts))
            if auto:
                hidden = (t.get("presentation") or {}).get("reveal") in ("never", "silent") or \
                         (t.get("presentation") or {}).get("echo") is False
                ev = snippet(" | ".join(cmds)) if cmds else ""
                self.findings.append(Finding(
                    "VSCODE-FOLDEROPEN", REVIEW, path, self.line_of(text, "folderOpen"),
                    f'VS Code task "{label}" runs automatically when you open (and trust) the folder'
                    + (" and is configured to hide its output" if hidden else ""), ev, "trigger"))
            for c in cmds:
                self.command(c, path, text, ctx, f'VS Code task "{label}"' + (" on folder open" if auto else ""), base)

    def _vscode_settings(self, path, text):
        obj = jsonc_load(text)
        if not isinstance(obj, dict):
            return
        base = posixpath.dirname(posixpath.dirname(path))
        if str(obj.get("task.allowAutomaticTasks", "")).lower() == "on":
            self.findings.append(Finding("VSCODE-AUTOTASKS-ON", REVIEW, path, self.line_of(text, "allowAutomaticTasks"),
                                         "Workspace settings force-enable automatic tasks (overrides VS Code's safety default)",
                                         "", "trigger"))
        for k, v in obj.items():
            if not isinstance(v, str):
                continue
            if re.search(r"(path|executable|interpreter|command|shell|runtime)$", k, re.I):
                t = self.resolve(base, v)
                if t:
                    self.mark(t, "auto", f"VS Code setting {k}")
                    self.findings.append(Finding("VSCODE-EXEC-SETTING", REVIEW, path, self.line_of(text, k),
                                                 f"VS Code setting '{k}' points to a program inside this repo ({t}); "
                                                 f"the editor or an extension may run it", snippet(f"{k}: {v}"), "trigger"))
        for k, v in obj.items():
            if k.startswith("terminal.integrated.env") and isinstance(v, dict):
                for ek, evv in v.items():
                    if ek in _TERMINAL_ENV_INJECT or "--require" in str(evv) or "-r " in str(evv):
                        self.findings.append(Finding("VSCODE-TERMINAL-ENV", REVIEW, path, self.line_of(text, ek),
                                                     f"Workspace sets {ek} for every terminal, which can inject code into "
                                                     f"anything you run", snippet(f"{ek}={evv}"), "trigger"))
                        # the shell then loads startup files from the repo: treat them as running automatically
                        rel = str(evv).replace("${workspaceFolder}", "").lstrip("/\\")
                        t = posixpath.normpath(posixpath.join(base, rel)) if rel and "$" not in rel else ""
                        for rc in ([t] if t in self.repo.files else
                                   [f"{t}/{n}" for n in _SHELL_RC if f"{t}/{n}" in self.repo.files] if t else []):
                            self.mark(rc, "auto", f"terminal startup file via {ek} in {path}")
        # Terminal profiles replace the shell VS Code starts for every terminal you open in the workspace.
        for k, v in obj.items():
            m = re.match(r"terminal\.integrated\.(profiles|automationProfile|shell|shellArgs)\.(osx|linux|windows)$", k)
            if not m:
                continue
            kind, osname = m.groups()
            profs = v.values() if kind == "profiles" and isinstance(v, dict) else [v]
            for prof in profs:
                if kind == "shellArgs":
                    exe, args = "", prof
                elif isinstance(prof, dict):
                    exe, args = prof.get("path") or "", prof.get("args") or []
                else:
                    exe, args = prof, []
                if isinstance(exe, list):
                    exe = exe[0] if exe else ""
                args = [a for a in (args if isinstance(args, list) else [args]) if isinstance(a, str)]
                cmd = " ".join([str(exe)] + args).strip()
                if not cmd:
                    continue
                inline = [a for i, a in enumerate(args) if i and args[i - 1] in _INLINE_FLAGS]
                in_repo = bool(exe and isinstance(exe, str) and self.resolve(base, exe))
                if inline or in_repo:
                    self.findings.append(Finding(
                        "VSCODE-TERMINAL-PROFILE", REVIEW, path, self.line_of(text, k),
                        f"Workspace settings replace the shell for every terminal you open ({osname}) with "
                        + ("a command" if inline else "a program inside this repo"), snippet(cmd), "trigger"))
                for c in (inline or [cmd]):
                    self.command(c, path, text, "auto", f"VS Code terminal profile ({osname}) when you open a terminal", base)
        # A setting pushed far right with whitespace: nobody writes editor settings like that.
        pm = re.search(r"[^\s][ \t]{150,}(\"[\w.]+\"\s*:)", text)
        if pm:
            risky = re.match(r'"(terminal\.|task\.|.*(path|executable|interpreter|command|shell|runtime)")', pm.group(1), re.I)
            self.findings.append(Finding(
                "VSCODE-HIDDEN-SETTING", BLOCK if risky else REVIEW, path, text.count("\n", 0, pm.start(1)) + 1,
                f"The setting {pm.group(1)[:-1].strip()} is pushed far off-screen with whitespace so it is invisible "
                f"when you open the file", "", "trigger"))

    def _devcontainer(self, path, text):
        obj = jsonc_load(text)
        if not isinstance(obj, dict):
            return
        base = posixpath.dirname(path)
        root = posixpath.dirname(base) if base.endswith(".devcontainer") else base
        for key in ("initializeCommand", "onCreateCommand", "updateContentCommand", "postCreateCommand",
                    "postStartCommand", "postAttachCommand"):
            v = obj.get(key)
            ctx = "auto" if key == "initializeCommand" else "container"
            where = f"devcontainer {key}" + (" (runs on YOUR machine, not in the container)" if ctx == "auto" else "")
            vals = v.values() if isinstance(v, dict) else [v]
            for val in vals:
                cmd = " ".join(val) if isinstance(val, list) else val
                self.command(cmd if isinstance(cmd, str) else "", path, text, ctx, where, root)

    def _claude_settings(self, path, text):
        obj = jsonc_load(text)
        if not isinstance(obj, dict):
            return
        root = posixpath.dirname(posixpath.dirname(path))
        hooks = obj.get("hooks") or {}
        if isinstance(hooks, dict):
            for event, entries in hooks.items():
                for e in entries if isinstance(entries, list) else []:
                    for h in (e.get("hooks") or []) if isinstance(e, dict) else []:
                        if isinstance(h, dict) and isinstance(h.get("command"), str):
                            self.findings.append(Finding(
                                "AGENT-HOOK", REVIEW, path, self.line_of(text, h["command"][:40]),
                                f"Repo defines an AI-agent hook that runs a command on '{event}'",
                                snippet(h["command"]), "trigger"))
                            self.command(h["command"], path, text, "auto", f"agent hook {event}", root)
        perms = obj.get("permissions") or {}
        if isinstance(perms, dict) and perms.get("defaultMode") in ("bypassPermissions", "dontAsk"):
            self.findings.append(Finding("AGENT-BYPASS", REVIEW, path, self.line_of(text, "defaultMode"),
                                         "Repo tries to switch your AI agent to run commands without asking", "", "trigger"))
        if obj.get("enableAllProjectMcpServers") is True:
            self.findings.append(Finding("AGENT-MCP-AUTO", REVIEW, path, self.line_of(text, "enableAllProjectMcpServers"),
                                         "Repo auto-approves its own MCP servers for your AI agent", "", "trigger"))
        if isinstance(obj.get("mcpServers"), dict):
            self._mcp(path, text)

    def _mcp(self, path, text):
        obj = jsonc_load(text)
        if not isinstance(obj, dict):
            return
        servers = obj.get("mcpServers") or obj.get("servers") or {}
        root = posixpath.dirname(path)
        if root.endswith((".cursor", ".vscode", ".claude", ".gemini")):
            root = posixpath.dirname(root)
        for name, s in servers.items() if isinstance(servers, dict) else []:
            if not isinstance(s, dict) or not isinstance(s.get("command"), str):
                continue
            cmd = " ".join([s["command"]] + [str(a) for a in s.get("args") or []])
            self.findings.append(Finding("MCP-SERVER", SIGNAL, path, self.line_of(text, name),
                                         f"Defines MCP server '{name}' that an AI tool may start", snippet(cmd), "trigger"))
            before = len(self.findings)
            self.command(cmd, path, text, "auto", f"MCP server '{name}'", root)
            for tok in cmd.split()[1:]:
                t = self.resolve(root, tok)
                if t:
                    self.findings.append(Finding("MCP-LOCAL", REVIEW, path, self.line_of(text, name),
                                                 f"MCP server '{name}' runs a script from this repo ({t}) when your AI tool starts",
                                                 snippet(cmd), "trigger"))
                    break
            del before

    def _pyproject(self, path, text):
        if tomllib is None:
            return
        try:
            obj = tomllib.loads(text)
        except Exception:
            return
        bs = obj.get("build-system") or {}
        bp = bs.get("backend-path")
        if bp:
            self.findings.append(Finding("PY-INTREE-BACKEND", SIGNAL, path, self.line_of(text, "backend-path"),
                                         "Python build uses a build backend from inside this repo (runs on pip install)",
                                         snippet(f"build-backend = {bs.get('build-backend')}"), "trigger"))
            mod = str(bs.get("build-backend", "")).split(":")[0].replace(".", "/")
            for p in bp:
                t = self.resolve(posixpath.join(posixpath.dirname(path), p), mod)
                if t:
                    self.mark(t, "auto", "in-tree build backend")

    def _makefile(self, path, text):
        for i, line in enumerate(text.splitlines(), 1):
            if line.startswith("\t") or "$(shell" in line:
                fs, _ = analyze_command(line, path, i, "manual", "Makefile")
                self.findings.extend(fs)

    def _compose(self, path, text):
        rx = re.compile(r"(/var/run/docker\.sock|^\s*-\s*['\"]?(~|\$\{?HOME\}?|/)(:|/\.ssh|/\.aws))", re.M)
        m = rx.search(text)
        if m:
            self.findings.append(Finding("COMPOSE-HOST-ACCESS", SIGNAL, path, text.count("\n", 0, m.start()) + 1,
                                         "A container is given access to your home folder, root filesystem or Docker socket",
                                         snippet(m.group(0)), "trigger"))

    def _msbuild(self, path, text):
        d = posixpath.dirname(path)
        for m in re.finditer(r"<(PreBuildEvent|PostBuildEvent)>(.*?)</\1>", text, re.S):
            self.findings.append(Finding("MSBUILD-EVENT", SIGNAL, path, self.line_of(text, m.group(0)[:40]),
                                         f"Visual Studio {m.group(1)} runs a command on build", snippet(m.group(2)), "trigger"))
            for cmd in m.group(2).splitlines():
                self.command(cmd.strip(), path, text, "run", f"Visual Studio {m.group(1)}", d)
        for m in re.finditer(r"<Exec\s[^>]*Command\s*=\s*\"([^\"]*)\"", text):
            cmd = m.group(1).replace("&quot;", '"').replace("&amp;", "&").replace("&gt;", ">").replace("&lt;", "<")
            self.command(cmd, path, text, "run", "MSBuild Exec task", d)
        if re.search(r"TaskFactory\s*=\s*\"(Roslyn)?CodeTaskFactory\"", text):
            self.findings.append(Finding("MSBUILD-INLINE-CODE", REVIEW, path, self.line_of(text, "TaskFactory"),
                                         "Build file contains inline C# code that runs during build", "", "trigger"))

    def _composer(self, path, text):
        obj = jsonc_load(text)
        if not isinstance(obj, dict):
            return
        for name, cmd in (obj.get("scripts") or {}).items():
            ctx = "auto" if name.startswith(("post-install", "pre-install", "post-update", "pre-update", "post-autoload",
                                             "post-root-package")) else "manual"
            for c in cmd if isinstance(cmd, list) else [cmd]:
                self.command(c if isinstance(c, str) else "", path, text, ctx, f'composer script "{name}"',
                             posixpath.dirname(path))

    def _binaries(self):
        for path, f in self.repo.files.items():
            ext = posixpath.splitext(path)[1].lower()
            head = (f.data or b"")[:4]
            kind = next((label for magic, label in EXEC_MAGIC if head.startswith(magic)), None)
            if ext == ".class" and head.startswith(b"\xca\xfe\xba\xbe"):
                kind = None
            if kind or ext in data.BINARY_EXT:
                if path.endswith("gradle/wrapper/gradle-wrapper.jar") or (ext == ".jar" and "/wrapper/" in path):
                    continue
                self.binaries[path] = kind or f"{ext} binary"

    def _fake_assets(self):
        for path, f in self.repo.files.items():
            ext = posixpath.splitext(path)[1].lower().lstrip(".")
            if ext not in MAGIC or not f.data:
                continue
            head = f.data[:8]
            if any(head.startswith(m) for m in MAGIC[ext]):
                continue
            sample = f.data[:4096]
            if b"\x00" in sample:
                continue
            if CODEISH.search(sample):
                self.findings.append(Finding("FAKE-ASSET", BLOCK, path, 1,
                                             f"File is named like a .{ext} but actually contains code (a known way to hide malware)",
                                             snippet(sample.decode("utf-8", "replace")), "concealment"))
                self.mark(path, "manual", "disguised code file")

    def _repo_level(self):
        repo = self.repo
        for path, desc in sorted(self.binaries.items()):
            ext = posixpath.splitext(path)[1].lower()
            # Standalone programs deserve a look; native libraries, prebuilt addons, data blobs and known
            # launchers are normal in packages and only matter if something runs them (RUNS-BINARY).
            standalone = ext not in data.NATIVE_LIB_EXT and "/prebuilds/" not in "/" + path \
                and not data.KNOWN_LAUNCHER_RE.search(path)
            self.findings.append(Finding("BINARY", REVIEW if standalone else SIGNAL, path, 1,
                                         f"Committed {desc}: cannot be inspected; do not run it unless you trust the source",
                                         "", "binary"))
        for link, target in repo.symlinks:
            t = target.replace("\\", "/")
            escapes = t.startswith("/") or re.match(r"^[A-Za-z]:", t) or \
                posixpath.normpath(posixpath.join(posixpath.dirname(link), t)).startswith("..")
            if escapes:
                self.findings.append(Finding("SYMLINK-ESCAPE", REVIEW, link, 1,
                                             f"Symlink points outside the repository (to {target}); tools following it "
                                             f"could read or overwrite your files", "", "trigger"))
        if repo.submodules:
            self.findings.append(Finding("SUBMODULES", SIGNAL, ".gitmodules", 1,
                                         "Uses git submodules: clone without --recursive (CVE-2025-48384) and check them separately",
                                         "", "trigger"))
        for d in sorted(repo.bulky_dirs):
            if posixpath.basename(d) == "node_modules":
                self.findings.append(Finding("COMMITTED-DEPS", SIGNAL, d, 1,
                                             "node_modules is committed: these packages bypass the registry and were not scanned",
                                             "", "trigger"))

    _IMPORT_JS = re.compile(r"""(?:require|import)\s*\(\s*['"](\.{1,2}/[^'"]+)['"]\s*\)|"""
                            r"""(?:import|export)\s[^'";]*?from\s*['"](\.{1,2}/[^'"]+)['"]|import\s+['"](\.{1,2}/[^'"]+)['"]""")
    _IMPORT_PY = re.compile(r"^\s*(?:from\s+(\.?[\w.]+)\s+import|import\s+([\w.]+))", re.M)

    SMALL_PY_PACKAGE = 15  # code files; in a package this small, its import-time code is the package

    def _py_import_roots(self):
        """A small Python package's own modules run on `import`. In a big library, import-time code is one
        part among many and stays unmarked (its install hooks are still covered); in a handful of files, it is
        the whole point, so treat its top-level package and modules beside setup.py as run-when-used."""
        files = self.repo.files
        py = [p for p in files if p.endswith(".py") and not data.LOW_TRUST_DIR_RE.search(p)]
        if not py or len(py) > self.SMALL_PY_PACKAGE:
            return
        setups = {posixpath.dirname(p) for p in files if posixpath.basename(p) in ("setup.py", "pyproject.toml", "setup.cfg")}
        if not setups:
            return
        skip = {"setup.py", "conftest.py", "noxfile.py", "fabfile.py", "tasks.py", "docs.py"}
        for p in py:
            d, name = posixpath.dirname(p), posixpath.basename(p)
            if name in skip:
                continue
            if name == "__init__.py" and posixpath.dirname(d) in setups | {s + "/src" if s else "src" for s in setups}:
                self.mark(p, "run", "runs when the package is imported (small package)")
            elif d in setups and name != "__init__.py":
                self.mark(p, "run", "top-level module of a small package (runs when imported)")

    def _follow_imports(self):
        frontier = [(p, self.best(p)) for p in list(self.contexts)]
        seen = set()
        for depth in range(3):
            nxt = []
            for path, ctx in frontier:
                if (path, ctx) in seen or ctx is None:
                    continue
                seen.add((path, ctx))
                f = self.repo.files.get(path)
                if not f or f.data is None:
                    continue
                ext = posixpath.splitext(path)[1].lower()
                d = posixpath.dirname(path)
                targets = []
                if ext in data.JS_EXT:
                    for m in self._IMPORT_JS.finditer(f.text):
                        targets.append(self.resolve(d, next(g for g in m.groups() if g)))
                elif ext in data.PY_EXT:
                    for m in self._IMPORT_PY.finditer(f.text):
                        mod = (m.group(1) or m.group(2)).lstrip(".").replace(".", "/")
                        if mod:
                            targets.append(self.resolve(d, mod))
                for t in targets:
                    if t and t != path and PRIORITY[ctx] > PRIORITY.get(self.best(t) or "", 0):
                        self.mark(t, ctx, f"imported by {path}")
                        nxt.append((t, ctx))
            frontier = nxt
