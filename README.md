# repocheck

**Check an untrusted repo or package before you open, install or run it.**

A new freelance client sends you their project: "can you fix this bug?" Or someone shares a "cool AI tool". You clone it,
open it in VS Code, and run `npm install`. By then it may already have run code on your machine: a
`postinstall` hook, a VS Code task that runs on folder open, a config file that a dev server loads.

`repocheck` reads the repo **without running anything from it**. It tells you what would run automatically
and whether any of that code looks malicious.

![repocheck demo](docs/demo.gif)

▶ [Watch the full demo with sound (MP4, 46 s)](docs/demo.mp4)

## Quick start

No install needed if you have [uv](https://docs.astral.sh/uv/):

```
uvx --from git+https://github.com/Ahmedniz1/repocheck repocheck https://github.com/someone/client-project
```

Or install it once with pip or pipx (Python 3.11+, no dependencies):

```
pipx install git+https://github.com/Ahmedniz1/repocheck
repocheck https://github.com/someone/client-project      # a git URL: fetched safely, never checked out
repocheck ./folder-you-already-cloned                  # a local folder
```

Options: `--offline` (skip dependency lookups), `--verbose` (also show weak signals), `--json`, `--branch <name>`.

Try it on the two inert examples in this repo:

```
repocheck examples/fake-client-project   # DON'T RUN
repocheck examples/clean-app            # NO KNOWN RED FLAGS
```

(Scanning this whole repo reports DON'T RUN: that is the inert `examples/fake-client-project`, working as intended.)

## What you get

| Verdict | Exit code | Meaning |
|---|---|---|
| **DON'T RUN** | 2 | A high-confidence malicious pattern, with file, line and a plain explanation. |
| **REVIEW FIRST** | 1 | Something unusual that is sometimes legitimate. Read the listed lines first. |
| **NO KNOWN RED FLAGS** | 0 | Nothing matched. Not a guarantee. |

Every report also lists **what runs without you asking** (install hooks, VS Code folder-open tasks, agent
hooks) and **what runs when you start, build or test** (config files, entry points and what they import).

## How it works

Every check is deterministic static analysis: no trained model, no LLM, no sandbox. Nothing from the
target is executed, installed or imported. Git URLs are fetched with `git clone --no-checkout` and read
from git's object store, so no working tree is written and no git hooks or submodules run.

1. **Map what runs.** Each file gets a context:
   - **auto:** runs by itself, such as npm install hooks, `setup.py`, VS Code `runOn: folderOpen` tasks and
     coding-agent hooks.
   - **run:** runs when you start, build or test, such as `package.json` scripts, framework configs like
     `next.config.js` or `tailwind.config.js`, entry points, and their imports.
   - **manual** or **none:** everything else.
2. **Check the code that runs:**
   - shell-command rules (pipe-to-shell, encoded PowerShell, reverse shells, sending your username or
     hostname out);
   - JavaScript pattern checks and a Python syntax-tree analysis;
   - a dependency check: known-malicious versions from OSV, and dependencies from git URLs or tarballs.
3. **Combine before blocking.** A capability alone is not enough. A block needs **when it runs × what it
   can do × whether it hides**:
   - when it runs: auto or run;
   - what it can do: steal credentials, send data out, download and execute, persist;
   - whether it hides: obfuscation, packed payloads.

   This keeps false alarms on normal projects rare.

It has no known-bad lists of packages or hashes: new malware has to be caught by how it behaves.

## How well it works

Measured in disposable GitHub-hosted VMs (no malware ever touches a dev machine):
- **6,268 real malicious packages** from Datadog's malicious-packages dataset and pypi_malregistry;
- **1,867 legitimate packages**;
- **285 real GitHub repos** from an infected-repo campaign.

The headline numbers come from a 30% test split that was never used for tuning.

| | Detected (block or review) | Blocked |
|---|---|---|
| npm, built to be malicious (575) | 61% | 46% |
| npm, hijacked real packages (171) | 84% | 62% |
| PyPI, two sources (828) | 83% | 65% |
| **All malware (1,574)** | **75%** (95% CI 73–77%) | **58%** |
| **Legitimate packages wrongly blocked (862)** | | **0.8%** (3.5% sent to review) |

Infected GitHub repos (PolinRider campaign): **26 of 26 blocked**, with 2 false blocks among 259 clean repos.

Details, per-rule numbers and how the benchmark is built: [docs/DETAILS.md](docs/DETAILS.md).

## What it does not catch

- Payloads downloaded at runtime: only the code that fetches them is checked.
- Committed binaries: flagged for review, but not analysed.
- Logic that only misbehaves under specific conditions (dates, server-side flags, VM detection).
- Ruby, PHP, Go, Rust and Java get only the language-agnostic checks.

Treat **NO KNOWN RED FLAGS** as "nothing obvious", not "safe". Open untrusted projects in a container or
VM when you can, and keep VS Code's Workspace Trust on (Restricted Mode).

## Development

```
python -m unittest discover tests     # inert fixtures: malicious-looking patterns that do nothing
uvx --with pillow --with numpy --with imageio-ffmpeg python docs/make_demo.py   # re-render demo.mp4 + demo.gif
```

The benchmark runs only in GitHub Actions (`.github/workflows/big-eval.yml`). `eval/big_eval.py` refuses to
download samples anywhere else.

## License

MIT
