# repocheck

Check an untrusted repository **before** you open it in your editor, install it or run it.
Built for the "please clone and run my repo" attack: fake job-interview take-homes, fake
AI tools, freelance "fix this bug" projects.

`repocheck` never executes, installs or imports anything from the repository. Remote repos are
fetched with `git clone --no-checkout` and read straight from git's object store, so no working
tree is written and no hooks or submodules run.

## Usage

```
python -m repocheck https://github.com/someone/take-home-task
python -m repocheck path/to/already/cloned/folder
python -m repocheck <target> --offline     # skip dependency lookups
python -m repocheck <target> --verbose     # also show weak signals
python -m repocheck <target> --json        # machine-readable
```

Or `pip install -e .` and use the `repocheck` command. Python 3.11+, no dependencies.

Exit codes: `0` no known red flags, `1` review first, `2` don't run, `3` error.

## What the verdict means

| Verdict | Meaning |
|---|---|
| **DON'T RUN** | A high-confidence malicious pattern. Each finding points at a file and line with a plain explanation. |
| **REVIEW FIRST** | Something unusual that is sometimes legitimate. Read the listed lines before running anything. |
| **NO KNOWN RED FLAGS** | Nothing matched. Not a guarantee; see "Not covered" below. |

Every report also lists **what runs without you asking** (install hooks, folder-open tasks, agent
hooks) and **what runs when you start/build/test** (config files, entry points, their imports).

## How it decides

The tool is built around one invariant: malware in a repo needs a **trigger** (something that runs
automatically) and a **capability** (download, decode, execute, steal, persist), and it often adds
**concealment**.

1. **Trigger inventory.** It finds everything that auto-runs:
   - `package.json` lifecycle scripts and the scripts they call
   - framework config files (next/vite/tailwind/eslint…) and their imports
   - `.vscode/tasks.json` `folderOpen` tasks, and VS Code settings that point at repo files
   - devcontainer `initializeCommand`
   - `.claude/settings.json` hooks and MCP configs
   - git hooks, `.envrc`, `setup.py`, in-tree build backends, `conftest.py`
   - MSBuild Pre/PostBuild events, `build.rs`, Gradle, Composer scripts
2. **Loaders (code that brings malware in).** It flags network data or decoded hidden strings that
   flow into `eval`/`new Function`/`vm`/`exec`/`pickle`. In JS these must sit close together (real
   loaders do; big libraries don't). Python uses real taint tracking on the AST. It also covers
   shell download-and-execute cradles (`curl | sh`, `iex (iwr …)`, `powershell -enc`, LOLBins).
3. **Embedded malware (what it does).** It looks for code that:
   - reads high-value secrets (browser password stores, wallets, Keychain, messenger sessions) and has network code
   - dumps all environment variables to the network
   - hunts for other services' key formats
   - opens reverse shells or command channels
   - writes persistence (Run keys, Startup, LaunchAgents)
4. **Concealment.** It looks for:
   - code padded off-screen with whitespace
   - bidi/invisible Unicode
   - obfuscator output in source files
   - base64 strings that decode to URLs
   - "fonts/images" that are actually code
5. **Dependencies.** Offline, it checks:
   - git/URL dependencies
   - lockfile entries resolving to unexpected hosts
   - typo-shaped names (`expresss`)

   Online (default), it adds:
   - OSV known-malware (`MAL-`) advisories
   - packages missing from the registry
   - npm's security placeholders
   - low download counts, combined with install scripts or very new versions

   Only public package names and versions are sent.

Severity is adjusted by context. The same pattern is louder in a file that auto-runs and quieter
in an untriggered `test/` or `docs/` folder. Weak signals only surface when several appear
together in a file that runs.

## Testing without real malware

`tests/fixtures.py` holds the test repos **in memory**, as text that is never executed:
- 42 inert reproductions of documented techniques
- 33 legitimate look-alikes
- 3 known evasions

All URLs use the reserved `.invalid` TLD or documentation-only IP ranges, and every encoded payload
decodes to `print('inert…')`.

```
python tests/bench.py -v          # fixture benchmark
python -m unittest discover tests # same, as a test
python tests/real_repos.py        # false-alarm check on 20 popular real repos (fetched, never run)
```

Results at v0.1.0:

| Check | Result |
|---|---|
| Malicious fixtures detected | 34 / 34 (29 / 29 expected-block blocked) |
| Benign fixtures wrongly blocked | 0 / 25 |
| Known-evasion fixtures | 3 / 3 flagged for review (not blocked) |
| 20 popular repos (express, django, lodash, vite, langchain, puppeteer…) | 16 safe, 4 review, **0 blocked** |

The 4 real-repo reviews are three findings inside library test files and one genuine GitHub-hosted
dependency.

The fixtures were written alongside the rules, so treat the fixture score as a regression
suite, not an accuracy claim. The real-repo run is the honest false-alarm number, and the
next step is a larger, independently sourced malicious corpus (see below).

## Testing on real malware (off your machine)

`.github/workflows/eval.yml` runs the real-world evaluation in a **disposable GitHub-hosted VM**.
Nothing malicious ever touches your computer:

1. `eval/fetch_corpus.py` lists Datadog's human-triaged `malicious-software-packages-dataset`
   with a blob-less partial clone, which downloads file names only. It picks a random sample per bucket
   (npm/PyPI × malicious-intent/compromised, one version per package) and downloads only those
   zips. It also fetches the latest release of ~350 popular npm/PyPI packages as the benign set.
2. `eval/run_eval.py` scans every sample statically. No sample is installed or run.
3. The VM is destroyed. The downloadable report (`summary.md`, `results.json`) holds verdicts,
   rule ids and file paths, plus short evidence for *benign* false alarms only. It never holds
   malware code.

Run it from the repo's **Actions** tab → *real-malware-eval* → *Run workflow*, or:

```
gh workflow run eval.yml -f per_bucket=150 -f seed=1
gh run download --name eval-results-seed-1
```

Use a new `seed` for a fresh, unseen sample: tune on one seed and report on another, so the
numbers aren't overfitted. Dry-run the harness locally on the inert fixtures with
`python eval/run_eval.py --fixtures --out results`.

Do not lay the fixtures out on disk on Windows. Defender quarantines the fake folder-open task
as `Trojan:Script/MalTask.A`. That is a false positive on inert text, but it confirms the
pattern is worth detecting. Keep fixtures in memory.

### Real-package results (static, offline, GitHub-hosted VM)

467 randomly sampled real malicious npm/PyPI packages per seed, plus the latest release of 349
popular legitimate packages:

| | v0.1 (seed 1) | false-alarm tuning (seed 2) | + install-recon rules (fresh seed 3) | + install-hook rule (seed 3) | + big files run by hooks (seed 3) |
|---|---|---|---|---|---|
| Malicious detected (block or review) | 44.8% | 46.0% | 57.4% | 63.0% | **69.2%** |
| Malicious blocked | 33.4% | 34.0% | 41.3% | 45.6% | 51.0% |

False alarms, measured two ways:

| Legitimate packages | Tuning set (349) | Holdout 1 (342) | **Holdout 2 (549, never tuned on)** |
|---|---|---|---|
| Blocked | 0 | 0 (was 8 before it was used for tuning) | **7 (1.3%, 95% CI 0.6-2.6%)** |
| Any warning (block or review) | 14 (4.0%) | 29 (8.5%) | **26 (4.7%)** |

**Holdout 2 is the honest number.** Its 7 false blocks (scons, litellm, trl, hyperopt,
versioneer, figlet, @builder.io/qwik) have not been tuned on. Holdout 1 first showed
8 false blocks (2.3%, 9.1% any warning); those were fixed, so it now counts as tuning data.
Its 8 were tools whose normal job looks like malware: service/cron managers (pm2, ansible-core, salt; PERSISTENCE), module loaders
(monaco-editor, webdriverio; LOADER/DECODE-EXEC), job storage (apscheduler; pickle of
decoded data), and direction-changing Unicode kept as data (bandit, keyboard). None of them
is in a file that runs automatically.

How the detection gains were found: a code-free feature report of the misses (`--features`:
which API families and install-hook command words appear, never the code).
- Install scripts that read the hostname or username and phone home, or contact
  out-of-band "catcher" hosts: 139 of 516 misses on seeds 1-2.
- package.json-only packages whose install hook is a one-liner sending `$(whoami)`,
  `$(hostname)` or `/etc/passwd` to a server: 22 of 188 remaining misses on seed 2.
- No legitimate package (tuning or holdout) has either shape.

Caveats:
- These are registry packages, not "clone and run" repos.
- Files over 2 MB used to be skipped, so a postinstall running a 3-10 MB worm bundle
  (Shai-Hulud) went unseen. Big files that an install hook runs are now read in full:
  29 more samples caught on seed 3 (npm compromised 58.7% to 78.0%), no new false alarms.
  Most of the 29 are the same worm bundle, so this is one family, not 29 techniques.
- What is still missed (about 31%): compromised releases where a small injected payload
  sits inside a lot of legitimate code (PyPI compromised: 5/17), packages whose only
  change is a malicious dependency (needs the online lookup), and code that only runs on
  import, which looks like ordinary library code at this level of detail.

## Not covered (by design or not yet)

- **Payloads downloaded at runtime.** Only the code that fetches them is analysed.
- **Committed binaries.** They are flagged for review, but their contents are not analysed.
- **Logic that only misbehaves under specific conditions.** Date checks, server-side flags and
  VM detection hide behaviour from any static check.
- **Fetch and eval split across files.** The import graph is not yet used for data flow. These get
  a review, not a block, when the eval sits in an auto-run file.
- **Other languages.** Ruby, PHP, Go, Rust and Java code get only the language-agnostic checks.

## Next steps

1. Run the real-malware evaluation above and tune on what it misses. Add OpenSSF
   `malicious-packages` and published Contagious Interview repos as further corpora.
2. Cross-file data flow through the import graph (fixes known gap G01).
3. Optional LLM explainer for flagged lines only. Strip comments first, treat a refusal as
   suspicious, and never let it clear a rule hit.
4. Optional one-command sandbox run with no credentials present.
