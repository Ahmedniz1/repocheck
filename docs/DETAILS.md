# repocheck: how it works and how it is measured

Back to the [README](../README.md).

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

### Broad benchmark (bench v1): the headline numbers

From now on, headline numbers come from this fixed benchmark (`eval/big_eval.py`, workflow `big-eval`, 12 parallel VMs).

- **Malicious:** 6,268 scanned packages from two independent sources.
  - Datadog's dataset: all npm compromised (1,004), all PyPI malicious (1,816) and compromised (17), plus a random 2,000 of its ~12,800 npm malicious packages.
  - pypi_malregistry (ASE 2023 study): 1,431 packages that Datadog does not have.
- **Legitimate:** 1,867 packages: popular, holdout 1 and 2, and 320 small, obscure, long-lived npm/PyPI packages.
- **Split:** every sample examined during earlier tuning is *dev*. The rest are split 70/30 by a hash of the name. The *test* split is never tuned on, and its report shows only aggregates (no names), so it cannot leak into tuning.

| Test split (never tuned on) | baseline (66477e5) | v2 (import roots etc.) | now (+ long-line fix) |
|---|---|---|---|
| npm built to be malicious (575) | 60.7% | 61.2% | 61.2% |
| npm hijacked/compromised (171) | 83.6% | 83.6% | 83.6% |
| PyPI built to be malicious, Datadog (420) | 71.9% | 73.3% | 76.4% |
| PyPI, pypi_malregistry (408) | 78.7% | 79.7% | 90.4% |
| **All malware detected (1,574)** | **70.8%** (CI 68.5–73.0) | **71.7%** (CI 69.4–73.8) | **75.3%** (CI 73.1–77.4) |
| All malware blocked | 57.5% | 57.6% | 57.6% |
| Legitimate wrongly blocked (862) | 0.8% | 0.8% | 0.8% |
| Legitimate sent to review | 3.0% | 3.5% | 3.5% |

Dev split (4,694 malicious, 1,005 legitimate): 71.5% → 75.3% detected; 0 legitimate blocked; reviews 4.5% → 4.8%.

### Random legitimate packages and the second-opinion model (Dec 2026)

**15,000 random legitimate packages** (`eval/benign_big.py`, list in `eval/benign_picked.json`):
- uniform picks from all npm (4.8M) and PyPI (976k) names: 9,000 npm and 6,000 PyPI;
- each first published before 2025-06, with 2 or more releases, not deprecated, 5 MB or less, and no OSV
  malware report;
- tea.xyz spam dropped; 14,980 scanned, with the same 70/30 split.

The first scan wrongly blocked 0.4% (dev 38) and 0.3% (test 14). Fixing the clear rule mistakes halved that
to 0.2% (dev 19, test 11), with no loss of malware detection. The fixes:
- direction marks around Arabic/Hebrew text or inside regex classes are data;
- `new Script()` counts as code execution only when `vm` is imported;
- `node -e` with only a URL is not network code;
- unpickling downloaded data is a review, not a block;
- running the official `bootstrap.pypa.io` script is not a loader;
- scheduled tasks, and obfuscation in templates, are reviews when nothing runs the file.

**Second-opinion model** (`repocheck/ml.py`, trained by `eval/train_model.py`):
- logistic regression over code-free features (`repocheck/featurize.py`);
- used only when the rules call a package safe and it has code or an install hook;
- trained on dev rows only;
- identical feature vectors form a group, groups never straddle cross-validation folds, and each group's
  weight is shared by its members;
- threshold fixed by 5-fold out-of-fold scores at 0.5% extra reviews of dev legitimate packages.

Cross-validation on dev: 144 of 459 distinct rules-missed malware shapes are now reviewed.

| Test split | rules only | rules + model |
|---|---|---|
| npm built to be malicious (575) | 63.3% | 68.3% |
| npm hijacked/compromised (171) | 83.6% | 91.8% |
| PyPI, Datadog (420) | 76.4% | 84.8% |
| PyPI, pypi_malregistry (408) | 90.4% | 91.9% |
| **All malware detected (1,574)** | **76.0%** | **81.4%** (CI 79.4–83.2) |
| All malware blocked | 57.6% | 57.6% (the model never blocks) |
| Hand-picked legitimate sent to review (862) | 3.6% | 4.6% |
| Random legitimate sent to review (4,545) | 1.9% | 2.5% |

"Rules only" includes the npm raw-IP rules (SH-RAW-IP, SH-EXFIL-HOST, CHILD-IP), first measured on test here: npm
built-to-be-malicious went from 61.2% to 63.3%.

Changes measured:
- Small Python packages (15 files or fewer): modules run on `import` (24 of 42 earlier PyPI misses hid there).
- The Windows Startup-folder path counts even when it is built from pieces.
- Webhook and catcher hosts count in small packages.
- PACKED-PAYLOAD (review): a file that runs on install/import holds a 10 KB+ line of hex escapes, number lists,
  base64-like text, or mostly symbols (under 45% letters/digits), and the file writes or executes something.
  The first version missed because quoted escapes (`'\x41',`) are only ~55% escape characters, and one malregistry
  family packs setup.py into a symbol-heavy line. With both fixed it now fires on 64 test malware and 0 legitimate
  packages (also 0 of ~600 popular, holdout and small packages scanned locally).

The baseline and current intervals no longer overlap. The whole gain is from PyPI; npm is unchanged.

What the dev misses show:
- **Spam farms:** 195 of the 1,425 npm "malicious_intent" dev samples are spam with generated names (e.g. `name-food12-suffix`), probably with no harmful code. They are about 31% of npm misses.
- **npm rules added after this run (dev only, not yet test-measured):** install hooks that contact a bare public IP
  or run inline code against a callback host (SH-RAW-IP, SH-EXFIL-HOST), and small packages whose running file starts
  programs and hard-codes a public IP (CHILD-IP, public DNS resolvers excluded). They turn 23 of 30 targeted dev misses
  into reviews (+~1.5 points on npm dev) with 0 hits on popular, holdout and small legitimate packages scanned locally.
- **One very long line (npm):** the only warning sign in 232 npm misses; only about 80 of them are in a file that runs.
- **npm campaigns:** small 3-file packages (`*_z3n`, `elf-stats-*`) using child processes, base64 and package.json reads.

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

### Evasion set: unseen spellings of "run downloaded code" (Dec 2026)

The real-world benchmark only holds variants someone already caught. `tests/evasion.py` takes one inert loader
and rewrites only its execute step.

| Batch | Rules tuned on it? | Blocked |
|---|---|---|
| 23 known spellings | yes | 10/23 before, 23/23 now |
| 12 written after the rules | fixed after measuring | 7/12 first, 12/12 now |
| 8 written last ("fresh") | never | **5/8** |

The fresh batch is the honest figure for spellings the rules have not seen. It misses optional-call `eval?.()`,
`process.dlopen` of a written addon, and data passed through `.then()` callbacks. Two general rules did this:
- a function built from a string that is handed `require` counts as code execution however `Function` is reached;
- NET-TO-EXEC follows a network response into a shell call, or into a file write that is then `require()`d.

On the full benchmarks they changed nothing: malware test 81.4% detected (58.6% blocked), legitimate wrongly
blocked 0.24% random / 0.7% hand-picked. Real samples already used spellings the older rules caught. A unit test
keeps the first two batches blocked.
