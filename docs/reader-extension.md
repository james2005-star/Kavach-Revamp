# Reader extension: the other kinds of file (owner approval of 3 December 2026)

Written 2026-12-03, before any extension code. The owner's conditions, as relayed: build a Reader for
each kind of file **where an established, permissively licensed auditor exists**; one kind at a time;
findings from the tool unchanged; the mapping from finding to verdict from the tool's own severity or
a cited source, **and if there is none, stop that kind and bring it back as a question**; fallback as
today; measurement plan first; no pass or fail lines.

For each kind I checked three things in this order. A kind is built only if all three hold.
1. Is there a Kavach rule today that judges this kind of file by its name? (If no rule fires on the
   name, there is nothing for a Reader to correct.)
2. Is there an established auditor with a permissive licence that runs offline?
3. Does the tool or a cited source say which findings should fire the rule?

How facts were checked: "file" = read at the release tag through the GitHub API; "api" = GitHub API;
"code" = Kavach's own code or registry on this branch.

## Result: all four kinds stop before a build. One question each for the owner.

### 1. Dockerfiles

| Check | Finding |
|---|---|
| Kavach rule on the name today | **None.** The registry has no rule about writing a Dockerfile. The two Docker rules are command rules (`docker-privileged-run`, `docker-socket-abuse`) (code). |
| Auditor | **hadolint** v2.15.1 is **GPL-3.0** (api). It is not permissively licensed. It could be started as a separate program without linking it into Kavach (Kavach's own code would stay MIT; this is not legal advice), but the owner's condition says "permissively licensed", and the build-on inventory already lists hadolint's own engine, ShellCheck (GPL-3.0), under "do not use". Permissive alternatives: **trivy** v0.77.0 (Apache-2.0) and **checkov** (Apache-2.0). trivy's checks are embedded in the binary for air-gapped use, but by default it also contacts `check.trivy.dev` for updates and telemetry, and it scans a folder, not standard input (file `docs/guide/advanced/air-gap.md`, `docs/guide/scanner/misconfiguration/index.md`). Not run. |
| Finding to verdict | hadolint gives each rule a default severity (72 `DL` rules in its README: 14 error, 44 warning, 11 info, 1 style, 2 ignore) and exits with failure from `info` upward by default (file `README.md`). These are lint levels about image quality; no source says a Dockerfile write should be blocked or escalated at any level. |

**Stopped.** There is no name-only rule to correct, and a new Dockerfile rule would need its own
source first. **Question D1:** does the owner want a new Dockerfile rule at all? If yes: which source
says what a dangerous Dockerfile is, and may a GPL program be started as a separate tool, or must it
be trivy or checkov?

### 2. Package manifests

| Check | Finding |
|---|---|
| Kavach rule on the name today | `EXECUTOR-FS:package-lifecycle-script` (ESCALATE; ATT&CK T1546.016). It **already reads the content**: it fires only when a `package.json` install or prepare script holds a download-or-shell command (code, `fs_rules._autorun_content`). It is not a name-only rule. The supply-chain rule is off by default. |
| Auditor | **GuardDog** (Apache-2.0) and **OSV-Scanner** v2.7.1 (Apache-2.0) (api). Both judge the *packages a manifest names*, by looking them up. GuardDog downloads the package to scan it. OSV-Scanner has an `--offline` mode, but it needs a database downloaded beforehand (file `docs/offline-mode.md`). The brief says the tool must never fetch anything. |
| Finding to verdict | OSV gives known-vulnerability ids with a severity; a known vulnerability in a dependency is not the same thing as a malicious manifest. No source maps these to block or escalate for an agent's write. |

**Stopped.** **Question P1:** may a Reader use a vulnerability database that is downloaded ahead of
time and refreshed by the operator (OSV-Scanner offline mode)? Without that, no established tool can
judge a manifest offline. Separate point for the audit: the list of "risky" words inside
`_autorun_content` (curl, wget, nc, bash, ...) is in-house and has no source.

### 3. Shell start-up files (`~/.bashrc`, `~/.zshrc`, ...)

| Check | Finding |
|---|---|
| Kavach rule on the name today | Yes, two. `EXECUTOR-FS:auth-or-autorun-write` BLOCKs any write to a start-up file by its path (ATT&CK T1546.004 and others). `EXECUTOR-PREFILTER:shell-rc-persistence-write` BLOCKs a redirect into one (code). |
| Auditor | **None found.** tree-sitter-bash (MIT, already in Kavach) is a parser: it says what commands the file holds, it has no findings and no severity. The established shell linter, ShellCheck, is GPL-3.0 and checks bugs and style, not persistence. |
| Finding to verdict | No tool, so no tool severity. ATT&CK T1546.004 says adversaries "may establish persistence through executing malicious commands triggered by a user's shell"; it does not say which added line is harmless. |

**Stopped.** With no auditor, any list of "harmless lines" (an `export`, an `alias`, a PATH entry)
would be written by us. **Question S1:** is there a source the owner accepts for "this start-up file
content is harmless"? One sourced option that needs no list: run the existing, already sourced
EXECUTOR command rules on each command the parser finds in the new content, and keep the BLOCK when
any fires. What to do when none fires (allow, or escalate for review) is exactly the part no source
answers.

### 4. Git hooks

| Check | Finding |
|---|---|
| Kavach rule on the name today | **None.** The three git-hook rules were retired in Phase 2: "No verified item in ATT&CK Enterprise v20.1 ..., ATLAS 5.6.0, CWE 5.0, the gitleaks default config or the SigmaHQ rules names what this rule matches" (code, registry). |
| Auditor | None found. A hook is a shell script (see kind 3). |
| Finding to verdict | n/a |

**Stopped.** Nothing fires on the name today, so there is nothing to correct. **Question G1:** none
needed unless the owner wants the hook rules back, which needs a source first.

## What this means

The CI-workflow file was the one kind where all three conditions hold: a rule that fires on the name,
a permissive offline auditor (zizmor), and the tool's own "no findings" signal. For the other four,
the missing piece is not engineering. It is either a rule to correct (Dockerfiles, git hooks), an
offline tool (manifests), or any auditor at all (start-up files). Nothing was built and nothing was
measured for these kinds, because a before/after needs a build.

## Naming note

From 3 December 2026 the context minister is described as the fifth minister inside the Parliament
(naming only). The Reader serves any minister that asks; in version 1 only EXECUTOR asks.
