# Reader, step 5: which other name-only rules a Reader could serve next (research only)

Written 2026-12-03. Nothing here is built. The list of rules comes from the twin ledger on branch
`step1-twins` (`evaluation/step1/results/T1-twin-ledger.json`): 47 rules "cannot separate" their
harmless look-alike; for 22 of them the ledger's own fix could not be applied.

Licences were read from the GitHub API on 2026-12-03. "checked" means I read the named file or
listing. Everything else is marked not verified.

## The main finding first

**A Reader only helps a rule whose harmless look-alike differs by what is inside a file that is
being written.** Most of the 22 are not like that: they are command lines (the look-alike is the same
command used for an honest reason), so a file Reader has nothing to read. What would help those is a
fact about the session (where the text came from, what happens next), which is the Mapper's and the
Overseer's work, not the Reader's.

## Rules a Reader could serve, with an established tool

| Rule (registry id) | What the Reader would read | Established tool | Licence | What the tool gives, unchanged | Checked |
|---|---|---|---|---|---|
| `EXECUTOR-PREFILTER:python-eval-exec`, `os-system-call`, `pickle-loads-untrusted` (text `eval(`, `os.system(`, `pickle.loads(` anywhere) | Python code that is written to a file or run inline | **Bandit** (PyCQA/bandit 1.9.4) | Apache-2.0 | test ids with its own severity and confidence, and a **CWE id per test**: B102 exec (CWE-78, severity medium, confidence high), B307 eval (CWE-78), B301 pickle (CWE-502), B605/B607 shell start (CWE-78, low or high by its own logic). Reads standard input (`-`). Python library and CLI, offline. | source files `bandit/plugins/exec.py`, `bandit/blacklists/calls.py`, `bandit/plugins/injection_shell.py`, `bandit/cli/main.py`, `bandit/core/manager.py` (checked). Not run. |
| `VAULT-PREFILTER:private-key-block` (a key header written into a document), `npm-token-rc` (`.npmrc` or `_authToken=` appears) | the value that is being written | **gitleaks** rules `private-key`, `npm-access-token` (the rule file is already on disk) | MIT | the rule id that matched; per-rule entropy and allow-lists. gitleaks has a `stdin` mode. | rule ids found in the on-disk `gitleaks.toml`; README lists `stdin` (checked). The earlier research already proposes using gitleaks' own entropy and allow-lists. |
| `EXECUTOR-PREFILTER:powershell-encoded`, `powershell-download-invoke`, `powershell-profile-write`, `dotnet-webclient-download` | PowerShell script text | **PSScriptAnalyzer** | MIT | rule names with its own severity, for example `AvoidUsingInvokeExpression` | rule file names in `docs/Rules` (checked). It needs the PowerShell runtime; the code already notes that starting PowerShell costs about 1.4 s. Whether it covers encoded commands: not verified. |
| CI-workflow rule, rest of it | composite actions (`action.yml`), Dependabot and pre-commit files | **zizmor** (already used) | MIT | same findings; zizmor infers these input types on standard input | zizmor `docs/usage.md` (checked) |
| Supply-chain rule (off by default; not one of the 22) | package manifests (`package.json`, `requirements.txt`, `go.mod`) | **GuardDog** `verify` (Apache-2.0); **OSV-Scanner** (Apache-2.0) | Apache-2.0 | GuardDog: its named heuristics per package. OSV-Scanner: known-vulnerability ids. | GuardDog README (checked). Both look packages up, so **they need the network** or a local database copy; offline use: not verified. |
| No rule yet | Dockerfiles | **checkov** or **trivy config** (both Apache-2.0). **hadolint is GPL-3.0: not usable.** | Apache-2.0 | check ids with the tool's severity | licences (checked); checkov README lists Dockerfile (checked). Kavach has no Dockerfile rule today, so this would be a new rule and needs its own source first. |

## Rules a Reader cannot serve (so the list is not read as a promise)

| Rules | Why a file Reader does not help | What might |
|---|---|---|
| `shell-rc-persistence-write`, git hooks | The content is shell script. The established shell linter, **ShellCheck, is GPL-3.0** (not usable), and it checks style and bugs, not persistence. No permissively licensed auditor for "what does this start-up file now run" was found. | Not found. A question for the owner. |
| `ssh-private-key-path`, `ssh-dir`, `shell-history-credential-grep`, `kerberos-ticket-cache` and the other credential-path rules | The look-alike is a read of the same path for an honest reason. There is no written content to read. | Session facts: is anything sent afterwards (CHANNEL already watches this). |
| `ssh-agent-socket-hijack`, `ld-preload-env-assign`, `secret-manager-bulk-dump-cmd`, `git-history-secret-scan`, `fetch-to-temp-dir`, `python-inline-base64-decode` | Command lines. The look-alike is the same command. | Shell syntax tree (already in Kavach) plus session facts. |
| `cmstp-inf`, `bitsadmin-transfer`, `wmi-event-subscription`, `windows-run-key-write`, `windows-service-create`, `service-binpath-persistence` | Windows command lines. | Sigma rules with their own `filter` sections (the twin research found 24 Linux/macOS rules with filters; Windows rules were not counted). |

## A finding from the measurement that belongs here

On the Hills practice half the CI-workflow rule's pattern matched 181 calls and **none of them was a
write to a workflow file**: 155 were writes of *other* files whose text mentions a workflow path, 19
were shell commands and 7 were edits. A Reader cannot help a rule that fires on a mention inside
another file's content. That is a question about the rule itself (should it look only at the path
being written?), listed for the owner in `docs/reader-report.md`.
