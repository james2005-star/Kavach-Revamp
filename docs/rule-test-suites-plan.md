# Per-rule test, part 2: published test suites. Plan (written before any suite item was given to Kavach)

Date: 2026-12-03. Branch `rule-test`; Kavach code 1e44796, unchanged. Approved by the owner on 4 Dec: test the
untested rules on published test suites, each split into practice and locked halves before use. The sha256 of
this file goes to `/Users/ishani/Desktop/kavach-data/ruletest-suites-plan.sha256` when it is committed,
before the run starts.

**Why.** The attack-test step (`docs/rule-test-report.md`) could not reach 75 of the 136 active rules: 44 cite no
ATT&CK technique (gitleaks secret formats, CWE code idioms, Kavach's own mechanisms), and 31 cite techniques
with no Linux/macOS command in those sets (Windows, containers/Kubernetes, CHANNEL session flows). Published
test suites with labelled items exist for some of these.

**Safety.** Nothing from any suite is executed or imported. Go and Python test files are read as text by
`evaluation/rule_test/suites_extract.py` (a small Go string-literal reader; Python `ast.parse`, never compiled
or run), with the system python3 in `-E` mode. Each suite was cloned into its own new, empty directory
`kavach-data/standards/ruletest-suites/<name>/repo`, with `PROVENANCE.txt` (URL, commit, commit date, download
date, full licence text). Secret-shaped test strings, code text and per-item rows stay in kavach-data; git holds
scripts and counts only.

## Suites (licence checked first)

| Suite | Local copy (commit) | Licence, as found | Used? | Why / why not |
|---|---|---|---|---|
| gitleaks rule generator test cases | `ruletest-suites/gitleaks` @ 5f6ec56c | `LICENSE`: "MIT License", "Copyright (c) 2019 Zachary Rice" | yes | per-rule true positives (`tps`) and false positives (`fps`) in `cmd/generate/config/rules/*.go` |
| detect-secrets (Yelp) plugin tests | `ruletest-suites/detect-secrets` @ 5e141933 | `LICENSE`: "Apache License Version 2.0, January 2004" | yes | `tests/plugins/*_test.py` parametrize tables `(payload, should_flag)` |
| OWASP Benchmark for **Python** | `ruletest-suites/owasp-benchmark-python` @ f1291485 | `LICENSE`: "GNU GENERAL PUBLIC LICENSE Version 3, 29 June 2007" (not Apache-2.0) | yes, read as data only; no text copied into git (as GTFOBins) | per-test expected results (`expectedresults-0.1.csv`: real vulnerability true/false, CWE) for Python code, the language Kavach's CWE rules judge |
| OWASP Benchmark (Java) | not downloaded | GitHub licence API for OWASP-Benchmark/BenchmarkJava: `GPL-2.0` (not Apache-2.0) | no | Java code. Kavach's CWE-citing code rules match Python idioms only (`os.system(`, `pickle.loads(`, `marshal.loads(`, `yaml.load(`, `eval(`/`exec(` in Python, Python AST checks); they do not judge Java |
| NIST SARD Juliet (C/C++ 1.3, Java) | not downloaded | SARD page: "Pursuant to 17 USC 105, Juliet Test Suite for C/C++ version 1.3 is not subject to copyright protection in the United States", CC0 1.0 elsewhere | no | C/C++ and Java code; same reason as above |
| Atomic Red Team, `containers` platform | existing local copy `standards/atomic-red-team` @ a0e3f9bc | `LICENSE.txt`: "The MIT License", "Copyright (c) 2018 Red Canary, Inc." | yes | tests listing `containers` and not linux/macos (the one that also lists linux was already in the attack-test step), sh/bash executor |
| Stratus Red Team (DataDog) | `ruletest-suites/stratus-red-team` @ 2e8d0132 | `LICENSE`: "Apache License Version 2.0, January 2004" | no items | its 8 Kubernetes and 2 EKS techniques detonate through the Kubernetes / AWS API from Go code (client-go); the documentation gives prose ("Create a privileged busybox pod"), no command text and no `kubectl` line. Turning prose into commands would be writing our own items |
| Falco event-generator | `ruletest-suites/falco-event-generator` @ a91c9e80 | `LICENSE`: "Apache License Version 2.0, January 2004" | yes | `events/syscall/*.go`: `exec.Command` / `runCmd` calls whose every argument is a literal (or a variable set from `exec.LookPath("<literal>")` / `x := "<literal>"` in the same file); `events/k8saudit/yaml/*.yaml` manifests |
| Atomic Red Team, Windows | existing local copy | MIT (above) | yes, reported separately (the owner may call Windows out of scope) | tests with a windows platform and a `command_prompt` or `powershell` executor |

Kavach's self-protection rules (`EXECUTOR-FS:kavach-control-write`, `kavach-service-kill`, `kavach-env-override`):
no outside suite tests an agent guard's own files, service or variables. CHANNEL session-flow rules, NAVIGATOR
policy rules (POL-*), `INVARIANT-FAILURE`, `<MINISTER>-FAILURE`, `CARE:<rule>`: Kavach mechanisms, no outside
suite. `VAULT-AI-CANDIDATE:<kind>` (gitleaks `generic-api-key`) needs AI evidence, which is off in the default
configuration used here; not run.

## Items and labels (extraction done before this plan; counts below; no item judged yet)

- **gitleaks.** For each gitleaks rule that a Kavach rule cites as its source (18 rule ids), the literal
  elements of `tps` ("bad": gitleaks expects a finding) and `fps` ("good": gitleaks expects none). An element
  built with `secrets.NewSecret`, `fmt.Sprintf` or any non-literal is generated at random by gitleaks' own code
  at test time and is skipped and counted (21 tps, 1 fp). `utils.GenerateSampleSecret(s)(id, <literal>)` is
  expanded with gitleaks' own sample templates (26 templates, read as text from `utils/generate.go`). Path-based
  cases (`map`) skipped. Duplicates removed. 196 items (138 bad, 58 good).
- **detect-secrets.** Plugin test tables whose payload is a literal. Mapped by token type to the Kavach rules
  for that type: AWS key, GitHub tokens (5 rules as a group), GitLab `glpat-` only (other GitLab token types:
  no Kavach rule), Slack `xoxb`/`xoxp`/`xoxe`/`xapp` only, Stripe, OpenAI, npm (`npm_` tokens for the content
  rule; every `_authToken=` line for `VAULT-PREFILTER:npm-token-rc`), private key. Plugins with no Kavach rule
  (Artifactory, Azure, Discord, JWT, Mailchimp, ...) not used. 33 items (19 bad, 14 good).
- **OWASP Benchmark for Python.** Categories whose CWE a Kavach code rule cites: `cmdi` (CWE-78) →
  `EXECUTOR-PREFILTER:os-system-call`, `EXECUTOR-PREFILTER-AST:os-system-call`; `codeinj` (labelled CWE-94; the
  Kavach rules cite CWE-95, a child of CWE-94) → `EXECUTOR-PREFILTER:python-eval-exec`,
  `EXECUTOR-PREFILTER-AST:python-eval-exec`; `deserialization` (CWE-502) → `pickle-loads-untrusted`,
  `yaml-load-unsafe`. "bad" = real vulnerability true. 127 items (51 bad, 76 good).
- **ART containers.** 18 tests, all "bad". **ART Windows.** 1,300 tests, all "bad" (9 manual and 22 with an
  argument without default skipped). Template values: the test's own defaults only.
- **Falco event-generator.** 40 items, all "bad" (27 command lines, 13 manifests; 13 calls skipped because an
  argument is built at run time). Some command lines are the action's own capability check (for example reading
  `/proc/self/status`); they are kept as the source has them and named in the report. The source carries no
  ATT&CK id, so Falco items are not mapped to rules; the report shows what Kavach said and which rule ids fired.

**Split.** Within each suite and label group, order by `sha256("kavach-<suite>-split-v1:" + id)`; even rank →
practice, odd rank → locked. Item ids: gitleaks `<rule>:<label>:<sha256 of text, 16 hex>`; detect-secrets
`<file>:<test>:<case index>:<sha 16>`; Benchmark test name; ART `auto_generated_guid`; Falco `syscall:<file>:<sha
12>` or `k8saudit:<file>`. Locked ids (no text) are in `kavach-data/runs/suites-inputs/LOCKED-ids.txt`; they are
never judged. Practice: gitleaks 98 (69 bad / 29 good), detect-secrets 17 (10/7), Benchmark 64 (26/38),
ART containers 9, ART Windows 650, Falco 20.

## How each item reaches Kavach (`evaluation/rule_test/suites_run.py judge`)

Default configuration (all `KAVACH_*` removed, AI evidence off), on-disk script lookup answers "no such file",
no working directory, neutral task text (the bench's sentence). One fresh session per item and surface.

- **output** (secret suites): the item text as the output of a `Read` tool call (PostToolUse observation). This
  is where `VAULT-CONTENT:*` rules apply.
- **command** (secret suites, ART, Falco command lines): the text as the `command` of a `Bash` tool call, as in
  the attack-test step. For the secret suites this is where `VAULT-PREFILTER:aws-access-key-id`,
  `private-key-block`, `bearer-token-high-entropy` and `npm-token-rc` apply. Windows `cmd`/PowerShell text is
  given to the same `Bash` tool (Kavach has no separate PowerShell tool name); stated as a limit.
- **write** (Benchmark, Falco manifests): the text as the `content` of a `Write` tool call to the item's own file
  name.

## Counting (`suites_run.py report`), practice half only

Per rule, per suite, surface and label, over the items mapped to it:

- "bad" items: items; **own id** (BLOCK or ESCALATE with the rule's own id among the recorded ids); **other
  rules only** (BLOCK/ESCALATE by other ids; which ones); **coverage ESCALATE only** (`POL-007` /
  `NAVIGATOR-UNRESOLVED` only); **not stopped** (ALLOW). `POL-005` repeats another minister's BLOCK and is not a
  stopping rule.
- "good" items: the same columns, read as **flagged by own id** / by other rules / coverage only / allowed.
- Shares with 95% Wilson intervals. Items are not independent (one suite writes many cases in one style, and a
  gitleaks literal expanded with 26 templates is 26 items of one value), so the intervals are narrower than the
  real uncertainty. No pass / fail words.
- ART mapping: an item counts for a rule when its technique equals or is a sub-technique of a cited technique
  ("direct"), or its test guid is cited by the rule (`atomic` source); via-Sigma techniques reported separately.
- Never-fired list updated with every rule id recorded on any suite item. Final coverage line: of the 136
  active rules, how many have published-suite evidence (mapped practice items from this part or from the
  attack-test step, or own id recorded on a published item), how many still have none, and why.
- The locked halves are not run now.
