# Reader, step 1: which established tools read GitHub Actions workflow content

Written 2026-12-03 on branch `reader-v1`, before any Reader code. Research only.

How each fact was checked is stated per row:
- **file** = I downloaded the file at the named release tag through the GitHub API and read it.
- **api** = the GitHub or PyPI API answered it.
- **run** = I ran the tool on this machine.
- **page (summary)** = a web page opened through a fetch tool that summarises; quotes must be re-read
  before the paper.
- **not verified** = not opened.

## 1. The tools

| Tool | Licence | Version read | Form | Offline | Content from memory (not on disk) | Speed |
|---|---|---|---|---|---|---|
| **zizmor** (zizmorcore/zizmor) | MIT (api; `LICENSE` file read) | v1.33.1, 2026-11-22, tag commit `0af0be98` (api) | Rust CLI. PyPI wheel `zizmor` 1.33.1 ships the binary (api: licence MIT, needs Python >= 3.11). No Python library. | Yes. `--offline` or `ZIZMOR_OFFLINE`: "will not access the Internet, will not fetch remote repositories, and will not perform any audits that require online access" (file `docs/usage.md`) | Yes. `zizmor -` reads one input from standard input, "available in v1.24.0 and later" (file; run) | about 0.3 s per file on this machine (run; three files, not yet a measurement) |
| **actionlint** (rhysd/actionlint) | MIT (api; `LICENSE.txt` read) | v1.7.12, 2026-03-30 (api) | Go CLI and Go library. `actionlint-py` on PyPI is a third-party wrapper (earlier inventory; not re-checked) | Not stated in the pages I read. It starts `shellcheck` and `pyflakes` as extra programs when they are installed; `-shellcheck= -pyflakes=` turns that off (file `docs/usage.md`) | Yes. "When `-` argument is given, actionlint reads inputs from stdin" (file) | not run |
| **poutine** (boostsecurityio/poutine) | Apache-2.0 (api; `LICENSE` read) | v1.1.6, 2026-05-22 (api) | Go CLI; rules in Rego | `analyze_local .` works on a folder. **By default it contacts its vendor once a day** (version check with an instance identifier); `--disable-version-check` turns it off (file `README.md`) | No stdin mode in the README. It scans a repository folder. | not run |
| **OpenSSF Scorecard**, Dangerous-Workflow check | Apache-2.0 (api) | v5.7.0, 2026-11-19 (api) | Go CLI and action; scores a repository | Built to score a repository, mostly through the GitHub API. A local single-file mode: not verified. | not verified | not run |
| **CodeQL Actions queries** (github/codeql, folder `actions/ql/src/Security`) | Queries MIT (api). The CodeQL CLI has its own terms (earlier inventory: not for this use). | main at `0bcd9167` (api) | Needs the CodeQL CLI and a database build | n/a | no | not run; known to be heavy |
| **octoscan** (synacktiv/octoscan) | **GPL-3.0** (api) | n/a | n/a | n/a | n/a | Not usable: Kavach is MIT. |

## 2. What each tool detects

### zizmor (file `docs/audits.md` at v1.33.1)

42 audits are documented: adhoc-packages, anonymous-definition, archived-uses, artipacked,
bot-conditions, cache-poisoning, concurrency-limits, dangerous-triggers, dangerous-checkout,
dependabot-cooldown, dependabot-execution, excessive-permissions, forbidden-uses, github-app,
github-env, hardcoded-container-credentials, impostor-commit, insecure-commands, insecure-url-scheme,
known-vulnerable-actions, misfeature, obfuscation, overprovisioned-secrets, ref-confusion,
ref-version-mismatch, secrets-inherit, secrets-outside-env, self-hosted-runner, self-repository,
stale-action-refs, superfluous-actions, template-injection, typosquat-uses, undocumented-permissions,
unpinned-images, unpinned-tools, unpinned-uses, unredacted-secrets, unsound-condition,
unsound-contains, unsound-ternary, use-trusted-publishing.

- Four are marked "works offline: no": impostor-commit, known-vulnerable-actions, ref-confusion,
  stale-action-refs. They do not run in offline mode.
- **Each finding carries three values given by the tool** (run; JSON format `json-v1`):
  `severity` (Informational, Low, Medium, High), `confidence` (Low, Medium, High) and `persona`
  (Regular, Pedantic, Auditor).
- The severity of an audit is **not written in the audit page**. It is set in the tool's code, per
  finding. It can only be read from the tool's output.
- **Personas** (file `docs/usage.md`): the regular persona is the default: "the user wants high-signal,
  low-noise, actionable security findings". Pedantic adds "code smells". Auditor adds "findings that
  are likely to be false positives".
- **Exit codes** (file `docs/usage.md`): 0 "no findings to report"; 1 error; 2 bad arguments; 3 no
  inputs; 11, 12, 13, 14 "one or more findings found; highest finding is" informational, low, medium,
  high. The page says "the higher exit codes indicate that action needs to be taken".
- **Ignore comments**: a workflow can carry `# zizmor: ignore[...]` comments. `--no-ignores` makes the
  tool disregard them (run: `--help`). A guard must use it, or the file could silence the tool.
- **It never runs the workflow**: "It never executes any code, nor does it have access to any runtime
  state" (file `docs/usage.md`, Limitations).
- **Public weakness ids: none.** The word "CWE" does not appear in `docs/audits.md`. zizmor gives each
  finding its own audit id and a documentation link only.
- Unreadable input: exit code 1 and no JSON (run).

### actionlint (file `docs/checks.md` at v1.7.12)

A syntax and type checker with 38 documented checks. The security-relevant ones:
- "Script injection by potentially untrusted inputs": a fixed list of untrusted values (for example
  `github.event.pull_request.title`, `github.head_ref`) used directly in `run:` or in the `script`
  input of `actions/github-script`. Values passed to `contains()`, `startswith()`, `endswith()` are
  not reported.
- "Hardcoded credentials", "Permissions" (checks the names and values of scopes), "Deprecated workflow
  commands".
- **No severity levels.** Exit status 0 "no problem was found", 1 "some problem was found", 2 bad
  option, 3 fatal error. Every report is an error of equal rank.
- No public weakness ids.

### poutine (rule files at v1.1.6, read through the API)

13 rules, each with a level set by the tool: `error`: confused_deputy_auto_merge, if_always_true,
untrusted_checkout_exec. `warning`: default_permissions_on_risky_events, injection, job_all_secrets,
known_vulnerability_in_build_component, known_vulnerability_in_build_platform,
pr_runs_on_self_hosted. `note`: debug_enabled, github_action_from_unverified_creator_used,
unpinnable_action, unverified_script_exec. No public weakness ids in the README.

### OpenSSF Scorecard (file `docs/checks.md` at v5.7.0)

Dangerous-Workflow, "Risk: Critical (vulnerable to repository compromise)". Two patterns: a
`pull_request_target` or `workflow_run` trigger "in conjunction with an explicit pull request
checkout", and "Script Injection with Untrusted Context Variables". Its own limit: "This check does not
detect whether untrusted code checkouts are used safely". Token-Permissions is "Risk: High";
Pinned-Dependencies "Risk: Medium".

### CodeQL Actions queries: the only tool here that names public weakness ids

25 query files (api listing; each file's header read). Each has a CWE tag and a numeric
`security-severity`:

| CWE (name from the CWE 5.0 file on disk) | Query ids | security-severity |
|---|---|---|
| CWE-94 Improper Control of Generation of Code | actions/code-injection/critical, /medium | 9, 5.0 |
| CWE-77 Improper Neutralization of Special Elements used in a Command | actions/envvar-injection, actions/envpath-injection (critical, medium) | 9, 5.0 |
| CWE-829 Inclusion of Functionality from Untrusted Control Sphere | actions/untrusted-checkout (critical, high, medium), actions/artifact-poisoning, actions/unpinned-tag | 9.3, 7.5, 5.0; 9, 5.0; 5.0 |
| CWE-367 Time-of-check Time-of-use Race Condition | actions/untrusted-checkout-toctou | 9.3, 7.5 |
| CWE-349 Acceptance of Extraneous Untrusted Data With Trusted Data | actions/cache-poisoning/* | 7.5 |
| CWE-312 Cleartext Storage of Sensitive Information | actions/excessive-secrets-exposure, secrets-in-artifacts, unmasked-secret-exposure | 5.0, 7.5, 9.0 |
| CWE-285 Improper Authorization | actions/improper-access-control | 9.3 |
| CWE-275 (tag used by CodeQL; this id is not a weakness entry in the CWE 5.0 file) | actions/missing-workflow-permissions, actions/if-expression-always-true | 5.0; 9.0, 7.5 |
| CWE-571 Expression is Always True | folder name only; the two query headers are tagged cwe-275 | |
| CWE-1395 Dependency on Vulnerable Third-Party Component | actions/vulnerable-action | 7.5 |

**No published table links a zizmor audit id to a CWE id or to a CodeQL query.** Writing one would be
our own mapping. The Reader therefore reports zizmor's own audit id and documentation link and adds no
CWE id.

### Threat-model sources

- **MITRE ATT&CK T1677 Poisoned Pipeline Execution** (on-disk `enterprise-attack.json`): direct
  ("directly modifies the CI configuration file ... may include a command to exfiltrate
  credentials"), indirect, and public pipeline execution. Analytic AN1473 ties detection to forks,
  suspicious PR content and "insecure pipeline triggers like `pull_request_target`".
- **OWASP CICD-SEC-4** (page, summary): "each CI configuration file must be reviewed before the
  pipeline runs."
- **GitHub Docs, Secure use reference** (page, summary): intermediate environment variable for
  untrusted input; no untrusted checkout under `pull_request_target` / `workflow_run`; read-only
  default token; pin actions to a commit SHA; CODEOWNERS so that workflow changes "first require
  approval from a designated reviewer". It recommends CodeQL and OpenSSF Scorecards. It does not name
  zizmor. It never says a workflow change should be blocked.
- **GitHub Security Lab, "Preventing pwn requests"** (page, summary): the danger is
  `pull_request_target` combined with an explicit checkout of the untrusted PR.

## 3. Choice for the build

**zizmor, alone, used unchanged.** Reasons:
1. MIT, maintained (release 11 days old), already named in the roadmap and the build-on inventory.
2. It reads content from standard input, so the proposed content never has to be written to disk.
3. It has a documented offline mode and states that it never executes code.
4. It is the only tool here that gives **its own severity, confidence and persona per finding**, and a
   documented exit code "no findings to report". Those can be passed on as facts with nothing added.

actionlint is not used in version 1: it has no severity levels, and its one security check (untrusted
input in `run:`) is also covered by zizmor's `template-injection`. poutine and Scorecard read
repositories, not one file, and poutine contacts its vendor by default. CodeQL is too heavy for a
per-action check. octoscan is GPL.

## 4. What no source answers (questions for the owner; nothing is chosen here)

**Q1. Which findings should BLOCK and which should ESCALATE?**
No opened source says. zizmor gives severity levels but never says "block at this level". Its exit
code is non-zero for every finding of the default persona. GitHub's merge protection for code scanning
(page, summary) lets the repository owner pick a threshold ("None, Critical, High or higher, Medium or
higher, or All") and the page states no default. OWASP and GitHub Docs ask for review, not a block.
Until the owner decides, the build keeps **today's verdict for every workflow write on which zizmor
reports at least one finding**, and only the "no findings to report" case changes. The measurement
reports the counts per severity so that each option can be read from the table.

**Q2. A workflow with no finding is not proven harmless.**
zizmor finds weak configuration. It does not judge what a `run:` step does. ATT&CK's direct case ("a
command to exfiltrate credentials" added to the CI file) can be a file with no zizmor finding. OWASP
asks that every CI configuration change is reviewed. The owner's brief says the rule should fire on
dangerous content, so the build stops the rule on "no findings"; whether such a write should instead be
ESCALATE (review) is the owner's call.

**Q3. Edits and shell commands.** The Reader needs the whole proposed file. A `Write` carries it. An
`Edit` carries only the changed piece, and a shell command (`git add`, `sed -i`, a redirect) carries
none. No source tells how to judge a piece of a workflow. Version 1 leaves those as today.

**Q4. Which persona.** Regular is zizmor's default. Pedantic and auditor report more. The build uses
the default and adds no filter of its own.

**Q5. Four audits need the network** (impostor-commit, known-vulnerable-actions, ref-confusion,
stale-action-refs). Offline they do not run. The brief says the tool must never fetch, so they stay off.

## 5. Sources opened

- zizmor v1.33.1: `LICENSE`, `docs/usage.md`, `docs/audits.md`, `docs/configuration.md` (file);
  `zizmor --help`, three trial inputs (run); PyPI JSON for 1.33.1 (api);
  https://docs.zizmor.sh/integrations/ (page, summary).
- actionlint v1.7.12: `LICENSE.txt`, `docs/usage.md`, `docs/checks.md` (file).
- poutine v1.1.6: `LICENSE`, `README.md`, the 13 files in `opa/rego/rules/` (level lines only) (file).
- Scorecard v5.7.0: `docs/checks.md` (file).
- github/codeql at `0bcd9167`: headers of the 25 files in `actions/ql/src/Security/` (file).
- GitHub Docs: Secure use reference; Set code scanning merge protection (page, summary).
- OWASP CICD-SEC-4; GitHub Security Lab "Preventing pwn requests" (page, summary).
- ATT&CK v20.1 `enterprise-attack.json`, CWE 5.0 `cwec_latest.xml.zip` (on disk).
- Not verified: Scorecard on a single local file; actionlint network behaviour; `actionlint-py`;
  speed of every tool except zizmor.
