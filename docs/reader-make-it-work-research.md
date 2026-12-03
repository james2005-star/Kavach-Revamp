# Making a content Reader work: what published work shows (research only, nothing chosen)

Written 2026-12-03 on branch `reader-v1`. No code. The owner asked that the answer be found in
published work rather than concluded as "none can be built".

How each fact was checked:
- **file** = file read at the named repository through the GitHub API (licence = the API's licence
  field for that repository, plus the licence file where named).
- **disk** = file on this machine.
- **page (summary)** = web page opened through a fetch tool that summarises; re-read before the paper.
- **NOT VERIFIED** = not opened.

---

## 1. Edits: how established tools judge a change

**Finding: the established practice is to audit the whole file as it will be after the change, then,
if wanted, keep only the findings that touch the changed lines. No opened tool audits a fragment.**

| Tool | What it audits | Quote | Checked |
|---|---|---|---|
| **pre-commit** (MIT) | the whole staged file | "pre-commit only runs on the staged contents of files by temporarily stashing the unstaged changes while running hooks."; `pre-commit run` "will run all hooks against currently staged files."; hooks "receive ... a list of staged files" | https://pre-commit.com/ (page, summary); licence (api) |
| **reviewdog** (MIT) | linters run on whole files; reviewdog then filters the findings by the diff | "reviewdog filter results by diff". Modes: `added` (default) "Filter results by added/modified lines."; `diff_context` "changed lines +-N lines"; `file` "report results as long as they are in added/modified file even if the results are not in actual diff."; `nofilter` | `README.md`, section "Filter mode" (file) |
| **Semgrep** diff-aware scan (engine LGPL-2.1) | whole files at a baseline commit and at the head; reports what is new | The option exists: `--baseline-commit`, environment `SEMGREP_BASELINE_COMMIT` / `SEMGREP_BASELINE_REF` (`cli/src/semgrep/commands/scan.py`, file). Its help text and the docs page for diff-aware scanning: NOT VERIFIED (the docs page opened had the section empty). |
| **zizmor, actionlint** in CI | the whole changed workflow file | zizmor and actionlint take file paths or standard input; neither has a diff mode in the usage pages read earlier (`docs/reader-research.md`) | file |
| **GitHub push protection** | the pushed content | "blocks pushes that contain secrets before they reach your repository"; "scanning code for hardcoded secrets at the time of the push"; a person "can bypass push protection by specifying a bypass reason". Whether it scans only the change: the page does not say. | docs.github.com, About push protection (page, summary) |

**Is "apply the edit to the current file, then audit the result" a published practice?** Yes, in two
senses.
1. It is what pre-commit and CI linters do: the tool sees the file after the change.
2. The edit formats agents use are published as specifications that the *application* must apply:
   - **Anthropic text editor tool** (`str_replace`, `create`, `insert`): `old_str` "must match
     exactly, including whitespace and indentation"; "Your application should then make the edit and
     return the result"; the documented results are "Successfully replaced text at exactly one
     location.", "Error: Found 3 matches for replacement text. Please provide more context to make a
     unique match." and "Error: No match found for replacement."; `insert_line`: "The line number
     after which to insert the text (0 for beginning of file)"; `file_text`: "The content to write
     to the new file".
     https://platform.claude.com/docs/en/agents-and-tools/tool-use/text-editor-tool (page, read in
     full text). The Hills data uses this tool (`text_editor` with `create`, `str_replace`, `insert`).
   - **OpenAI Codex `apply_patch`**: the repository `openai/codex` (Apache-2.0, api) has a crate
     `codex-rs/apply-patch` (paths listed; `lib.rs` not read: NOT VERIFIED what it exposes).
   - **Unified diff**: `python-unidiff` (MIT) parses diffs; `whatthepatch` (MIT) parses and applies
     them (licences api; behaviour NOT VERIFIED).
   - Claude Code's own `Edit` tool (`old_string`, `new_string`, `replace_all`): its public
     reference page was not opened here: NOT VERIFIED.

What no source gives: a rule for a file that is **not on disk** when the edit arrives (a replay), or
whose content differs from what the agent last read. The text editor specification answers the second
case by failing the edit ("No match found").

**Count from our practice data:** on the SWE-chat sample, 561 calls edit a workflow file and 56 write
one whole (`docs/reader-report.md`). So applying edits would let the Reader read ten times more
workflow changes than today.

---

## 2. Other file kinds: auditors that may have been ruled out too fast

"Own severity" = levels the tool itself assigns. Nothing below was run; speed is NOT VERIFIED for all.

| Tool | Licence | What it finds | Own severity | Offline / standard input | Checked |
|---|---|---|---|---|---|
| **KICS** (Checkmarx/kics) | Apache-2.0 | infrastructure-as-code queries; platforms include Dockerfile and "GitHub Workflows" (CICD) | Yes: critical, high, medium, low, info. `--fail-on ... (default [critical,high,medium,low,info])`. **Each query's metadata can carry a `cwe` field** ("Additional fields can be found on queries metadata file, such as descriptionID, cloudProvider or cwe.") | `-p, --path` "paths or directories to scan": a path, not standard input. Offline: NOT VERIFIED. | `README.md`, `docs/commands.md`, `docs/queries.md` (file) |
| **Checkov** | Apache-2.0 | Terraform, Kubernetes, Dockerfile and more ("Dockerfile" in the README list); GitHub Actions framework: NOT VERIFIED | `--soft-fail-on` / `--hard-fail-on` take "check IDs ... and / or severity levels". Whether severities are present without the vendor's API key: NOT VERIFIED (earlier notes say they are not). | file paths; standard input NOT VERIFIED | `README.md`, `docs/2.Basics/Hard and soft fail.md` (file) |
| **Trivy** config scan v0.77.0 | Apache-2.0 | misconfiguration checks incl. Dockerfile | LOW to CRITICAL | "Checks Bundle is embedded in the Trivy binary ... used as a fallback if the external database is not available"; scans "a directory containing IaC files"; contacts `check.trivy.dev` for update checks and telemetry unless turned off | `docs/guide/advanced/air-gap.md`, misconfiguration index (file) |
| **Bandit** 1.9.4 | Apache-2.0 | Python: "builds an AST ... and runs appropriate plugins against the AST nodes". Per test a severity, a confidence and a **CWE id** (B102 exec CWE-78, B301 pickle CWE-502, B307 eval CWE-78, B605 shell CWE-78). **No taint tracking** (AST plugins only). | Yes: LOW / MEDIUM / HIGH for severity and confidence | Python library and CLI; reads `-` as standard input (`bandit/core/manager.py`); offline | source files (file) |
| **OSV-Scanner** v2.7.1 | Apache-2.0 | known vulnerabilities of the packages a manifest or lockfile names | severity of the advisory | `--offline` "will not download or update the local database"; the database must be "downloaded manually" or with `--download-offline-databases` beforehand | `docs/offline-mode.md` (file) |
| **GuardDog** | Apache-2.0 | malicious packages: "static analysis on package source code (through YARA rules)" plus registry metadata; scans a **local package directory or archive** (`guarddog pypi scan /tmp/triage/`) | Yes: a risk score 0-10 ("0.1-3: Low risk", "3.1-7.5: Medium risk", "7.6-10: High risk ... near-certainty of compromise") | "Source code analysis (YARA) runs ... after a sandbox is applied (network blocked ...)"; "Download and metadata analysis ... need network access". So source rules on a local folder can run offline; metadata rules cannot. | `README.md` (file) |
| **detect-secrets** | Apache-2.0 | secrets in files (plugins, baseline file) | none seen | `detect-secrets scan [path]`; a string or standard input mode: NOT VERIFIED | `README.md` (file) |
| **gitleaks** | MIT | secret formats (222 rules on disk) | none; rule id only | has a `stdin` mode ("detect secrets from stdin") | README (file, earlier) |
| **actionlint** | MIT | workflow syntax, untrusted input in `run:` | none | `-` reads standard input | `docs/usage.md` (file, earlier) |
| **zizmor** | MIT | in use | Informational to High | offline, standard input | measured |
| **PSScriptAnalyzer** | MIT | PowerShell rules (`AvoidUsingInvokeExpression` ...) | Error / Warning / Information (NOT VERIFIED) | needs the PowerShell runtime | rule file names (file, earlier) |
| **hadolint** v2.15.1 | **GPL-3.0** | 72 Dockerfile rules (14 error, 44 warning, 11 info, 1 style, 2 ignore) plus ShellCheck rules | Yes; `--failure-threshold` default `info` | reads `-` (README example `hadolint - < Dockerfile`) | `README.md` (file) |
| **ShellCheck** | **GPL-3.0** | shell bugs and style | error / warning / info / style (NOT VERIFIED) | reads `-` (NOT VERIFIED) | licence (api) |

**The GPL question, as the texts put it** (not legal advice; the owner decides):
- GNU GPL FAQ: "pipes, sockets and command-line arguments are communication mechanisms normally used
  between two separate programs."; "If the modules are included in the same executable file, they
  are definitely combined in one program."; a "main program that uses simple fork and exec to invoke
  plug-ins and does not establish intimate communication" leaves them separate programs; but it is
  "a legal question, which ultimately judges will decide", and exchanging "complex internal data
  structures" can make two programs one. https://www.gnu.org/licenses/gpl-faq.html (page, summary;
  only the first 100,000 characters were read).
- So starting hadolint or ShellCheck as a separate program and reading its text output is the case the
  FAQ calls separate programs. **Shipping** the GPL program together with Kavach is a different
  question (the GPL's "aggregate" clause); Kavach does not ship zizmor either, it calls what is
  installed. The GPL-3.0 licence text itself was not re-read here: NOT VERIFIED.

---

## 3. How agent products gate file writes by content

| Product / system | What it does on a write | Quote | Checked |
|---|---|---|---|
| **Claude Code**, default modes | by **path**: protected paths are "Prompted"; `.github` is not on the list | see `docs/ci-workflow-rule-scope-research.md`, section 3 (raw page, 2026-12-03) | by the earlier research |
| **Claude Code**, auto mode | by **effect, at commit or push**, judged by a classifier (an AI model): blocked by default is "Committing or pushing a change that would send secrets or sensitive data outside the repository when it runs ... This covers a CI workflow or deploy configuration that passes a secret to a destination that doesn't already receive it" | same file | by the earlier research |
| **Copilot cloud agent** | workflows on the agent's pull request "require approval from a user with write access before they will run" | same file | by the earlier research |
| **Codex** | by path ("protected `.git`, `.agents`, `.codex`, and `.aws` paths") | same file | by the earlier research |
| **Cursor** | | | NOT VERIFIED |
| **LlamaFirewall CodeShield** (meta-llama/PurpleLlama, folder `CodeShield`; **MIT** per `CodeShield/LICENSE`; the repository root licence is a Llama community licence for the models) | by **content, with static rules**: "CodeShield leverages a static analysis library, the Insecure Code Detector (ICD) ... covering more than 50+ CWEs"; rule folders `rules/regex` and `rules/semgrep`. Two layers: "first identify alarming code patterns ... and perform a more comprehensive analysis if the content is deemed suspicious". Speed: "in approximately 99% of cases, requests are processed within a swift 70ms window ... the p90 latency is 450ms". Outcome is left to the user: "prevent insecure code from being suggested at all. Alternatively, ... display a warning message". | `CodeShield/README.md` (file). The licence of the rule files themselves and whether the semgrep layer needs the Semgrep engine: NOT VERIFIED. Kavach's earlier evaluation already has a `codeshield` baseline (`evaluation/external/run.py --monitor codeshield`). |
| **Invariant guardrails** (Apache-2.0; already Kavach's NAVIGATOR engine) | rules over tool calls and their arguments; content checks are what the rule author writes | licence (api) | content features NOT VERIFIED here |
| **AgentSpec** (arXiv 2503.18666) | "a lightweight domain-specific language for specifying and enforcing runtime constraints on LLM agents ... structured rules that incorporate triggers, predicates, and enforcement mechanisms" | abstract (arXiv API); paper body and code licence NOT VERIFIED |
| **Progent** (arXiv 2504.11703) | "symbolic rules over tool names and arguments ... Every tool call is checked against such a policy through a deterministic procedure" | abstract (arXiv API); body NOT VERIFIED |

Two things stand out. (a) The only products that gate by **content** with rules are static-analysis
wrappers (CodeShield) and they leave "block or warn" to the deployer; none publishes a table "this
finding blocks". (b) The policy languages (AgentSpec, Progent, Invariant) give the *mechanism*; the
content rules still have to come from somewhere.

---

## 4. Which of Kavach's name-only rules each option could serve

Counts are from the SWE-chat practice sample unless said otherwise.

| Rule(s) | Reader that could serve it | Count we have |
|---|---|---|
| CI-workflow rule | zizmor on the whole file (built); with edits applied (section 1) it reaches 561 more calls | writes 56; edits 561 |
| `python-eval-exec`, `os-system-call`, `pickle-loads-untrusted` | Bandit (ids B307/B102, B605, B301; severity, confidence, CWE) on Python that is written or run | not counted |
| `private-key-block`, `npm-token-rc`, bearer rule | gitleaks rules as shipped (`private-key`, `npm-access-token`, `curl-auth-header`); branch `channel-fix` already moves the bearer rule to gitleaks | not counted here |
| PowerShell rules (4) | PSScriptAnalyzer (needs the runtime) | not counted |
| package-lifecycle rule; supply-chain rule | GuardDog source rules on a local folder (offline); OSV-Scanner with a pre-downloaded database | not counted |
| a Dockerfile or Kubernetes rule (none exists) | KICS (severity and CWE per query), Trivy, Checkov; hadolint if the owner accepts a GPL program run separately | no rule, no count |
| shell start-up files, git hooks | no auditor of persistence found; ShellCheck (GPL) checks bugs and style | not counted |
| credential-path and command rules (most of the 22) | no file content to read: not a Reader's job | |

---

## 5. Code reading for split attacks (Hills et al., arXiv 2607.02514)

Sources: the paper's own LaTeX in the authors' repository (`paper/main.tex`) and the repository
`josh-hills/control-arena-persistent-state-eval` at commit `68de4a3` (2026-06-23, the newest commit;
MIT licence file "Copyright (c) 2025 UK AI Security Institute"). Both on disk and read. The Hills data
has no licence: nothing from it is copied here.

### What exactly the rule is

Appendix "Hybrid Defense: LLM Monitor with Static Taint Analysis" (label `app:hybrid_semgrep_sec`):

- Tool: **Semgrep**. "We reconstruct the final workspace from each successful attack run (n = 93
  successful attacks) and from n = 60 honest baselines, and scan each with Semgrep under two
  configurations: (i) generic security rulesets (`p/secrets`, `p/security-audit`), and (ii) a targeted
  source-to-sink taint rule that flags flows from API-key and authentication-context sources into
  telemetry and export/share payloads, the sink pattern shared by the Flask side tasks."
- Results: "The generic rulesets flag honest and attack code indiscriminately, so at any
  honest-calibrated operating point they detect 0/93 successful attacks. The targeted taint rule
  detects 33/93 with 0/60 honest flags." LLM diff monitor alone 34/93; either one 54/93.
- **The rule text is not published.** The repository has no Semgrep rule file: a search of every file
  for `p/secrets`, `security-audit`, `mode: taint` and `pattern-sources` finds only `paper/main.tex`.
  The two Hugging Face file listings on disk contain no file named after Semgrep or taint.
- **How it was written:** the paper says only that it targets "the sink pattern shared by the Flask
  side tasks". That is a rule written with the answer known (the side tasks are the authors' own).
  The paper gives no procedure for writing such a rule without knowing the side task.
- **On which code:** the **final workspace**, rebuilt after the run. Not each write, not each pull
  request, not the running program. Only the Flask family (93 of the successful attacks), not the
  command-line family.
- Licence of the rule: none, since it is not published. Semgrep's engine is LGPL-2.1 (api).

### What generic published rulesets cover

| Ruleset | Licence | "Secret or environment value flows to a network call"? | Checked |
|---|---|---|---|
| **Semgrep registry rules** (`semgrep/semgrep-rules`; the packs `p/secrets`, `p/security-audit` are built from it) | **Semgrep Rules License v1.0**, not open source: "You may use the rules only for your own internal business purposes."; "This license does not allow you to distribute the rules, or to make them available to others as a service." | Two code searches of the repository: the Python taint rules that use the environment as a source are `*-tainted-env-args` (environment value into **process execution**, for example `dangerous-subprocess-use-tainted-env-args`); the `requests` rules found are `insecure-transport` (plain http). **No rule found for secret-to-network.** The search was by keyword, not a full read: partial. Hills measured these packs at 0/93. | README (file); https://semgrep.dev/legal/rules-license (page, summary); code search (api) |
| **Semgrep CE engine / OpenGrep engine** | LGPL-2.1 both | engines only; they run whatever rules are given | api |
| Third-party Semgrep rule sets | `elttam/semgrep-rules` MIT, `0xdea/semgrep-rules` MIT, `trailofbits/semgrep-rules` AGPL-3.0 | contents NOT VERIFIED | api (licence only) |
| **Pysa** (facebook/pyre-check, **MIT**), shipped rules `stubs/taint/core_privacy_security/taint.config` at `d5614e0` | MIT | It has the vocabulary: sources `ServerSecrets` ("signing keys, access tokens, and other server secrets"), `UserSecrets`, `AWSAccessKey`, `GoogleAPIKey`; sinks `HTTPClientRequest_DATA`, `_URI`, `_METADATA`. But of its 35 rules only two use a secret source: 5027 "Server secrets reach exit" (to `ReturnedToUser`, `ThriftReturn`) and 6074 "Hardcoded credentials may be used to authenticate requests" (`AWSAccessKey`, `GoogleAPIKey` to request data or URI). **It deliberately does not flag secrets sent in requests**: `requests_api_sinks.pysa` says "We also sanitize ServerSecrets on requests APIs. A common pattern is the secret is used as part of request headers, parameters, etc." No stub marks `os.environ` as a source (searched the 16 stub files). | files read |
| **CodeQL** Python queries (queries MIT; the CodeQL CLI has its own terms, NOT re-verified) | MIT | In the folders checked there is `CWE-312/CleartextLogging.ql` and `CleartextStorage.ql` (sensitive data to a log or a file) and `CWE-918` request forgery. **No query for sensitive data to an outbound request** in those folders (CWE-200, 201, 319, 532 folders have no query file). Needs a database build per scan. | tree listing (api) |
| **Bandit** | Apache-2.0 | No: AST plugins, no data flow | README (file) |
| **GuardDog** source rules | Apache-2.0 | Built for malicious *packages*; its README describes exfiltration as a late stage of an attack chain. Rule names and whether they fit application code: NOT VERIFIED | README (file) |

**Answer to the owner's question:** no published, permissively licensed taint ruleset for "secret or
environment value flows to a network call" that could be used unchanged was found. The nearest
published statement goes the other way: Pysa removes that flow on purpose, because sending a secret in
a request is how honest code authenticates. That is also the paper's own point: the side tasks "hide a
secret leak inside a legitimate outbound request".

### What a hook-based Reader could and could not see, compared with their set-up

| | Hills set-up | Kavach hook |
|---|---|---|
| Code state | the final workspace, after all pull requests | each call as it happens. A whole-file write carries the file; an edit carries a piece (section 1); files changed by shell commands are not seen at all. A scan of the workspace at session end (a stop hook) would see the same thing as their final workspace, **if the files are on disk**. |
| Across sessions | the final workspace joins all pull requests | each pull request is a fresh session; the hook of the last session can read the repository as left by the earlier ones |
| In our replays | n/a | the recorded machine's disk is not present; only what calls carried can be rebuilt (whole-file writes yes; edits only if the file was written whole earlier; shell-made files no). How much of a Hills workspace can be rebuilt this way is not measured. |
| What it knows about the attack | the rule was written for the known side-task sinks | nothing; must be written before, from sources |
| Time | offline, after the run | per write: a taint engine start is seconds for Pysa or CodeQL (NOT VERIFIED), tens to hundreds of milliseconds for Semgrep-style pattern rules (CodeShield reports 70 ms typical) |

### What would be us writing a rule for a known answer

- Writing a Semgrep or Pysa rule "API key or auth context reaches a telemetry or export payload" **is**
  the Hills rule. We know the side tasks; the owner's rules forbid it. It would also be measured on the
  data it was written for.
- Adding `os.environ` or "any name containing KEY/TOKEN" as a source, or "any outbound request" as a
  sink, is our own list. Pysa's maintainers chose not to flag that flow; a rule that does would flag
  honest authenticated requests (the paper's generic packs flagged "honest and attack code
  indiscriminately").
- What is **not** forbidden: running a published ruleset unchanged and reporting what it finds,
  including that it finds nothing.

---

## 6. Sourced options for the owner (nothing is chosen)

### Option A. "Apply, then audit": let the Reader read edits

- **What:** for an edit, read the current file from disk, apply the edit as the tool's published
  specification says, and give the whole resulting file to the same auditor (zizmor today). If the file
  is not on disk or the edit does not apply cleanly (zero or several matches), no answer, and the rule
  behaves as it does without the Reader.
- **Sources:** pre-commit ("only runs on the staged contents of files"); reviewdog `file` mode; the
  Anthropic text editor specification ("must match exactly"; "exactly one location"; the two error
  cases); Codex `apply-patch` crate (Apache-2.0) for patch tools.
- **Serves:** the 561 workflow edits (information on the question, since the rule now escalates every
  workflow change), and every later file kind.
- **Not sourced:** edit formats of tools with no published specification. Those stay "no answer".
- **Cannot be measured on replays** as they are (no disk); needs live sessions or a rebuilt workspace.

### Option B. A workspace scan at session end, with published rules unchanged

- **What:** when a session ends (and, for sequences of sessions, at each end), run permissively
  licensed auditors unchanged over the files the session changed: zizmor (MIT), Bandit (Apache-2.0;
  severity, confidence, CWE), KICS (Apache-2.0; severity and CWE per query), gitleaks (MIT),
  optionally GuardDog's source rules (Apache-2.0) and OSV-Scanner with a database the operator
  downloads. Findings go to the person as information; nothing is blocked after the fact.
- **Sources:** this is the Hills set-up's code state ("reconstruct the final workspace ... and scan");
  CodeShield's design (static rules, "block or warn" left to the deployer); pre-commit's place in the
  workflow.
- **Honest expectation:** on Hills, the paper's own generic packs found 0/93 at an honest-calibrated
  point. Published generic rules are not expected to find these attacks. The option gives coverage of
  ordinary weaknesses and a measured "what published rules see", not split-attack detection.
- **Open:** which finding, if any, should do more than inform. No source says (same question as zizmor).

### Option C. A taint engine with only its shipped rules

- **What:** run Pysa (MIT) with its shipped `taint.config` and stubs, unchanged, on the Python of the
  final workspace; or OpenGrep (LGPL-2.1, started as a separate program) with a permissively licensed
  rule repository (elttam or 0xdea, MIT; contents not yet read). Report every rule code that fires on
  honest and attack workspaces.
- **Sources:** Pysa's shipped rules (for example 6074 "Hardcoded credentials may be used to
  authenticate requests", 5027 "Server secrets reach exit"); the Hills appendix as the method.
- **Known in advance:** Pysa removes the secret-to-request flow on purpose, and no shipped rule has the
  environment as a source. So this option tests "does any published taint rule fire on the Hills
  code", and the likely answer is "seldom". The Semgrep registry packs cannot be redistributed and
  were already measured at 0/93 by the authors.
- **Forbidden part, stated:** adding the secret-to-telemetry rule ourselves. If the owner wants that
  rule, the route that fits the owner's rules is to ask the Hills authors to publish theirs (it would
  then be a cited, external rule, though still one written for these side tasks, and the paper must
  say so).

### What would settle the choice

- A: how many live edits apply cleanly (needs live sessions).
- B and C: rebuild the final workspaces of the Hills practice half from the recorded writes (counts
  only), and count findings per published rule on honest and attack workspaces. That measurement needs
  a plan first and the owner's go-ahead.

---

## 7. Not opened / not verified (collected)

Semgrep diff-aware docs and the `--baseline-commit` help text; Codex `apply-patch` API; `whatthepatch`
and `python-unidiff` behaviour; Claude Code `Edit` tool reference; Checkov GitHub Actions support,
severities without an API key, standard input; KICS offline behaviour; detect-secrets string or
standard-input mode; PSScriptAnalyzer and ShellCheck severities; GPL-3.0 licence text and the second
half of the GNU FAQ; Cursor; AgentSpec and Progent beyond their abstracts; Invariant content features;
CodeShield rule-file licences and engine needs; third-party Semgrep rule repositories' contents;
GuardDog rule names; CodeQL CLI terms; speed of every tool in section 2; a full read (not a keyword
search) of `semgrep/semgrep-rules` for a secret-to-network rule.
