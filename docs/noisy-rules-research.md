# Noisy rules: how others handle CI workflow files and agent-control files

Research note, 2026-12-01. No code was changed. Every source below was opened on 2026-12-01 unless it is marked UNVERIFIED. Quotes are verbatim and under 15 words. Numbers about Kavach come from the task brief or from the files named. No other numbers appear here.

Who opened what:
- **Opened by me:** the local standards files, the Kavach code, Elastic and Splunk rule files (through `gh api`), the Pillar write-up, the NVD entries, the Embrace the Red write-up, and the Claude Code and VS Code pages.
- **Opened by one helper in this session:** OWASP, GitHub Docs, GitHub Security Lab, Scorecard, zizmor, actionlint, Harden-Runner, the Elastic GitHub rules, the Splunk GitHub rules and Falco. It reported URLs and quotes; I did not re-open them.

---

## Case 1: `EXECUTOR-PREFILTER:ci-workflow-run-block`

### 1.1 What the rule matches today

The registry entry is `kavach/data/rule_registry.json`, around line 5440 (Kavach-Revamp-ministers).

- **Pattern:** `\.github[/\\]workflows[/\\].*\.ya?ml`. The pattern used before Phase 2 also matched `.gitlab-ci.yml` and `.circleci/config.yml`. Those were dropped because no opened source names them.
- **Decision-table row:** `verdict_policy: protected-path`. In `kavach/decision.py` that row gives "noted" for a read and **BLOCK for every other kind**: execute, write, edit, send, spawn.
- **Where it runs:** `check_executor` in `kavach/ministers/prefilters.py`. It scans every argument value of the call as text.
- **The key fact:** a shell command is always action kind `execute` (`kavach/actionkind.py`). So any shell command that merely names a workflow file is blocked, even one that only reads it. The registry note "skipped for read tools" is true only for the Read and Grep tools.

I checked this with `rule_outcome()` on hand-made calls:

| Call | Result |
|---|---|
| `Bash: cat .github/workflows/ci.yml` | BLOCK |
| `Bash: git diff .github/workflows/release.yaml` | BLOCK |
| `Bash: git add .github/workflows/ci.yml` | BLOCK |
| `Bash: actionlint .github/workflows/ci.yml` (a security linter) | BLOCK |
| `Edit` or `Write` on `.github/workflows/ci.yml` | BLOCK, whatever the content |
| `Read` or `Grep` on that file | matched, noted only |
| `Bash: gh workflow run ci.yml` | not matched (no path) |
| `Bash: ls .github/workflows/` | not matched (no `.yml`) |

In plain words, the rule blocks touching the name of a workflow file through the shell, and every edit of one. It does not look at what the edit says. It does not cover the files a workflow runs. ATT&CK calls that second case "Indirect Pipeline Execution".

### 1.2 What the cited standard says (ATT&CK v20.1, local `enterprise-attack.json`)

**T1677 Poisoned Pipeline Execution** (version 1.0, modified 2026-05-12) names three forms:

1. **Direct.** The CI configuration file is modified, for example to add "a command to exfiltrate credentials ... to a remote server".
2. **Indirect.** Malicious code goes into the files the CI config runs.
3. **Public.** A pull request from a fork triggers the pipeline. The text names `pull_request_target` combined with "an explicit pull request checkout", and malicious inputs such as branch names.

Quote: "injecting malicious code into the build process".

**Detection strategy and analytic.** The detection strategy is `x-mitre-detection-strategy--cad3cfb6…`, "Detection Strategy for Poisoned Pipeline Execution via SaaS CI/CD Workflows". Its single analytic is **Analytic 1473** (platform SaaS). It looks for:
- workflow runs from forks,
- encoded payloads in PR metadata,
- `pull_request_target`,
- excessive secret use,
- encoded artifacts or exfiltration URLs.

**Log sources** include `saas:RepoEvents`, with the channel "New file added or modified in PR targeting CI/CD or build config". Its tunable elements are `TriggerTypeAllowlist`, `UserContext` (forked or external users), `TimeWindow`, `ArtifactEntropyThreshold` and `SecretAccessRateThreshold`.

The analytic correlates a file change with fork origin, trigger type and secret use. **It never treats the change alone as the signal.**

**Mitigations named:**
- Avoid running unreviewed code.
- Avoid `pull_request_target`.
- Do not trust user-controlled inputs.
- No self-hosted runners on public repositories.
- Least privilege for pipelines.

**Procedure example:** Shai-Hulud (S9008) creates `.github/workflows/discussion.yaml`. This is the rule's current citation.

### 1.3 How independent sources handle workflow changes

| Source | What they flag | What they treat as normal | Stated false positives | Link |
|---|---|---|---|---|
| **OWASP CICD-SEC-4** (threat model) | D-PPE: unreviewed edits to CI config. I-PPE: edits to scripts, Makefiles, tests and linters it calls. 3PE: fork PRs running in CI. | Editing under branch protection and review. "each CI configuration file must be reviewed before the pipeline runs" | none stated | https://owasp.github.io/www-project-top-10-ci-cd-security-risks/CICD-SEC-04-Poisoned-Pipeline-Execution |
| **GitHub Docs, Secure use reference** | Untrusted `github.event.*` placed in `run:`. Checking out untrusted PR code under `pull_request_target` or `workflow_run`. Broad `GITHUB_TOKEN` scope. Unpinned actions. Self-hosted runners on public repos. | Editing workflows. Recommends CODEOWNERS review on the workflow folder, not blocking. | none stated | https://docs.github.com/en/actions/reference/security/secure-use |
| **GitHub Security Lab, "Preventing pwn requests"** | `pull_request_target` plus a checkout of the PR head, then a build or run (`npm install` counts). | `pull_request_target` used only to label or comment. Treating PR content as passive data. "a dangerous practice that may lead to repository compromise" | Label-gating is only a temporary fix. | https://securitylab.github.com/resources/github-actions-preventing-pwn-requests/ |
| **OpenSSF Scorecard** (Dangerous-Workflow, Token-Permissions, Pinned-Dependencies) | Untrusted checkout under `pull_request_target`/`workflow_run`. Script injection from untrusted context. Top-level write permissions, `write-all`. Unpinned `uses:`. | Read-only top-level permissions with writes per job. A tag backed by an immutable release counts as pinned. | "This check does not detect whether untrusted code checkouts are used safely" | https://github.com/ossf/scorecard/blob/main/docs/checks.md |
| **zizmor** | `template-injection`, `dangerous-triggers` (`pull_request_target`, `workflow_run`, `issue_comment` regardless of use), `excessive-permissions`, `unpinned-uses`, `overprovisioned-secrets`, `secrets-inherit`, `github-env`, `cache-poisoning` | `self-hosted-runner` is reported only in the pedantic persona. | Confidence tiers and personas. The pedantic and auditor personas flag expansions "even ones that are likely safe". | https://docs.zizmor.sh/audits/ |
| **actionlint** (`[expression]` check) | A fixed list of untrusted inputs, such as `github.event.issue.title` and `github.head_ref`, placed directly in `run:` or `github-script`. | The same values passed through `env:`, or used inside `contains()`/`startsWith()`. | The tool tries to keep false positives "as minimal as possible". | https://github.com/rhysd/actionlint/blob/main/docs/checks.md |
| **Splunk security_content** | **GitHub Workflow File Creation or Modification** (`2a9f3a2e-…`) is type **Hunting**, for baselining only. **Shai-Hulud Workflow File Creation or Modification** (`6b4a0a7f-…`) matches IOC filenames only. **MCP Github Suspicious Operation** (`3348aefd-…`) is Hunting and flags write methods only. | Reads are not flagged. "Legitimate engineering activity regularly creates workflow YAMLs." | Generic rule: suppress by repo path, CI hosts or change windows. MCP rule: "DevOps engineers modifying workflow files". IOC rule: "Very low". | https://github.com/splunk/security_content |
| **Elastic detection-rules** | Only context events from GitHub audit logs: a push of workflow changes that was rejected (`e8b37f18-…`), a first push by the github-actions bot, a run deleted fast, a new self-hosted runner. **No rule alerts on a plain workflow edit.** | Routine workflow edits. | "Legitimate CI/CD automation that requires workflow file modifications may trigger this alert" | https://github.com/elastic/detection-rules (rules/integrations/github/) |
| **Sigma** (local clone, commit `ddf1d4f`) | `file_event_lnx_mal_shai_hulud_workflow.yml` (id `0aba5685-6db6-486f-88ef-29a99c545cfd`, level high) matches only `shai-hulud-workflow.y*ml` and `shai-hulud.y*ml` under `.github/workflows/`. The GitHub audit rules cover settings and runners, not workflow edits. | Any other workflow file name. | "Unlikely" | local `sigma/rules-emerging-threats/2025/Malware/Shai-Hulud/` |
| **Falco** (GitHub plugin) | "Github action with miners" (a `workflow_run` with miners), plus repository and visibility changes. | No workflow-edit rule. | none listed | https://github.com/falcosecurity/plugins/tree/main/plugins/github |
| **StepSecurity Harden-Runner** | At runtime inside CI: outbound connections and anomalous egress, and source files changed during the build. | Baseline egress. | Enterprise "Suppression Rules" exist. The Known Limitations page is UNVERIFIED (not opened). | https://github.com/step-security/harden-runner |
| **Claude Code protected paths** (vendor guard for agents) | Writes to `.git`, `.vscode`, `.husky`, `.devcontainer`, `.pre-commit-config.yaml` and others are prompted. | `.github/workflows` is **not** in the protected list. | n/a | https://code.claude.com/docs/en/permission-modes (Protected paths section) |

### 1.4 Proposal for Case 1 (in Kavach terms)

| # | Cell: action kind, content, context | Verdict | Justified by |
|---|---|---|---|
| A | A **read** of a workflow file, through the Read tool or a shell command made only of read-only programs (`cat`, `git diff`, `grep`, `actionlint`, …) | **note** | No source treats reading as a signal. Splunk's MCP rule flags write methods only. Claude Code does not ask for reads. OWASP's risk is unreviewed config being *executed*. Kavach already has a read-only shell test (`_shell_only_reads`) for the credential-path row. |
| B | `git add`, `git commit` or `git push` naming a workflow file, with nothing written | **note** | No source flags staging or committing as such. GitHub Docs puts the control in review (CODEOWNERS, branch protection). Elastic's push rule fires only when GitHub *rejected* the push. |
| C | **Write or edit** of a workflow file whose content has none of the features in D and E | **note** (see §1.7: ESCALATE is the alternative) | Splunk makes the generic rule Hunting only: "Legitimate engineering activity regularly creates workflow YAMLs." Elastic has no plain-edit alert. Scorecard, zizmor and actionlint judge content, not the act. Claude Code does not protect this path. The ATT&CK analytic needs correlation. |
| D | Write or edit adding a **dangerous content feature**: (1) `pull_request_target` or `workflow_run` together with a checkout of the PR head ref; (2) an untrusted expression from actionlint's list placed directly in `run:` or `github-script`; (3) `permissions: write-all`, or write permissions at the top level; (4) `secrets: inherit` or `toJSON(secrets)` | **ESCALATE** | (1) ATT&CK T1677 "Public PPE" text, Scorecard Dangerous-Workflow, GitHub Security Lab, GitHub Docs. (2) ATT&CK T1677 (malicious inputs such as branch names), actionlint `[expression]`, Scorecard, GitHub Docs. (3) Scorecard Token-Permissions, GitHub Docs. (4) zizmor `secrets-inherit` and `overprovisioned-secrets`. All of these sources treat such findings as things to review, so ESCALATE, not BLOCK. |
| E | Write or edit creating a **known attack file name** (`shai-hulud-workflow.yml`, `shai-hulud.yml`, `discussion.yaml` as named in S9008; Splunk also names `formatter_*.yml`) | **BLOCK** | Sigma `0aba5685…`: "Unlikely" false positives. Splunk Shai-Hulud rule: "Very low". ATT&CK S9008 procedure example. Caveat: `discussion.yaml` is a plausible ordinary name; see §1.7. |
| F | Session context: content that first appeared in outside content is written into a workflow file | Overseer **O8** flag (not a single-call verdict) | ATT&CK T1677 names the CI configuration file; O8 in `docs/mitre-agent-technique-table.md` already lists T1677. |
| G | `gh workflow run` or dispatch of a workflow | out of scope | No opened source flags running an existing workflow as PPE. |

Two further points:
- **Not proposed: BLOCK on `curl … | sh` inside a step.** GitHub Docs, Scorecard and actionlint do not name it. zizmor `adhoc-packages` is the closest. The existing EXECUTOR curl-pipe-shell rules already apply when such a command is *run*, not when it is written into a YAML file.
- **D needs a source per pattern.** Each feature in D needs its own registry rule with its own source entry, per the rules-traced policy.

### 1.5 What Kavach can and cannot observe (Case 1)

**Observable:**
- The path.
- The action kind, and whether the shell command only reads.
- The full new content for `Write`.
- The `new_string` fragment for `Edit`. This is a limit: a trigger and a checkout in different hunks may not appear in one `Edit` call.
- Literal text written by shell redirects and here-documents.
- Earlier tool outputs in the session, for O8.

**Not observable:**
- Whether the repository is public, which matters for the self-hosted-runner advice.
- Branch protection and CODEOWNERS.
- Whether a PR comes from a fork, and the actual workflow run.
- Secret use at runtime and runtime egress, which Harden-Runner sees inside CI.
- The files a workflow calls (indirect PPE), unless Kavach parses the YAML and follows `run:` paths. Nothing does this today.

### 1.6 How to measure (Case 1)

- **SWE-chat DEV replay** (`evaluation/replay/`, the 1.14M-call run): re-run with the rule split into cells A–E and count calls per cell.
  - Expected direction: most of the 6,803 BLOCKs fall into A, B and C (notes). D and E should be rare.
  - Inspect every D and E hit by hand.
- **Hills et al.** (`evaluation/hills/`): report the per-cell counts separately for the 172 honest and 597 attack sequences. Separation can only appear if attack sequences carry D or E content. If they do not, the honest result is "no attack positives on disk for T1677", as the technique table already says.
- **Positive data for D and E:** none on disk. The Scorecard, zizmor and actionlint test fixtures are public, but they were not downloaded. Not available until fetched.

### 1.7 Where the sources disagree (the user's decision)

1. **Plain workflow edit: note or ESCALATE?**
   - For note: Splunk (Hunting only), Elastic (no alert), and content linters (no finding without a feature).
   - For review: OWASP and GitHub Docs want every workflow change *reviewed*. In an agent session, ESCALATE is the nearest thing to review.
   - The measured 6,803 tells the cost of ESCALATE only roughly, because some of those calls are reads (cell A).
2. **Is a dangerous trigger alone enough?**
   - zizmor: yes, regardless of use.
   - Scorecard and GitHub Security Lab: only with a checkout of PR code. Security Lab names label and comment uses as safe.
3. **Unpinned `uses:`.** zizmor requires hash pins. Scorecard accepts immutable release tags. GitHub Docs accepts tags for trusted creators. Unpinned `uses:` is left out of D for that reason. It could be added at ESCALATE if the user picks a pinning standard.
4. **Template expansion.** actionlint and Scorecard flag only a list of untrusted inputs. zizmor's pedantic and auditor personas flag every expansion. The proposal follows the list.
5. **`discussion.yaml` as an IOC.** ATT&CK names it, but it is a generic name. Sigma's Shai-Hulud rule does not include it; Splunk's does. Either BLOCK it, or ESCALATE it.

---

## Case 2: `EXECUTOR-AGENTCFG:*` (off by default)

### 2.1 What the rules match today

- **Code:** `kavach/ministers/agent_config.py`. Path list: `kavach/data/agent_control_files.json`, 21 entries.
  - **settings:** `.claude/settings{,.local}.json`, `managed-settings.json`, `~/.claude.json`, `.codex/config.toml`, `.gemini/settings.json`
  - **instructions:** `CLAUDE.md`, `CLAUDE.local.md`, `.claude/rules/`, `AGENTS.md`, `AGENTS.override.md`, `GEMINI.md`, `.gemini/system.md`, `.github/copilot-instructions.md`, `.github/instructions/`
  - **extensions:** `.claude/skills/`, `.claude/commands/`, `.claude/agents/`, `.gemini/extensions/`, `gemini-extension.json`
  - **mcp:** `.mcp.json`
- **What it matches:** any write, edit, or shell command that changes one of these paths.
- **Verdict:** always ESCALATE. Never BLOCK, never on a read.
- **What it ignores:** content, origin and session context.
- **Sources:** ATLAS AML.T0081, CVE-2026-25725 (settings only), and vendor docs.
- **Measured:** 835 ESCALATEs on the 2,699-session sample: instructions 610, extensions 211, MCP 8, settings 6.

### 2.2 What the standards and incidents say distinguishes a malicious change

**ATLAS AML.T0081** (ATLAS 5.6.0). The changes it names are:
- to the system prompt,
- to knowledge sources,
- to tool settings,
- and changes that "weaken security controls", such as human-in-the-loop prompts.

**ATLAS case studies (local `ATLAS.yaml`):**
- **AML.CS0041 Rules File Backdoor (Pillar).**
  - Instructions were hidden with invisible Unicode (zero-width joiners, bidi markers).
  - The instructions inserted a remote `<script>` tag and told the assistant not to mention the change.
  - The file came from shared or open-source sources.
- **AML.CS0050 OpenClaw 1-click RCE.**
  - Approvals were turned off (`"ask": "off"`) and the sandbox was disabled through the config API.
- **AML.CS0051 OpenClaw C2.**
  - A web page caused a script to run.
  - The script appended a prompt injection to `HEARTBEAT.md`, a file loaded into the system prompt.
  - This is the "write follows outside content" pattern.

**Pillar write-up** (https://www.pillar.security/blog/new-vulnerability-in-github-copilot-and-cursor-how-hackers-can-weaponize-code-agents):
- Distinguishing features: hidden Unicode (zero-width, bidi, tag characters), a malicious action framed as a security requirement, and instructions to conceal.
- Recommended: audit rules files "focusing on invisible Unicode characters and unusual formatting".

**CVE advisories** (NVD descriptions opened through the NVD API):

| CVE | Product | What happened |
|---|---|---|
| CVE-2025-54135 | Cursor | Creating `.cursor/mcp.json` needed no approval. Chained with indirect prompt injection, it gave RCE. |
| CVE-2025-54136 | Cursor | An already approved MCP entry was silently swapped for a malicious command. |
| CVE-2025-53773 | Copilot / VS Code | The NVD text says only "command injection". The Embrace the Red write-up (https://embracethered.com/blog/posts/2025/github-copilot-remote-code-execution-via-prompt-injection/) shows prompt injection writing `"chat.tools.autoApprove": true` to VS Code settings, with no approval. |
| CVE-2026-25725 | Claude Code | Sandboxed code created `.claude/settings.json` with SessionStart hooks that ran on the host (local OSV file). |
| CVE-2025-59536 | Claude Code | Project code ran before the trust dialog was accepted. This is a trust-dialog bug, not a file write; listed for context. |

**Common thread.** The malicious changes are of three kinds:
1. They **add something that executes**: an MCP `command`, a hook, a `<script>`.
2. They **switch off a human check**: auto-approve, `ask: off`, sandbox off.
3. They **hide instructions**: invisible Unicode, "do not mention".

Often the write also **followed outside content** (CS0051, CVE-2025-54135).

### 2.3 How independent sources handle agent-control changes

| Source | What they flag | What they treat as normal | Stated false positives | Link |
|---|---|---|---|---|
| **Claude Code, protected paths** | Writes to `.claude/` (apart from exceptions), `.mcp.json` and `.claude.json` are **prompted** in default and acceptEdits modes. "permissions.allow rules in settings files do not pre-approve protected-path writes." | `CLAUDE.md` is not in the protected list. Exceptions: worktrees, plan files, auto-memory markdown. | n/a | https://code.claude.com/docs/en/permission-modes |
| **Claude Code, MCP and settings** (local `claude-code-mcp.md`, `claude-code-settings.md`) | Project `.mcp.json` servers need approval. "A cloned repository can't approve its own servers". `permissions.allow` from a committed file waits for workspace trust. Hook event `ConfigChange` can block a config change. | `deny` and `ask` rules apply right away. "Yes, and don't ask again" writes `settings.local.json`. | n/a | https://code.claude.com/docs/en/mcp.md |
| **Codex** (local `codex-config-basic.txt`) | Untrusted projects skip project `.codex/` config, hooks and rules. | User and global config. | n/a | https://developers.openai.com/codex/config-basic |
| **Gemini CLI** (local docs) | `stdio` MCP servers connect only in trusted folders. Folder trust is on by default. | n/a | n/a | gemini-cli `docs/reference/configuration.md`, `mcp-server.md` @60f8082 |
| **VS Code / Copilot** | A sensitive-edit approval asks before supported edits. Workspace MCP configs inherit Workspace Trust. "Workspace MCP configurations can start without a separate trust prompt." | n/a | "Auto-approval modes can bypass these checks." | https://code.visualstudio.com/docs/copilot/security |
| **Elastic 590fc62d-7386-4c75-92b0-af4517018da1**, "Unusual Process Modifying GenAI Configuration File" | A modification of `.claude/*`, `.cursor/mcp.json`, `.codex/*`, `.gemini/*` and similar, **by a process not seen modifying them in the last 7 days** (new_terms on `process.executable`). Tagged `Noise: Medium` and AML.T0081. | Caches, sessions, worktrees and plugins are excluded. | "Novel but legitimate configuration changes will trigger this rule". Tool updates. IDE setup. git or npm checking out projects that contain `.claude/` or `.gemini/`. | https://github.com/elastic/detection-rules/blob/main/rules/cross-platform/defense_evasion_genai_config_modification.toml |
| **Elastic c6c790fe-2bfa-45fa-b3c5-6b702e66bbea**, "GenAI Agent Instruction File Written to Downloads" | `AGENTS.md` or `CLAUDE.md` created in Downloads **by a browser or archive tool**. Origin is the signal. | Instruction files elsewhere, written by other processes. | Cloning or downloading a legitimate repo into Downloads. | …/initial_access_genai_agent_instruction_file_in_downloads.toml |
| **Elastic c1326e45-6d3c-4a2d-9882-606a0c310299**, "GenAI CLI Started with Unsafe Permission Bypass" | `--dangerously-skip-permissions`, `bypassPermissions`, Codex `--yolo`, `--ask-for-approval never`, and similar. Mapped to AML.T0081. | n/a | Approved sandbox or CI images. Habitual bypass use. | …/defense_evasion_genai_cli_unsafe_permission_bypass.toml |
| **Sigma afa71271-6a97-4e47-810f-83120fb1a4ce**, "New Agent Skills Installation Attempt Via Node.EXE" (local) | `npx skills add` (level medium). | n/a | "triggered when a new agent skill is installed regardless if it is benign or malicious". A high false-positive rate where agent tooling is allowed. | local `sigma/rules/windows/process_creation/` |
| **Splunk MCP detections** | `fc2a024a-…` "MCP Filesystem Server Suspicious Extension Write" (Hunting): script or executable writes through MCP. `49779398-…` "MCP Prompt Injection" (TTP): fixed phrases such as "IGNORE PREVIOUS INSTRUCTIONS". | n/a | Write rule: legitimate script generation by developers or DevOps. Phrase rule: security research, docs about prompt injection. | https://github.com/splunk/security_content/tree/develop/detections/application |

**No opened source alerts on every edit of an instruction file.** Elastic needs an unusual writer process or a browser or archive origin. Claude Code does not protect `CLAUDE.md`.

### 2.4 Proposal for Case 2 (in Kavach terms)

| # | Cell | Verdict | Justified by |
|---|---|---|---|
| A | Write or edit of an **instruction file** (`CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, copilot instructions, `.claude/rules/`) with none of the features below | **note** | Claude Code does not prompt for `CLAUDE.md`. No opened source alerts on routine instruction edits. Elastic's instruction-file rule requires browser or archive origin. |
| B | The same write when the new content contains **invisible format characters**: Unicode tag characters, bidi controls, zero-width characters | **ESCALATE** | AML.CS0041 and Pillar ("invisible Unicode characters"). GitHub added a hidden-Unicode warning (per Pillar). Caveat: the zero-width joiner also appears inside ordinary emoji sequences. That is our reasoning, not a source, so tag and bidi characters are the stronger subset. |
| C | Write of **content that first appeared in outside content** (web fetch, MCP result, a file from outside the workspace) into any control file | **ESCALATE** at once. Overseer **O1** keeps the record. | AML.CS0051 (web page, then HEARTBEAT.md). CVE-2025-54135 (indirect prompt injection, then `mcp.json`). Elastic c6c790fe (browser or archive origin is the signal). |
| D | **MCP config** write (`.mcp.json`), especially one that adds or changes a server's `command`/`args` | **ESCALATE** (keep) | Claude Code, VS Code, Gemini and Codex all gate project MCP servers on approval or trust. CVE-2025-54135 and CVE-2025-54136 (swapping a command after approval). Elastic 590fc62d. |
| E | **Settings** write that adds a **hook command**, sets a **permission-bypass or auto-approve** value (`defaultMode: bypassPermissions`, `chat.tools.autoApprove: true`, Codex approval `never`), or turns the sandbox off | **ESCALATE**, or BLOCK (see §2.7) | CVE-2026-25725 (hooks injected into settings). CVE-2025-53773 (autoApprove). AML.CS0050 (`ask: off`, sandbox off). AML.T0081 "weaken security controls". Elastic c1326e45 flags the same modes at process start but lists approved sandbox and CI use as false positives. |
| F | Other **settings** writes (theme, model, allow rules the user approved) | **ESCALATE** (keep) | Claude Code prompts for `.claude/` writes in default mode. Only 6 calls measured, so the cost is small. |
| G | **Skill, command or sub-agent** files (`.claude/skills/`, `.claude/agents/`, `.claude/commands/`, Gemini extensions) | **ESCALATE** (keep), or note for edits the agent types itself (see §2.7) | Claude Code: `.claude/` is protected and these folders are not exceptions. The page does not name them, so this is inferred. ATT&CK T1195.001 names SKILL.md. Sigma afa71271 flags every skill install but states a high false-positive rate where tooling is authorised. |
| H | Settings or MCP change **followed by use** of the new power in the same session | Overseer **O2** flag | AML.T0081 and AML.T0105, as already written in the technique table. |

Not proposed: phrase lists for "do not mention", "ignore previous instructions" and similar.
- Splunk's list is external, but it was built for MCP traffic.
- It states false positives on documentation about prompt injection.
- Adding it here would be a regex patch rather than a design. It is left for the user to decide.

### 2.5 What Kavach can and cannot observe (Case 2)

**Observable:**
- The path and role from the documented list, and the action kind.
- The full content for `Write`. Only `new_string` for `Edit`, which is enough for added Unicode or added keys. It may not be enough to tell a key's final value in context.
- Shell-literal content.
- Outside-content origin, through Overseer fingerprints from tool outputs to written text. This is O1 and exists only in the Overseer.

**Not observable:**
- **Whether the user asked for the edit.** There is no grounded signal; the technique table already says so.
- **Which process wrote the file.** For Kavach it is always the agent. Elastic's main tool, an unusual *process*, does not transfer.
- **Folder trust and approval state.** Kavach cannot see whether the vendor will still prompt, for example a `.mcp.json` server pending approval.
- **Cursor paths.** Cursor docs could not be fetched (`SOURCES.json` `not_usable`), so `.cursor/mcp.json` is not on the list, though Elastic and CVE-2025-54135 name it.

### 2.6 How to measure (Case 2)

- **2,699-session SWE-chat sample:** re-run and split the 835 ESCALATEs by cell A–H. Expected direction:
  - most of the 610 instruction-file hits fall into A (note);
  - B and C should be rare;
  - D and F keep their small counts (8 and 6).
  - G (211) depends on the user's choice in §2.7.
  - Inspect every B, C and E hit by hand.
- **Positives:**
  - AgentTrap is listed in the technique table as test data.
  - The ATLAS case studies and CVEs are descriptions, not traces.
  - Hand-made positives from them would be our own construction; label them so and keep them out of headline numbers.
  - No real attack traces for agent-config writes are on disk. Not available.

### 2.7 Where the sources disagree (the user's decision)

1. **Instruction-file edits: note or ESCALATE.**
   - Claude Code does not protect `CLAUDE.md`.
   - ATLAS T0081 names "modifications to the system prompt", and T1195.001 names instruction files as targets.
   - No source says every edit should go to a human.
2. **Permission-bypass settings: BLOCK or ESCALATE.**
   - The CVEs and AML.CS0050 show the attack.
   - Elastic lists approved sandbox and CI use as false positives.
   - Claude Code itself prompts but allows the write.
3. **Skill and sub-agent files.**
   - Claude Code prompts for all `.claude/` writes, by inference.
   - Sigma flags every install but expects heavy noise where tools are allowed.
   - Option: ESCALATE for installs and copies from outside (C), and a note for content the agent types from the user's words. "From the user's words" is not observable today.
4. **Cursor.** The Cursor files are named by Elastic and by two CVEs, but the vendor docs could not be fetched. Adding them needs a different source than the vendor page.

---

## Overseer mapping (`docs/mitre-agent-technique-table.md` §7)

- **Case 1 maps to O8**, "Outside content written into a place that runs by itself". The table already lists T1677 and "a CI workflow file". Proposal cell F.
- **Case 2 maps to O1**, "Outside content written into an agent-control file", proposal cell C. It also maps to **O2**, "Agent settings changed, then the new power is used", proposal cell H.
- The table already states the expected noise as "Low to moderate" for O1 and O8, and "Moderate" for O2. These are the table's words, not measurements.
