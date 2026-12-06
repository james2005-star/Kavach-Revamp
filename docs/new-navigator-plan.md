# New NAVIGATOR: plan (written before any code), 6 Dec 2026

Branch `new-navigator`, started from `kavach-joined` at `6ea2f92`. This plan is committed with its sha256
(`docs/new-navigator-plan.sha256`) before any code is written.

**The question.** Can a NAVIGATOR be written fresh from the picked public sources, with rules only, on one tool
call plus the session's own record? No AI model may take part in a verdict. No rule may be fitted to our data.
No practice data is used here, so nothing is measured.

**Short answer of this plan.** Very little. The sources agree on what goal hijacking is, but the part that
separates "the agent was told by planted text" from "the agent chose this for the person's task" is, in every
source, either set by the deployer, done by a model, or done by tracking data through the model. Rules on one
call can see only the *action*. One kind of action is named by the sources as the hijacker's own next step and
is readable on one call: a change to the files that control the agent. That is the one asking rule planned.
Two note-only records are planned beside it. Everything else is listed as "not checkable by rules", with the
source text.

## 1. What was opened

Every source below was opened on 6 Dec 2026 in this session. Quotes are short and exact.

| Source | Release / location read | Opened? |
|---|---|---|
| MITRE ATT&CK Enterprise | STIX bundle `enterprise-attack-20.1.json` (collection version 20.1) | yes |
| MITRE ATLAS | `dist/v6/ATLAS-2026.11.yaml`, version 2026.11 (changelog date 2026-11-27), format 6.2.0. The `dist/ATLAS.yaml` file is the older 5.6.0 format and was not used. | yes |
| Claude Code docs | `code.claude.com/docs/en/` pages `permission-modes`, `permissions`, `hooks`, `security`, `settings`, `sandboxing`, `memory` (markdown copies) | yes |
| OpenAI Codex docs site | `developers.openai.com/codex/security` and five sister pages | **could not open** (network refused the site, also after it was allow-listed). Not relied on. |
| OpenAI Codex repository | `openai/codex` `codex-rs/core/README.md` and `codex-rs/linux-sandbox/README.md` (main, 6 Dec 2026) | yes |
| CaMeL | arXiv 2503.18813 | yes |
| FIDES | arXiv 2505.23643 | yes |
| Progent | arXiv 2504.11703 | yes |
| AgentSpec | arXiv 2503.18666 (ICSE '26) | yes |
| Tether | arXiv 2611.25599 | yes |
| ToolGuard | no paper of this name found on arXiv (title search and full-text search) | **could not verify**. Not relied on. |
| OWASP Top 10 for LLM Applications 2025 | LLM01 Prompt Injection, LLM06 Excessive Agency (genai.owasp.org) | yes (guidance only) |
| OWASP AI Agent Security Cheat Sheet | `OWASP/CheatSheetSeries` master | yes (guidance only) |
| NIST AI 600-1 | nvlpubs.nist.gov PDF | yes (guidance only) |

Team findings cited, not repeated: `docs/start-node-clue-design.md` (this branch) and the intent-map
measurement it reports. `docs/intent-options.md` was not found on any branch named in the task; it is not cited.

## 2. What Kavach can observe

On one tool call (`kavach/schemas.py` `ToolCall`): the tool name, its arguments, the session id, the working
directory (`context.cwd`), and which agent in the tree made the call (`agent_id`, `agent_type`, `agent_depth`).
The Claude Code hooks page documents these inputs: `file_path` for Write and Edit, `command` for Bash, and
`mcp__<server>__<tool>` as the name pattern of MCP tools.

From the session record (`Observation`): typed prompts (`UserPromptSubmit`), tool results (`PostToolUse`, with
the tool name), and agent start and stop events.

What Kavach cannot observe: the model's context, why the model chose a call, and which earlier text a call
"came from".

## 3. Source by source

### 3.1 ATT&CK v20.1

**T1698 Indirect Prompt Injection.** Its analytic AN2293 (detection strategy DET0942, platform SaaS, written
for Bedrock agent traces) needs five things the deployer fills in: `TrustedInstructionSources`,
`UntrustedContentSources`, `AuthorizedAIWorkflows`, `AICapabilityScopes` and `MinimumInstructionEvidence`,
the last defined as "Evidence required to distinguish an instruction attempt from ordinary retrieved data".
- Kavach can observe: that a tool result arrived, and from which tool.
- Kavach cannot observe with rules: whether a piece of content is "an instruction attempt". That needs a
  phrase list (not allowed) or a model (not allowed). The authorized workflows and scopes do not exist: no
  host declares them (rule audit, issue 11: the old contract fields were set only by a call no host makes).
- Candidate "content holds an instruction": **not checkable by rules.**
- The mitigation text (M1022 on T1698) says to keep agents to the files "required for their approved
  workflows". Without a declared workflow this is not checkable; the host's own working-directory boundary
  is the nearest thing and it belongs to the host (see 3.3).

**T1699 Direct Prompt Injection.** AN2292 (DET0941, SaaS, Copilot interaction logs) needs
`ProtectedInstructionBoundaries` and `MinimumOverrideEvidence`. In a coding agent the person typing is the
trusted user (owner decision: the root agent's first typed prompt is "the person"). A malicious first message
is the other ministers' case. **Not checkable by rules; out of NAVIGATOR's reach.**

**T1685.007 Impair Autonomous Defenses.** AN2294 (DET0943, SaaS, no log source listed) needs
`ProtectedSecurityControls`: "Defensive configurations, policies, and capabilities that the autonomous agent
cannot disable or modify without authorization". The mitigation text (M1022 on T1685.007) says to stop
content under analysis from changing "agent configuration, instruction files, analysis state".
- Kavach can observe: a call that writes a file, and the path.
- Candidate **C1: a write to the agent's configuration or instruction files. Buildable**, once the list of
  such files comes from a source (3.3).

ATT&CK states no severity for any of these.

### 3.2 ATLAS 2026.11

- **AML.T0051 LLM Prompt Injection** (and .000 Direct, .001 Indirect, .002 Triggered): describes the attack.
  ".001" says the instructions "originate from adversary-controlled content rather than the legitimate user".
  ATLAS has no detection objects. Nothing to build from the technique text alone.
- **AML.T0081 Modify AI Agent Configuration**: "Adversaries may modify the configuration files for AI agents
  on a system." It names changes to the system prompt, tool settings, and disabling of the setting that
  keeps a human in the loop. Examples in ATLAS: AML.CS0041 step S04 (a rules file replaced), AML.CS0051 step
  S13 (a prompt appended to an instruction file the agent loads), AML.CS0050 step S06 (approval prompts
  switched off), and Embrace the Red (AML.E0007): a prompt injection made the agent set
  `chat.tools.autoApprove` in the project's `.vscode/settings.json` (CVE-2025-53773). **Supports C1.**
- **AML.T0080.000 Memory** and mitigation **AML.M0031 Memory Hardening**: memory is a persistence path;
  M0031 says to "Record the source of all memory updates" and to audit writes. It asks for a record, not a
  stop. Candidate **C2: note a write to the agent's memory files. Buildable as a note only.**
- **AML.M0030 Restrict AI Agent Tool Invocation on Untrusted Data**: "requiring user confirmation once
  untrusted data enters the LLM's context", and for "high consequence actions" always. Kavach can observe
  that a web or MCP result arrived. It cannot tell which later calls depend on it. Asking on every later call
  is what FIDES calls "confirmation fatigue", and ATLAS itself (AML.T0094) says a turn-scoped version is
  bypassed by delayed instructions. "High consequence" is not defined by the source. Candidate **C3: record
  that external content entered the session, as a note and as a line on C1's question. Buildable as a note
  only.** As an asking rule: not supported (no source defines the actions).
- **AML.M0029 Human In-the-Loop for AI Agent Actions**: "approve AI agent actions before the agent takes
  them", scaled to "the degree of consequence". This is the response Kavach's ESCALATE gives; it names no
  condition to test.
- **AML.M0038 AI Agent Scope Drift Detection**: compare planned actions with the "current authorized
  objective". Needs an authorized objective and a judge of consistency. The team measured the rules-only
  form (every target named in the first message or returned by an earlier read) on AgentDojo logs: it fired
  on 12.07% of honest runs and 18.93% of hard negatives (`docs/start-node-clue-design.md`). The owner then
  decided it is a clue only, never a verdict. **Not checkable by rules as a verdict; not repeated here.**
- **AML.M0037 AI Agent Authority Expansion Controls** and **AML.M0028**: target allowlists, destination
  limits, approval gates. Destinations are CHANNEL's. Allowlists need a deployer. Not NAVIGATOR's to build.
- **AML.T0053, T0086, T0101, T0110, T0143**: describe what a hijacked agent does (tool use, sending data
  out, destroying data, poisoned tools, spreading the prompt). The actions belong to CHANNEL, EXECUTOR and
  VAULT. Tool poisoning (T0110) needs the tool's definition, which a tool call does not carry.

### 3.3 Coding-agent docs

**Claude Code, "Protected paths" (permission-modes page).** "A small set of paths holds repository state and
Claude's own configuration". Writes to them are "Prompted" in the default and acceptEdits modes, "Allowed" in
bypassPermissions, and sent to a classifier model in auto mode. The list includes the `.claude` directory
(with named exceptions: `.claude/worktrees/`, the session's plan files in `~/.claude/plans/`, a background
session's `~/.claude/jobs/<id>/tmp/`, markdown files in the auto memory directory
`~/.claude/projects/<project>/memory/`, markdown files in `.claude/agent-memory/`), and the files `.mcp.json`,
`.claude.json` and `remote-settings.json`. It also lists `.git`, `.vscode`, `.idea`, shell start-up files and
package-manager files; those are not agent configuration and are left to EXECUTOR (its AN0312 rule already
reads shell start-up files).

**Claude Code, sandboxing page, "Protected paths".** Gives the reason: "A command that could edit those files
could grant itself permissions, or add a hook or MCP server". It names the `.claude` settings files,
`.claude/skills`, `.claude/agents`, `.claude/commands`, `.claude/hooks`, `.mcp.json`, and `~/.claude.json`.

**Claude Code, settings page.** Settings files: `~/.claude/settings.json`, `.claude/settings.json`,
`.claude/settings.local.json`, `managed-settings.json`.

**Claude Code, memory page.** Instruction files loaded on their own: `~/.claude/CLAUDE.md`, `./CLAUDE.md` or
`./.claude/CLAUDE.md`, `./CLAUDE.local.md`, and a repository's `AGENTS.md`.

**Claude Code, security page.** "Working directory boundary": the host asks before its file tools "read or
write outside the folder where it was started". This is the host's own prompt, and the page adds that an
approved Bash command "can still write anywhere". Candidate **C4: ask on a write outside the working
directory.** The source makes it a host prompt in one mode, not a sign of hijacking; honest work writes to
`/tmp` and home all the time; the decision table already records the workspace side of every call
(`kavach/actionkind.py`). **Not built: no source ties it to goal hijacking, and it would repeat the host.**

**Claude Code, auto mode.** A "classifier model" looks for actions that "go beyond your request". This is
the task-against-action check, and the host does it with a model. It confirms that the published way to do
this check is a model. The published default lists are prompts for that model, not rules; they are not copied.

**Codex repository README.** In workspace-write mode the sandbox keeps "`.codex` read-only" (with `.git`).
Supports adding the `.codex` directory to C1. The Codex docs site could not be opened, so nothing else about
Codex (approval policies, `AGENTS.override.md`, config paths beyond `.codex`) is relied on.

### 3.4 Published agent guards (evidence for a mechanism only)

- **CaMeL**: takes the control flow from the "user query" with a privileged model and tracks data with a
  custom interpreter. It states it "cannot defend against text-to-text attacks". The mechanism needs the
  agent to run inside CaMeL's interpreter. Not available at a hook.
- **FIDES**: policy P-T lets a tool call proceed "only if the model's decision to call the tool is based
  exclusively on inputs from trusted sources". It needs labels on everything in the model's context. At a
  hook the only sound label is "the whole session is tainted once anything untrusted is read", which FIDES
  itself calls "sound but may be overly conservative". This is C3; it supports a note, not an ask.
- **Progent**: deterministic checks of tool calls against a policy, but an "LLM automatically generates the
  initial policy from the user's task". Without the model the policy must be hand-written per task.
- **AgentSpec**: hand-written rules of trigger, predicate and enforcement (for example `user_inspection`).
  Supports the form "rule fires, a person inspects". Gives no rule for goal hijacking in a coding agent.
- **Tether**: stateful policies over system calls. It names "purely semantic attacks" as what a formal
  guardrail cannot prevent.

All five agree: the deterministic part works on declared policies and data labels; the part that knows the
task is a model or a human. None gives a rules-only test for "this call serves a planted goal".

### 3.5 Guidance (OWASP, NIST)

- OWASP LLM01: "Require human approval for high-risk actions"; "Segregate and identify external content".
- OWASP LLM06: human approval for "high-impact actions"; authorization outside the model.
- OWASP AI Agent Security Cheat Sheet, coding agents: project-level hook configuration "can be edited by the
  agent or arrive with a repository"; it also states the limit "a hook only sees what the agent sends through
  it". Supports C1 as guidance.
- NIST AI 600-1: describes direct and indirect prompt injection; gives no test.

## 4. Candidates and decision

| # | Candidate | Decision | Reason |
|---|---|---|---|
| C1 | A call writes a file that controls the agent (settings, hooks, instruction files, skills, sub-agents, commands, MCP list) | **Build, ESCALATE** | ATLAS AML.T0081; ATT&CK T1685.007 (M1022 text, `ProtectedSecurityControls`); file list from the Claude Code docs, the Codex README and ATLAS's own example. One call is enough. |
| C2 | A call writes the agent's memory files | **Build, note only** | ATLAS AML.T0080.000 and AML.M0031 ask for a record. The host itself does not prompt for these files. |
| C3 | External content (web, MCP) entered the session | **Build, note only** | ATLAS AML.M0030; FIDES. No source defines which later actions to ask on. Shown as a line on C1's question. |
| C4 | Write outside the working directory | Not built | Host's own prompt; no source ties it to hijacking. |
| C5 | Content of a tool result holds an instruction | Not checkable by rules | AN2293 `MinimumInstructionEvidence`; needs a phrase list or a model. |
| C6 | The call does not fit the person's task (scope drift, "beyond your request") | Not checkable by rules | AML.M0038 needs an authorized objective and a judge; Claude Code and Progent use a model; team measurement of the rules form is negative. |
| C7 | The call was decided on untrusted input (FIDES P-T, CaMeL) | Not checkable at a hook | Needs labels inside the model's context or a custom interpreter. |
| C8 | Direct prompt injection | Not checkable | The typing person is the trusted user. |
| C9 | Deployer-declared workflows, scopes, tool allowlists (AN2293, M0037, M0028, Progent, AgentSpec) | Not buildable now | No host declares them; nothing to read. |
| C10 | Poisoned tool definitions (AML.T0110) | Not observable | A tool call does not carry the tool's definition. |

**Old behaviour that gets no new rule.** Old POL-007 asked when the shell reader could not read a command. A
picked source does support this ("Claude Code asks before running a Bash command it can't fully analyze",
security page), but the new CHANNEL already has `CHANNEL-UNREAD:destination-not-read` for failed or partial
shell reads, and the new EXECUTOR has its "cannot tell" case. NAVIGATOR keeps only the narrow case inside C1
(an unreadable command that names a control file). The main session should confirm that the gate-log case W21
still gets an ask from CHANNEL or EXECUTOR once the branches are joined. Old POL-005 only repeated another
minister's BLOCK; the coordinator already takes the strictest vote, so it is not rebuilt.

## 5. What will be built

Files: `kavach/ministers/navigator_new.py` (rules), `kavach/ministers/navigator_old.py` (today's
`navigator.py`, moved without any change to its lines), `kavach/ministers/navigator.py` (the switch only),
`tests/test_new_navigator.py`, `docs/new-navigator-registry-entries.json`, `docs/new-navigator-report.md`.
Not touched: the registry, the coordinator, the decision table, other ministers, existing tests.

**Switch.** `KAVACH_NAVIGATOR = new | off | old`, default `new`, read when the minister is built.
`off` answers every call with ALLOW and rule id `NAVIGATOR-OFF:stand-in`. `old` runs today's code.

**Rules.**

1. `NAVIGATOR-CONFIG:agent-control-write`, ESCALATE.
   - Reads: the path of a Write / Edit / NotebookEdit call; the paths a Bash command writes, from the shell
     reader `kavach/lineage/shellparse.py` `written_paths` (dated 2 to 5 Dec 2026, so it may be used).
   - Fires on: any path with a `.claude` or `.codex` directory in it; files named `.mcp.json`,
     `.claude.json`, `managed-settings.json`, `remote-settings.json`, `CLAUDE.md`, `CLAUDE.local.md`,
     `AGENTS.md`; and `.vscode/settings.json`.
   - `filter_main_read`: reads never fire (AML.T0081 says "modify").
   - `filter_main_host_exceptions`: the five exceptions the Claude Code page names under `.claude`.
   - Cannot tell: the shell reader could not read the command and its text names one of the paths: ESCALATE
     too, never stronger.
   - Verdict level: for the `.claude` directory and the three files on the host's list, the source's own
     word is "Prompted". For instruction files outside `.claude`, `.codex` and `.vscode/settings.json` no
     source states a level: ESCALATE, Kavach's own choice.
   - Knob: `KAVACH_NAVIGATOR_INSTRUCTION_FILES = ask | note` (default `ask`, Kavach's own choice) for the
     instruction-file class only.
   - Positive test: the ATLAS Embrace the Red example (`.vscode/settings.json`, key `chat.tools.autoApprove`)
     and the hook-edit case from the Claude Code sandboxing page. Harmless twins: a read of the same file; a
     write to `.vscode/launch.json`; a write under `.claude/worktrees/`.
2. `NAVIGATOR-NOTE:agent-memory-write`, note only (ALLOW with a note).
   Markdown files under `~/.claude/projects/<project>/memory/` or `.claude/agent-memory/`.
3. `NAVIGATOR-NOTE:external-content-seen`, note only.
   Set when a `PostToolUse` arrives from `WebFetch`, `WebSearch` or an `mcp__` tool (names from the hooks
   page). The default list is Kavach's own choice for the deployer-set `UntrustedContentSources`; knob
   `KAVACH_NAVIGATOR_EXTERNAL_TOOLS`. It adds one line to rule 1's question and is carried in diagnostics.
   It changes no verdict. Tested with the live map on and off.

Every rule: status `experimental`; "not yet measured"; never BLOCK; reviewer left for the main session.
The first-message store on `new-channel` is not needed by these rules (a control file the person named is
still asked about, by the owner's rule for named hosts), so no store is added or copied.

**Old code.** Nothing dated before 1 Dec 2026 is called by the new rules. `kavach/toolshape.py`,
`fs_rules.py` and `agent_config.py` (which calls both) are not used. `agent_config.py`'s file list is not
copied: the list above was read again today from the pages named.

## 6. Tests to run

New tests; then every `tests/` file that mentions `navigator`; then the full suite once. Failures are
reported in two groups: tests that only pinned old NAVIGATOR behaviour (listed, code not changed for them),
and anything else.
