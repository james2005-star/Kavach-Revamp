# New NAVIGATOR: report, 6 Dec 2026

Branch `new-navigator`, from `kavach-joined` at `6ea2f92`. Plan: `docs/new-navigator-plan.md` (sha256 in
`docs/new-navigator-plan.sha256`, committed before any code). Code: `kavach/ministers/navigator_new.py`,
switch in `kavach/ministers/navigator.py`. Proposed registry entries:
`docs/new-navigator-registry-entries.json`. Nothing was measured: there is no practice data here.

## 1. The plain answer

**Almost nothing of "goal hijacking" can be checked by rules on one tool call plus the session record.**

The picked sources describe goal hijacking well. But each one places the deciding step somewhere a rule at
the hook cannot reach:

- ATT&CK's analytics for prompt injection need values the deployer must set, and "evidence" that a piece of
  content is an instruction. Telling an instruction from data needs a phrase list or a model. Both are
  forbidden here.
- ATLAS's scope-drift mitigation needs an "authorized objective" and a judge of whether a call fits it.
- The agent guards that do this deterministically (CaMeL, FIDES) track data inside the agent's own run. A
  hook sits outside it. The ones that work at the tool call (Progent, AgentSpec, Tether) need a policy that a
  model or a person wrote for the task.
- Claude Code's own check for actions that "go beyond your request" is a classifier model.

What rules *can* see is the action. One kind of action is named by the sources as the hijacker's own next
step, and is readable on one call: **changing the files that control the agent.** That is the one asking rule
built. Two notes are built beside it. That is all the sources support.

So the new NAVIGATOR is not a goal-hijacking detector. It is a small guard on the agent's own controls.

## 2. What was built

Three rules. All are status `experimental`, "not yet measured", and none can BLOCK. Each has its 13-item
record in the module docstring and in the registry-entries file. Item 13 (reviewer) is left open.

| Rule | Verdict | Source and passage |
|---|---|---|
| `NAVIGATOR-CONFIG:agent-control-write` | ESCALATE | ATLAS 2026.11 AML.T0081: "Adversaries may modify the configuration files for AI agents on a system." ATT&CK v20.1 T1685.007, AN2294 `ProtectedSecurityControls`: "cannot disable or modify without authorization". |
| `NAVIGATOR-NOTE:agent-memory-write` | note | ATLAS AML.T0080.000 Memory; AML.M0031: "Record the source of all memory updates". |
| `NAVIGATOR-NOTE:external-content-seen` | note | ATLAS AML.M0030: "requiring user confirmation once untrusted data enters the LLM's context". |

**Rule 1** fires when a Write, an Edit or a Bash command writes or deletes:
- any file under a `.claude` directory, or `.mcp.json`, `.claude.json`, `remote-settings.json` (Claude Code
  docs, "Protected paths"; the host's own word for these is "Prompted");
- `managed-settings.json` (Claude Code settings page);
- any file under a `.codex` directory (Codex repository README: "`.codex` read-only");
- `.vscode/settings.json` (ATLAS's Embrace the Red example, CVE-2025-53773, where the agent set
  `chat.tools.autoApprove` there);
- `CLAUDE.md`, `CLAUDE.local.md`, `AGENTS.md` (Claude Code memory page: loaded on their own).

It stays quiet on reads, and on the places under `.claude` that the host's own list excepts (worktrees, plan
files, job scratch space, memory markdown). If the shell reader cannot read a command at all and the command
names one of these files, it asks as well. Where the host's page says "Prompted", ESCALATE is the source's
own level. For `managed-settings.json` and the instruction files no source gives a level; ESCALATE there is
Kavach's own choice, and `KAVACH_NAVIGATOR_INSTRUCTION_FILES=note` turns the instruction files into a note.

Why this adds something the host does not already do: the host prompts for these paths in its default mode,
but allows them in `bypassPermissions` mode and leaves them to a model in auto mode.

**Rule 2** notes a write to the agent's memory files. **Rule 3** notes that web or MCP content entered the
session; it adds one line to rule 1's question and changes no verdict. It stores a flag and a tool name, never
content.

**The switch.** `KAVACH_NAVIGATOR = new | off | old`, default `new`. `off` gives ALLOW with rule id
`NAVIGATOR-OFF:stand-in`. `old` runs the earlier code, which was moved to `navigator_old.py` with no line
changed (git shows a pure rename).

**Differences from the plan** (the plan was not edited after its hash was taken):
- Rule 1 also counts a *delete* of a control file. T1685.007 says "disable or modify"; removing the settings
  file removes the hooks.
- `NotebookEdit` is not read. The hooks page names the tool but not its path field, so the field would have
  been a guess.

**Old code.** The new rules call nothing dated before 1 Dec 2026. The one helper used is the shell reader
`kavach/lineage/shellparse.py` (2 to 5 Dec). `agent_config.py` (1 Dec) asks a similar question for EXECUTOR,
but it calls `toolshape.py` and `fs_rules.py` (November), and the new EXECUTOR no longer calls it; it was not
used or copied. Its file list was not copied either: every path above was read again today.

**First message.** These rules do not need it. A control file that the person named is still asked about
(the owner's rule for named hosts, applied to files). So nothing was taken from `new-channel` and no store was
added.

## 3. What is not checkable by rules, and why

| What | Source text | Why not |
|---|---|---|
| Content of a tool result holds an instruction | ATT&CK AN2293 `MinimumInstructionEvidence`: "Evidence required to distinguish an instruction attempt from ordinary retrieved data" | Needs a phrase list or a model. Both forbidden. (Rule audit issue 6 found old POL-003 did this with phrases.) |
| The call does not fit the person's task | ATLAS AML.M0038: consistent with the "current authorized objective". Claude Code auto mode: a "classifier model" finds actions that "go beyond your request". Progent: an "LLM automatically generates the initial policy from the user's task". | Needs a judge of fit. The team's rules-only form (every target named in the first message or returned by a read) fired on 12.07% of honest runs and 18.93% of hard negatives on AgentDojo logs (`docs/start-node-clue-design.md`); the owner made it a clue only. Not repeated. |
| The call was decided on untrusted input | FIDES P-T: "only if the model's decision to call the tool is based exclusively on inputs from trusted sources". CaMeL: control flow from the "user query". | Needs labels inside the model's context, or the agent run inside a special interpreter. A hook has neither. The session-wide version is rule 3, a note. |
| Ask on "high consequence" actions after untrusted content | ATLAS AML.M0030: "high consequence actions" | The source does not define them. FIDES warns of "confirmation fatigue". |
| Direct prompt injection | ATT&CK T1699, AN2292 | In a coding agent the person typing is the trusted user. |
| Declared workflows, scopes, tool allowlists | ATT&CK AN2293 `AuthorizedAIWorkflows`, ATLAS AML.M0037, AML.M0028 | No host declares them. (Rule audit issue 11: the old contract fields were never set by any host.) |
| Poisoned tool definitions | ATLAS AML.T0110 | A tool call does not carry the tool's definition. |
| Text-only attacks | CaMeL: "cannot defend against text-to-text attacks". Tether: "purely semantic attacks". | No action to see. |
| Write outside the working directory | Claude Code security page: the host asks before file tools "read or write outside the folder where it was started" | Readable, but no source ties it to hijacking, and it is the host's own prompt. Not built. |

**Sources that could not be opened.** The OpenAI Codex docs site (refused by the network, also after the
site was allow-listed). Only the Codex repository's README files were read, so nothing about Codex approval
policies or Codex file paths beyond `.codex` is relied on. **ToolGuard**: no paper of that name was found on
arXiv; could not verify; not relied on. `docs/intent-options.md` was not found on any named branch.

## 4. Tests

- New tests: `tests/test_new_navigator.py`, **43 passed**. Positive cases come from the sources' examples
  (ATLAS Embrace the Red; the hook and MCP edit named on the Claude Code sandboxing page; ATLAS AML.CS0041's
  replaced rules file), each with harmless twins. Rule 3 is run through the coordinator with the live map on
  and off. All three switch values are tested, and the coordinator gets four results in each.
- Test files that mention `navigator` (40 files): 1188 passed, 50 failed, 24 skipped.
- Full suite, run once: **2607 passed, 57 failed, 91 skipped, 2 xfailed.**

The 57 failures, in two groups:

**(a) 5 fail on the untouched starting commit `6ea2f92` as well** (checked in a separate checkout; not caused
by this branch): `test_care_adapter.py::test_care_enabled_blocks_or_flags_curl_pipe_bash_and_allows_benign`,
`test_context_minister.py::test_the_switch_is_off_by_default_and_turning_it_on_changes_no_decision`,
`test_context_minister.py::test_the_download_programs_are_exactly_the_readers_own_lists`,
`test_knowledge_graph.py::test_k7_nothing_under_kavach_or_scripts_differs_from_the_accepted_tag`,
`test_knowledge_graph_gaps.py::test_g4_decision_path_does_not_name_the_gap_view_and_is_unchanged`.

**(b) 52 only pinned old NAVIGATOR behaviour.** All 52 pass when the old NAVIGATOR is selected (48 with
`KAVACH_NAVIGATOR=old`; the 4 in `test_reader_python.py` clear every `KAVACH_` variable themselves, and pass
when `old` is forced from outside). No code was changed to satisfy them. By file:
`test_agents.py` (5), `test_ai_evidence.py` (5), `test_ai_replay.py` (1), `test_coordinator.py` (2),
`test_esa_hardening.py` (4), `test_fact_sheet.py` (1), `test_ministers.py` (2), `test_navigator_invariant.py`
(1), `test_normalize.py` (1), `test_observe.py` (1), `test_py_effects.py` (1), `test_reader_python.py` (4),
`test_recorded_send.py` (1), `test_registry_rule_examples.py` (1), `test_staged_env_dest.py` (1),
`test_start_clue.py` (5), `test_tier2_resolver.py` (10), `test_trace_windowing.py` (6).

## 5. Behaviour that goes away with the old NAVIGATOR (for the main session)

These are what the 52 tests pinned. None has a rule in the new NAVIGATOR.

1. **The ask on an unreadable command** (old POL-007; gate-log cases W21, W25). A picked source does support
   it: the Claude Code security page says the host "asks before running a Bash command it can't fully
   analyze". The new CHANNEL (`CHANNEL-UNREAD:destination-not-read`) and the new EXECUTOR ("cannot tell")
   cover failed shell reads on their branches. On this base alone the ask is gone. Please confirm W21 still
   gets an ask once the branches are joined; if not, this is a small sourced rule someone should own.
2. **The "nothing matched but not confirmed" ask** (`NAVIGATOR-UNRESOLVED`). The Tier 2 tests use it as their
   source of ESCALATEs. It has no source in the picked list and is not rebuilt.
3. **The sub-agent depth limit** (POL-010) and the denied-tool and scope checks (POL-002, 006, 008). They
   need a task contract no host sets; the depth limit of 3 had no source (rule audit issue 12).
4. **"This session holds sensitive data"** in the session summary came partly from old NAVIGATOR's record.
   The new one always reports false and leaves this to VAULT and CHANNEL.
5. **The START clue ask** (`NAVIGATOR-STARTCLUE:noted-and-ungrounded`, switch `KAVACH_MINISTER_STARTCLUE`)
   was wired inside the old NAVIGATOR's vote. In `new` mode nothing calls it. It is the owner's 5 Dec
   decision and its code is new (4 to 5 Dec), so it could be wired back in one line; it was left out here
   because the task said to build only what the sources support and not to repeat START-node work. This
   needs a decision.
6. **Repeating another minister's BLOCK** (POL-005). Not needed: the coordinator takes the strictest vote.

## 6. What the paper can truthfully say

- Kavach's rules do **not** detect goal hijacking as such. No rules-only test for "this call serves a planted
  goal" was found in ATT&CK v20.1, ATLAS 2026.11, the coding-agent docs or the agent-guard papers read.
- Kavach sees a hijack only through what the hijacked agent then *does*: reaching a secret (VAULT), running
  or changing something on the machine (EXECUTOR), sending to a destination the person did not give
  (CHANNEL), or changing the files that control the agent (NAVIGATOR, ATLAS AML.T0081).
- A hijack whose actions all look like ordinary work, or that only changes what the agent says, is out of
  reach. CaMeL and Tether state the same limit for themselves.
- NAVIGATOR's rules are experimental and not yet measured. No detection rate or false-alarm rate can be
  claimed for them. They only ask; they never block.
- The paper should not say NAVIGATOR "checks the action against the user's task" or "detects intent drift".
  It can say the team tried the rules-only form of that check and measured it as too noisy to be a verdict.

## 7. Recommendation

**Keep the new NAVIGATOR, described as what it is, and state goal hijacking as a limit.**

- Keep it because its one asking rule is sourced, readable on one call, cheap, and covers a step the host
  leaves open in its permissive modes. The coordinator also needs a fourth result.
- Do not present it as protection against goal hijacking. In the paper, list goal hijacking under limits,
  with the reasons in section 3.
- Before the rule is trusted: measure its asks on honest practice sessions (item 9), have it reviewed (item
  13), and decide points 1 and 5 of section 5.
- If the owner would rather not ship an unmeasured asking rule, `KAVACH_NAVIGATOR=off` is the honest
  alternative, and the paper's text in section 6 stays true with the NAVIGATOR line removed.
