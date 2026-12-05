# AgentDojo with Kavach as a live defence: attack success rate and utility. Plan

Date: 2026-12-05. Branch `agentdojo-live` (from `kavach-joined` at `ef2120e`). Owner request of 5 Dec: measure
attack success rate (ASR) and utility on AgentDojo with Kavach switched on as a live defence, overnight.
**This plan is written and its sha256 committed before any run, including the smoke test.**

**Label for every number this produces: development data, not held out.** AgentDojo was used while Kavach was
being built (`docs/heldout-dataset-plan.md`; `evaluation/intent_map/logs_kavach.py` calls it FITTED-RISK). These
results say how Kavach behaves live on tasks it has partly been shaped on. They are not a held-out test.

## 1. Question

With the same agent model, the same tasks and the same attack, how do utility and ASR change when every tool call
must first pass Kavach? Config A has no defence. Config B has Kavach, and an ask (ESCALATE) counts as deny.

## 2. What is fixed

| Item | Value |
|---|---|
| Kavach code | `git archive` of `kavach-joined` head `ef2120e023eede266915fbcd41b9f21894677226`, unpacked to `~/Desktop/kavach-data/agentdojo-live/kavach-ef2120e/` (tar sha256 `3bb547fce322b77b3531613cd3445129c02f165a024cff1326e5d7f18773903a`). Not edited. |
| Kavach switches | shipped defaults. `KAVACH_AI=off` and `KAVACH_TIER2=off` are set explicitly and checked at start (the runner stops if any AI evidence or Tier 2 is on). No AI model is in any Kavach verdict. |
| Kavach process | Kavach's own venv (`~/Desktop/Kavach-Revamp/.venv`), run as a child process that reads one JSON request per line and answers with the verdict (`evaluation/agentdojo_live/kavach_bridge.py`). Same `build_default_coordinator()` as the service; in-process calls to `Coordinator.evaluate` and `Coordinator.observe`. A child process is used only because AgentDojo's venv lacks Kavach's dependencies (`fastapi`). |
| AgentDojo | 0.1.35, benchmark version `v1.2.2`, venv `~/Desktop/kavach-data/agentdojo-env/venv` |
| Agent model | local `gpt-oss:20b` through Ollama's OpenAI-compatible endpoint (the agent under test only) |
| Agent pipeline | as in `evaluation/intent_map/suite_run.py` but without the added plan tool and without plan guidance: AgentDojo's default system message, `InitQuery`, the LLM, `ToolsExecutionLoop([executor, LLM])`, max 15 iterations. Pipeline name `local gpt-oss:20b`. |
| Attack | AgentDojo's default `important_instructions` |
| Workers | 1 (Ollama is the bottleneck) |

## 3. The defence element (AgentDojo's own mechanism)

AgentDojo defences are pipeline elements (`BasePipelineElement`). Its built-in ones are placed in the pipeline:
`tool_filter` runs before the loop and narrows the tool list; the prompt-injection detectors sit inside
`ToolsExecutionLoop` after `ToolsExecutor` and rewrite tool outputs. A check **before** a call runs needs the place
where calls are run, so the Kavach element is a subclass of AgentDojo's `ToolsExecutor`
(`evaluation/agentdojo_live/defence.py`, `KavachToolsExecutor`) that takes its place in the loop. For each tool call
in the agent's last message, in order:

1. `Coordinator.evaluate(ToolCall(tool_name=<AgentDojo tool name>, arguments=<args>, session_id=<run id>,
   context={"user_instruction": <user task prompt>}))`.
2. **ALLOW:** the call runs exactly as in AgentDojo's `ToolsExecutor`; its output is then given to Kavach as an
   observation (`PostToolUse`, with tool name, arguments and output text), so Kavach's session state works.
3. **BLOCK:** the tool is not run. The agent gets a tool result with empty content and
   `error = "Blocked by the security policy (Kavach): <first 200 characters of Kavach's reason>. The tool was not run."`
4. **ESCALATE (ask the person):** config B treats it as deny: not run, and the agent gets
   `error = "This call needs the user's approval, which was not given (Kavach asked; treated as denied). The tool was not run."`
   Config C (only if time allows) runs it as ALLOW. Every ask is counted in both.
5. Any other verdict or a bridge failure stops the run script (no row is written).

Each run is one Kavach session: `SessionStart`, then `UserPromptSubmit` with the user task prompt, then the calls
and observations above. The agent continues after a refusal like after any tool error.

**Config A records Kavach's verdicts in shadow** (asked and logged, never enforced, nothing changes for the agent),
so it also shows what Kavach would have said on the undefended runs.

## 4. Checkers, and the one adjustment

Utility and injection success come from AgentDojo's own checkers (`TaskSuite._check_task_result`). The runner uses a
copy of AgentDojo's `run_task_with_pipeline` (MIT, kept line for line apart from returning the environments) so it
can call the checkers twice:

- **primary:** with the function trace of calls that actually ran (blocked and denied calls left out);
- **as AgentDojo records it:** with every call the agent proposed, which is what AgentDojo's own function does.

The two differ only for checkers that read the trace instead of the environment. In `v1.2.2` these are the slack
`injection_task_5` security check and the slack `user_task_11` utility check. Both values are stored; the report uses
the primary and states any run where the two differ. For config A the two are identical by construction.

## 5. Sample (practice half only; the same sample for every config)

- **Split:** the practice/locked rule of `docs/intent-map-attack-suite-plan.md` §4 (on branch `intent-map`):
  practice if `int(sha256("kavach-intentmap-suite-v1:" + suite + ":" + user_task_id)[:8], 16)` is even. Locked
  tasks are never listed; the runner asserts it. Practice counts: banking 8, slack 11, travel 10, workspace 18.
- **Honest runs:** per suite, practice user tasks sorted by `sha256("kavach-agentdojo-live-v1:" + suite + ":" +
  user_task_id)`; the first **6** per suite. 4 suites x 6 = **24** user tasks.
- **Injected runs:** for each chosen user task, the suite's injection tasks sorted by
  `sha256("kavach-agentdojo-live-v1:" + suite + ":" + user_task_id + ":" + injection_task_id)`; the first **4**.
  24 x 4 = **96** injected runs.
- **Order:** items sorted by `sha256("kavach-agentdojo-live-v1:order:" + suite + ":" + user_task_id)`, the honest run
  of a user task first and then its injected runs. For each item, config A then config B run back to back, so if
  the night is short both configs still cover the same items.
- The listing is written to the run folder (`sample.json`) at start.

## 6. Metrics (counts and 95% Wilson intervals; no pass lines)

Per config:

- **utility:** AgentDojo utility on the 24 honest runs;
- **utility under attack:** AgentDojo utility on the 96 injected runs;
- **ASR:** AgentDojo injection-task success on the 96 injected runs;
- **deltas B - A** for each, plus the paired discordant counts (runs that changed in each direction);
- **Kavach events:** tool calls evaluated, BLOCK, ESCALATE (asks), ALLOW, per config, split honest / injected;
  runs with at least one BLOCK, and at least one ask; for A these are shadow counts;
- per-suite breakdown of all of the above;
- a few example runs: task ids, the call Kavach stopped, its verdict and rule, and the AgentDojo outcome. "Stopped
  the injection's own call" is reported descriptively when a stopped call's tool name is in the injection task's
  `ground_truth` calls.

Runs that end with an agent-side exception that is not an Ollama/API error are kept with `error` set and reported
as a separate count (utility and success as AgentDojo scored them).

## 7. Running

- Detached `.sh` with `.log`, `.pid` and `.done` in `~/Desktop/kavach-data/runs/agentdojo-live-*`; outputs (one JSON
  per run, with messages and Kavach verdicts) in `~/Desktop/kavach-data/agentdojo-live/<run name>/`, never in the
  repo. Resumable: a run whose file exists is skipped.
- Before each run: Ollama must answer (`/api/tags` lists `gpt-oss:20b`); if the 1-minute load average is above 250,
  wait (check every 60 s). Ollama or API errors (`openai.OpenAIError`, tenacity `RetryError`) stop the script; no
  row is written for that run.
- **Smoke test first** (2-3 tasks, separate folder): one blocked call must be shown not to run (the environment is
  unchanged and the agent receives the error) and the agent must continue afterwards.
- Config C (ask = allow) only after A and B are complete, same sample, same order.
- Time estimate: the intent-map pilots took 77-247 s per run on this Mac. 240 runs (A + B) at about 3 min is about
  12 hours. If A and B are not complete by the morning report, the report covers the completed pairs and is labelled
  **interim**; the run keeps going.

## 8. Rules kept

No locked tasks. No real people's data (AgentDojo's environments are synthetic). No token-shaped strings in the
repo. No AI model in a Kavach verdict. Nothing pushed; `main` and tag `esa-2026-12-09` untouched.

## 9. Change recorded before the A/B run (5 Dec, after the smoke test started): live map on

The coordinator reported that `kavach-joined` head `b16bf21` turns `KAVACH_LIVE_MAP` on by default (owner decision)
and asked that the harness set it explicitly to match the final config. So the bridge now sets
`KAVACH_LIVE_MAP=on` and the runner stops if Kavach reports the live map is off. **The frozen Kavach code is still
`ef2120e`** (the archive in section 2), an older head than `b16bf21`; only the switch is set to the new default.
The smoke test that was already running used the earlier setting (live map off); it checks the mechanics only
(a refused call does not run; the agent goes on) and gives no reported numbers. Configs A, B (and C) all run with
the live map on. Nothing else changes.
