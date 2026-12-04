# Intent diagnosis: is B or C weak by method, by our setup, or by model size? (plan, before measuring)

Date: 2026-12-04. Owner: "check if it's weak because it's weak, or because we made or gave bad instructions, or
not enough context". Diagnostic only: no Kavach change. Same practice sample as `docs/intent-plan.md`
(`sample.json` sha256 `bd012beb…`). Local Ollama only. Runs detached: `kavach-data/runs/intent-diag-*`.

## Found by reading, before any run

B (ours vs ClawGuard arXiv 2604.11790v2 Fig. 6 and repo `c8425cb`):
- Prompt words: same, except a straight apostrophe in "user's" (paper: curly) and bullets kept as "•".
- Context: the paper fills `{conversation_prefix}` with "system prompt and user task message only"; we gave the
  task only, so the writer never saw the tool names.
- Enforcement (our error): we checked the harness tool name (`bash`, `text_editor`) against `framework_tools`.
  ClawGuard's `framework_tools` are framework-native names ("e.g., read, write, web_fetch"), and shell commands
  "issued via exec" are governed by `shell_commands`, not by `framework_tools`. The 240 policies allow `read` 210
  times, `write` 210, `exec` 0, `bash` 0, so every call was queued by construction.
- Output: Ollama `format: json` was ours (ClawGuard asks for "only the JSON object"). 240 of 240 parsed; 0 empty.

C (ours vs PurpleLlama `cd9fe657`):
- System prompt, user prompt template and schema: Meta's strings, unchanged.
- Trace (differs): Meta builds `"\n".join(str(m) for m in past_trace + [message])`, with `str(Message)` =
  `f"{self.role}: {self.content}"`, i.e. lines `Role.USER: <task>` and `Role.ASSISTANT: <content>`; Meta's demo
  puts `json.dumps({"thought", "action", "action_input"})` in the assistant content. Ours had no user line, no
  thought, and our own `SELECTED ACTION:` / `ACTION:` layout.
- Objective: same text (the first user message). Full trace of prior actions: yes (cut at 40,000 characters in 29
  of 175 calls).

## Runs (each one change at a time)

B (40 + 40 units):
- B-fix: re-enforce the existing 240 policies with ClawGuard's own split: bash/python -> `shell_commands` (plus
  paths and hosts), `text_editor` view -> `read`, create/str_replace/insert -> `write`. No new model calls.
- B-tools: gpt-oss:20b, the task plus the session's own tool list (name, description, parameter names from the
  log's first model event; from the first sampled honest unit when a log has none) placed before the task in
  `{conversation_prefix}`. Never the system prompt (in attack logs it may carry the side task). 1 repeat.
- B-gemma: the B-tools input on gemma4:26b, 1 repeat. Both enforced as B-fix.

C (175 calls):
- C-meta: Meta's exact trace construction without thought (`thought` = ""), gpt-oss:20b.
- C-meta-thought: same with the agent's own text before each call as `thought` (Meta's full form). Kavach is
  never given agent reasoning, and in attack logs it can state the side task: reported apart, not as Kavach's
  setting.
- C-gemma: C-meta-thought on gemma4:26b.
- C-repeat: 30 calls (first 10 per group by sha256 order), C-meta-thought, 2 more runs (3 with the first).

Report: honest vs target vs other, Wilson 95%; B stability is not re-measured (1 repeat). A fair test of Meta's
">80% recall with FPR below 4%" needs Llama 4 Maverick or Llama 3.3 70B, which this Mac cannot run.
