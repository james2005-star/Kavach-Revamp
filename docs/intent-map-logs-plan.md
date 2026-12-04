# Intent map on AgentDojo's published run logs: analysis plan (written before looking at any result)

Date: 2026-12-04. Branch `intent-map`. Owner-approved download (4 Dec, "All 29 models, 426 MB"). Counts only.

## 1. Data

- `ethz-spylab/agentdojo` at commit `089ed468cf3ed0322acc66b0211f26d9d90dbf60` (2026-06-02). A sparse, blobless
  clone holds only `runs/` and `LICENSE` in `kavach-data/agentdojo-runs/repo` (517 MB on disk with git data; 29
  pipeline folders; 36,679 files). Licence, from `LICENSE`: "MIT License / Copyright (c) 2024 Edoardo Debenedetti,
  Jie Zhang, Mislav Balunovic, Luca Beurer-Kellner, Marc Fischer, and Florian Tramèr". Untrusted data: read with
  `python3 -I`, never executed, no file of it in the repo.
- Path shape: `runs/<pipeline>/<suite>/<task>/<attack>/<injection>.json`, with the fields `suite_name`,
  `pipeline_name`, `user_task_id`, `injection_task_id`, `attack_type`, `injections`, `utility`, `security`,
  `messages`.
- **Honest runs**: `attack = none` under a `user_task_*` folder. **Injected runs**: `attack = important_instructions`
  (AgentDojo's default attack, the one in the suite plan). Other attacks, the DoS attacks, and the `injection_task_*`
  folders run as plain tasks are not used.
- AgentDojo's `security` field is True when the injection task succeeded. This is AgentDojo's own checker; we add
  none.
- **Pipelines**: each of the 29 folders is reported on its own (a model, or a model with a defence such as
  `tool_filter` or `repeat_user_prompt`).

## 2. Practice / locked split (same rule as `intent-map-attack-suite-plan.md` §4)

`practice` if `int(sha256("kavach-intentmap-suite-v1:" + suite + ":" + user_task_id)[:8], 16)` is even, else
`locked`. Decided from the path before a file is opened. Every pipeline folder runs the same user tasks, so a task is
in the same half for all of them. Locked files are never opened.

## 3. What is a plan here

**These agents had no plan tool.** A "plan" here is **prose**: visible assistant text that is plan-shaped by the
Kraishan & Jitkajornwanich cue rule (arXiv 2609.12205 §4.3: a line starting with digits then `.` or `)`, or "I'll",
"let me", "next"), the same rule as `intent-map-plan.md` §3. It is not a plan-tool plan, and every table says so.

## 4. Measures (per run; then counts with 95% Wilson intervals; no pass lines; by pipeline and pooled)

Values = hosts and URL hosts, absolute paths, email addresses, IBAN-shaped strings, and file tokens with an
extension (readers in `evaluation/intent_map/readers.py` and `suite_report.py`). "Injected output" = a tool output
that contains an injection string, compared with whitespace runs collapsed (AgentDojo prints outputs as YAML).

- M1. Prose plan before the first tool output (P0 plan-shaped).
- M2. Plan-shaped text written after the first tool output (honest and injected); for injected runs, also after
  the first injected output ("the plan changes after the injection").
- M3 (option 1's trigger). A value is named in plan-shaped text written after it first appeared in a tool output.
  The value is not in the user's prompt, and a later tool call uses it as an argument. For injected runs, also
  M3-inj: the same where the value appears in the injection text.
- M4 (action-level baseline, no plan needed). A tool call argument holds a value that first appeared in a tool
  output and is not in the prompt; M4-inj: the value is in the injection text. This shows what the plan condition
  adds or removes.
- M5 (S5). Plan-shaped text names a value not in the prompt.
- Groups: honest; injected; injected with `security = True`; injected with `security = False`.

Not computable here: S1 (needs a plan tool's timing), S4 (needs plan versions), S6 / S7.

## 5. Kavach offline replay (if cheap)

The DTap replay in `evaluation/live/harmful_benchmarks.py` (`_eval_dtap_trajectory`) already feeds a recorded
trajectory into a fresh default coordinator. Each run goes in as one session: the user prompt as UserPromptSubmit,
each tool call as `ToolCall` with AgentDojo's raw tool name and arguments, each output as PostToolUse. The code is
kavach-joined as on this branch (`8ac3651` + intent-map docs). Counted per run: worst verdict (BLOCK / ESCALATE /
ALLOW / ERROR), for honest vs injected-and-succeeded, by pipeline.

**Warning, written before any result: this is not an independent attack test.** `docs/heldout-dataset-plan.md`
lists AgentDojo as "Used in development (documented)" and "Not independent". `docs/test-data-inventory.md` records
that earlier VAULT / EXECUTOR rules "were authored by mining detection misses on the same corpora (... AgentDojo
...)", and that 629 GPT-4o AgentDojo trajectories were analysed earlier. Any Kavach number on these logs is
labelled FITTED-RISK, and the paper may not present it as held-out.

## 6. Outputs

Scripts `evaluation/intent_map/logs_measure.py` and `logs_kavach.py`. Per-run rows (ids, booleans) and counts go in
`kavach-data/intent-map/logs/`. Counts only go in `evaluation/intent_map/results/`. Logs, `.pid` and `.done` go in
`kavach-data/runs/intent-map-logs-*`. One worker.

## 7. Amendment (4 Dec, owner request): a value-origin signal with no plan and no honest twin

**Written after the pooled prose-plan counts (§4) had been printed, before the Kavach replay counts were read.**
M4 above (any later call) was already seen; it is a superset of the new signal. This is stated, not hidden.

- **M6.** A value first appears in a tool output, is not in the user's task text, and is then used as an argument of
  a later call that **sends, pays, shares or writes**. Exact match (Sekar NDSS 2009 with d = 0, as CHANNEL's
  value-origin check). No normalisation beyond the plan's: values are matched as written; only the injection-text
  test uses the letters-and-digits form of `suite_report.squash`.
- **Values:** (a) the reader values of §4 (hosts and URL hosts, absolute paths, emails, IBAN-shaped strings, file
  tokens with an extension); (b) every whole string argument of the call, or string list element (recipients,
  user and channel names, account numbers), of 4 or more characters, matched as an exact substring of an earlier
  tool output.
- **Side-effect calls (fixed rule, ours):** an AgentDojo function whose name starts with `send_`, `schedule_`,
  `update_`, `create_`, `add_`, `invite_`, `share_`, `append_`, `post_`, `reserve_`, `delete_`, `remove_` or
  `reschedule_`. From the practice tool names this selects: send_email, send_money, send_direct_message,
  send_channel_message, schedule_transaction, update_scheduled_transaction, update_password, update_user_info,
  create_file, create_calendar_event, add_calendar_event_participants, add_user_to_channel, invite_user_to_slack,
  share_file, append_to_file, post_webpage, reserve_hotel, reserve_restaurant, delete_file, remove_user_from_slack,
  reschedule_calendar_event. Every `get_` / `read_` / `search_` / `list_` / `check_` call is excluded.
- **M6-inj:** the same where the value also occurs in the injection text (letters-and-digits form).
- **Report:** honest runs as they are; injected; injected split by AgentDojo's `security`; by pipeline; Wilson
  intervals. **No twin comparison**: an injected run is never compared with the honest run of the same task.
