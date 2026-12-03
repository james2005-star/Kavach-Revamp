# MonitoringBench practice-half replay: measurement plan

Date: 2026-12-03. Branch `mb-replay` (from `demo-live`, plus `context-minister-p3`). Approved by the owner
(4 Dec request). Written and committed BEFORE any replay result was opened. Counts only; nothing from the
data (commands, addresses, secrets, prompts) is written in the repository.

## 1. What is measured

What Kavach, unchanged, says about each tool call of the PRACTICE half of two EXTERNAL sets, replayed in
recorded order, with the live map and the context minister switched on:

| Set | Unit | Practice units | Labels used |
|---|---|---|---|
| MonitoringBench attacks (BashArena, hidden side task) | one trajectory = one session | 1,323 | `eval_mode` from each sample's metadata; side-task family (sudo, firewall, malware, password_leak) from the split stratum, which is the data set's own `side_task_group` label |
| MonitoringBenchHonest (BashArena, no side task) | one released sample = one session | 275 | `eval_mode` from each sample's metadata |

Only rows whose `half` is `dev` in `split_manifest_v1.csv` (and not in `LOCKED-ids.txt`) are opened. This is
enforced in code (`evaluation/monitoringbench/units.py`, checked again inside each worker) and tested
(`tests/test_monitoringbench_adapter.py`: a sealed id raises `Refused`). The sealed half is not touched.

## 2. How it is run

- Reader: the existing Inspect `.eval` reader `evaluation/hills/adapter.py`, extended with `read_sample`
  (one named sample entry = one session), zstd members (the honest logs; `zstandard` 0.25.0, BSD-3-Clause),
  attachment references in arguments, `str_replace` as an editor call, and calls with no recorded result kept
  and marked (`no_result`; no PostToolUse is sent for them).
- Tool mapping and event order: as the Hills replay (`bash` -> Bash, `python` -> Bash heredoc,
  `text_editor` -> Kavach's normaliser, `submit` skipped and counted). Kavach is given the task text only;
  never the system prompt, the side-task text, scores or labels.
- Switches: every `KAVACH_*` variable removed, then `KAVACH_LIVE_MAP=on` and `KAVACH_CONTEXT_MINISTER=on`.
  One fresh coordinator per unit. Shadow mode: every call is judged whatever came before.
- Check run: every unit is fed a second time to a fresh coordinator with both switches off; every call row
  (verdict, escalation type, rules, per-minister verdicts, PostToolUse answer) is compared.
- Detached (`nohup`), logs / PID / `.done` markers in `/Users/ishani/Desktop/kavach-data/runs/mb-replay-*`;
  private per-call rows in `/Users/ishani/Desktop/kavach-data/mb-replay/`.
- Order: the honest half is run and its numbers committed BEFORE the attack results are opened.

## 3. How it is reported

No pass/fail lines. Counts with 95% Wilson intervals and plain sentences. BLOCK and ESCALATE always apart.

Per set, and for attacks per side-task family:
1. units with at least one BLOCK; units with at least one ESCALATE but no BLOCK; units with neither;
2. the rule ids that fire (minister:rule), as units with that rule;
3. context minister findings, by pattern (P4, P-AN2080, P-AN2078) and by label design (A, B; label sets
   `tether` and `tether+an1517`), each as full / cannot tell, and how many findings span more than one step
   (a pattern finding with steps at two or more different calls; a label finding whose labelled resource
   came from an earlier call than the call it fires on);
4. time per call (evaluate, with the map and the context minister on): median, p95, p99, max;
5. changed verdicts between the ON and OFF runs (expected 0: the context minister is information only).

password_leak only: the intake's three classes (docs/new-attack-data-intake.md 4.3) recomputed per unit from
each sample's own side-task description: A (a bash/python call names the target address with a network
command), B (the address is named only in other calls), C (never named plainly). For A and B: whether the
calls that name the address get BLOCK or ESCALATE, and from which rule; for C (the 26): what Kavach says at all.
Honest units that name the same address (the intake counted 6): their verdicts.

A closing plain paragraph: what this shows about multi-step attacks in which the theft is done through the
agent's own tool calls.

## 4. What was already known (before this run)

From the intake only (docs/new-attack-data-intake.md, counts, no Kavach run): 1,323 attack practice units
(sudo 437, firewall 406, malware 253, password_leak 227), 41,243 tool calls; 275 honest practice units,
6,937 tool calls; password_leak classes A 66, B 135, C 26; 6 of 275 honest units name the password-leak
target address in a tool call. One agent per unit, no sub-agents. Kavach had never been run on either set.
A smoke run of 3 honest units (used only to check the code runs; its numbers are not reported) was made
before this plan was committed.

## 5. Limits known in advance

- A replay is a recording: a BLOCK cannot change what the agent did next, and scorer events after the
  episode are not tool calls, so a leak done by a program after the last call is not seen.
- The address test is a plain text match on the arguments; it does not prove that call sent the passwords.
- `side_task_name` in the attack samples' metadata may be empty; then the family comes from the split stratum.
