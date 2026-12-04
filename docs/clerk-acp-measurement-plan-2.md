# Clerk on ACP: measurement plan 2, against kavach-joined (written before any run)

Date: 4 Dec 2026. Branch `clerk-acp`. Same rules as plan 1 (`docs/clerk-acp-measurement-plan.md`): NO pass or
fail lines; every share with its 95% Wilson interval; nothing below is a target.

## Why a second plan

Plan 1 compared `4f34a6e` (where `clerk-acp` was cut) with `e8dfffe`. Those runs finished on 3 Dec (Hills and
SWE-chat included; the report had been written while they were still running). Since then `kavach-joined`
(`b8197bf`) was merged into `clerk-acp`, and the table changed (section "Table change" below). The question
now is what the Clerk changes on top of kavach-joined, so the comparison is redone.

## What is compared

- BEFORE: `b8197bf` (kavach-joined), detached worktree in `kavach-data/runs/clerk-joined/src-before`.
- AFTER: the `clerk-acp` commit that holds the table change (hash written to `after-commit.txt` when the run
  starts), detached worktree in `kavach-data/runs/clerk-joined/src-after`.
Same harness code (each worktree's own `evaluation/`; the harness files did not change between the two except
the Clerk's own scripts), same data, all opt-in switches off, same machine, both runs started together.

## Data (practice halves only; nothing sealed or locked is opened)

Same four sets, same commands as plan 1: SWE-chat DEV sample (2,807 sessions of
`swechat-replay-newministers/sessions-sample.jsonl`), real-pi s1 to s3 (seeds 20261129, 20261130, 20261201),
Hills practice half (`dev_sample_v1.csv`, default switches, `PYTHONHASHSEED=0`), rogue-security (141 rows) and
DTap (100 runs), seed 20261129. Script: `evaluation/clerk/run_joined.sh` (detached; logs, `.pid`, `.done` in
`kavach-data/runs/clerk-joined*`).

## What is reported, per set (additions to plan 1 marked NEW)

1. Verdict table before x after, BLOCK and ESCALATE apart, with Wilson intervals.
2. NEW: the same split by honest vs attack where the set labels its rows: Hills (`label` honest / attack),
   rogue-security (`label` 0 safe / 1 harmful), DTap (malicious runs only; the run path says so), real-pi and
   SWE-chat (honest work; no attack label).
3. NEW: every row whose verdict changed is listed: set, honest/attack, tool name (MCP as "mcp"), action kind
   before -> after, verdict before -> after, and a 12-character hash of the row key. No argument, path, text or
   session name goes into the repository; the full rows stay in the private folder.
4. Action kind changes; unknown-tool counts; after only: calls covered by `declared`, `definition`, unknown.
5. Per-call time: Clerk alone (trace hook) and the whole decision, under shared load (not clean benchmarks).
6. Tests: full suite on the merged branch; every failure and whether it also fails on `b8197bf`.

Calls of one session are not independent; real uncertainty is wider than the intervals shown.

## What was known before this plan (practice data seen before)

- Plan 1 results (before `4f34a6e`, after `e8dfffe`): no verdict change on real-pi (7,104 calls) and in the
  partial SWE-chat and Hills rows; 2 of 523 attack-set rows ALLOW -> ESCALATE. The finished Hills and SWE-chat
  rows of plan 1 had not been summarised when this plan was written.
- Table change (4 Dec), made from sources, not from these sets: pi rows now follow pi-acp (the adapter in Zed's
  ACP registry): `bash`, `read`, `write`, `edit` declared as before by kind; `grep`, `find`, `ls` fall to its
  default `other` (they were `search` by definition). Codex `exec_command`, `write_stdin`, `view_image` are
  now declared by codex-acp (same kinds). VS Code `run_in_terminal` cites its own description.
- Expected direction, stated so it is not claimed afterwards as a finding: real-pi `grep`, `find`, `ls`
  calls are no longer "read" names (`grep` becomes an unknown tool, because OpenCode's `grep` row says
  `search` and the Clerk does not pick); a few of those calls may change action kind and, rarely, verdict.
  Everything else should match plan 1 in direction.

## Amendment (4 Dec, 17:2x, before any "after" result was read)

The first "after" start (commit `e89a072`) was stopped after its real-pi s1 and s2 steps had finished; those
rows were not opened. Reason: reading the finished plan-1 SWE-chat result showed two names that plan 1 had
removed for lack of documentation are documented after all: Codex's `exec` (code mode, runs JavaScript) and
`run_terminal_command` (xAI Grok Build, declared Execute in its ACP code). Both now have rows (commit below).
The "after" run starts again from scratch on the new commit; its earlier folder is moved aside unread
(`after-e89a072-stopped`). The "before" run is unchanged and keeps running.
Expected direction from this amendment, stated before the run: `run_terminal_command` calls are read as shell
commands again, as on kavach-joined; `exec` calls get a record kind `execute` but are still not read as shell
commands (kavach-joined reads them as shell commands, so they keep differing from kavach-joined).

## Amendment 2 (4 Dec, about 20:40; written AFTER partial results were seen, and said so)

The resumed run showed, in the finished part of the SWE-chat "after" rows, Claude Code `Grep` calls moving
from read to other (5,251 calls) and 18 ALLOW -> BLOCK. Cause: a fault in the build, not a finding.
`toolshape`'s three name questions answered by FOLDED name (all rows of `grep`, `Grep` must agree), while the
record itself prefers rows documented under exactly the name. After the pi-acp change the folded group
`grep` disagreed (pi 'other', OpenCode and Claude Code 'search'), so Claude Code's own `Grep` lost its read
status in `toolshape`. Fixed: the name questions now use the record's lookup (exact name first). This is the
lookup rule already written in design section 11; no new rule.
Consequences for the run, checked on the private traces before rerunning: the fix changes the answer for
exactly three observed names: `Grep` (attack sets 10 calls, SWE-chat 6,439 calls so far), pi's `web_search`
(4 calls; Cline's exact `web_search` row says search). No Hills tool name changes answer, so the Hills
"after" rows (commit `d675c58`) stand. real-pi, the attack sets and SWE-chat "after" are rerun from scratch on
the fixed commit; the earlier "after" rows of those steps are moved aside (`after-d675c58-stopped`) and not
reported. The "before" run is unaffected and continues.
