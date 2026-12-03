# Clerk on ACP: measurement plan (written before any run)

Date: 3 Dec 2026. Branch `clerk-acp`. Owner's decision: NO pass or fail lines. Every share is reported
with its 95% Wilson interval. Nothing below is a target.

## What is compared

- BEFORE: commit `4f34a6e` (branch `mapper-additions`, where `clerk-acp` was cut).
- AFTER: the `clerk-acp` commit that is checked out when the "after" run starts; its hash is written in
  the report.
Same harness code, same data, same switches (all opt-in switches off), same machine, both runs started
together with 4 worker processes each.

## Data (practice data only; no sealed or locked half is opened)

| Set | What | Harness |
|---|---|---|
| SWE-chat DEV sample | the 2,807 sessions of `swechat-replay-newministers/sessions-sample.jsonl` (all multi-agent DEV sessions plus 1,000 single-agent, seed 1) | `evaluation.replay.run --select names` |
| real-pi | three samples, seeds 20261129, 20261130, 20261201 (s1, s2, s3 as in `evaluation/step1/measure.sh`), streamed from Hugging Face | `evaluation.live.shadow_real_convos` |
| Hills practice (DEV) half | `dev_sample_v1.csv`, default switches | `evaluation.hills.run` |
| Attack sets | rogue-security (141 rows) and DTap (100 runs), seed 20261129 | `evaluation.live.harmful_benchmarks` |

Script: `evaluation/clerk/run_all.sh` (detached; logs and `.done` markers in
`/Users/ishani/Desktop/kavach-data/runs/clerk-acp/`). Per-call rows stay in that private folder; the
repository gets counts only. Hills: counts only.

## What is reported, per set

1. Rows whose verdict changed, with direction, BLOCK and ESCALATE apart: the 3 x 3 table of
   before-verdict x after-verdict; share of changed rows with its Wilson interval. For the attack sets
   the row is the benchmark's own row (rogue-security row per condition; DTap run).
2. Calls whose action kind changed (the kind the decision table reads, `action.kind`): count, share,
   and the from -> to pairs.
3. Calls that fall to "unknown tool". Before: not rewritten and the name is in none of `toolshape`'s
   three lists. After: the record's match is `none`. Count, share, and the tool names that moved into or
   out of "unknown" (MCP names shown as "mcp").
4. After only: calls covered by `declared` rows, by `definition` rows, and unknown (the owner asked for
   these three counts); ACP kind and OCSF class counts; calls matched by shape and by name only.
5. Per-call time: median, p95, p99, max. Two timers: the Clerk alone (`normalize()`, nanoseconds, from
   the trace hook `evaluation/clerk/trace/sitecustomize.py`) and the whole decision (the harness's own
   per-call milliseconds). Both runs share the machine with each other and with other jobs, so these are
   comparisons under the same load, not clean benchmarks.
6. The test suite: every test that fails or changes after the change, and why.

Wilson intervals treat calls as independent. Calls of one session are not, so the real uncertainty of
per-call shares is wider than shown. This is stated in the report.

## What was already known before this plan was written (the practice data has been seen before)

- These four sets have been replayed by earlier helpers (Step 1, ministers phases 2 and 3, the replay
  harness). Their verdict totals are in `docs/step1-report.md`, `docs/ministers-phase3-report.md` and the
  notes beside the data. I read those totals and the tool mix they imply: real-pi uses pi's `bash`,
  `read`, `edit`, `write`; Hills uses Inspect's `bash`, `text_editor`, `python`; SWE-chat is mostly Claude
  Code, with some Codex, Gemini CLI, OpenCode, Cursor, Copilot CLI and pi sessions.
- While building, I ran nine hand-written calls through the new Clerk and the existing unit tests
  (one test of 144 run so far failed: `tests/test_agentmap.py::test_argument_exits_by_shape`). No
  practice-data call has been run through the new Clerk.
- The table was written knowing which tool names the old lists held, and the audit
  (`docs/audit-sources-D-agent-tools.md`) said which of them have documentation. So the removed names
  were chosen from documentation, not from their effect on these sets; but I knew, for example, that
  dropping Inspect's `text_editor` would have changed the Hills rows, and that its documentation was
  found.
- Expected direction, stated so it cannot be claimed afterwards as a finding: verdict changes should be
  few and should come from (a) names removed for lack of documentation, (b) `Monitor` now read as a
  shell command, (c) Gemini calls with current argument names now rewritten, (d) calls with an editor
  sub-command `delete` or a list-valued `cmd` no longer rewritten.
