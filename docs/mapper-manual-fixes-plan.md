# Mapper manual fixes: measurement plan

Written 2026-12-03, before any measurement of this branch (`mapper-manual-fixes`, from `mapper-additions`
at 4f34a6e). Owner decision: **no pass/fail lines**. Everything below is reported as counts and shares,
with 95% Wilson intervals for shares. The sha256 of this file is recorded in the report.

## What changes

The reading rules of the Mapper (`kavach/lineage/`) are changed to what each program's own manual says.
Each changed rule cites its source (`[src: ID]`, register `kavach/lineage/reading_sources.json`).
The work is done in jobs; each job is measured against the same "before":

- Job 1: the rules the manuals contradict (list in `docs/audit-sources-D-reading-rules.md`).
- Jobs 2 to 5: rules with no source, the direction facts, the phone pattern, and rules the Mapper lacks.

## Data

- The 9,901 recorded practice sessions listed in `kavach-data/agentmap-runs/specs/full-dev.json`
  (SWE-chat development half and the other local practice sets; no sealed or locked half).
- **Already known, said plainly:** this is practice data. It was used in every earlier Mapper round
  (cleanup, exits, live, additions), and the audit that found the contradictions probed the reader with
  invented one-line commands. Nothing here is a held-out test. The numbers describe how much the maps
  move, not how right they are.
- "Before" numbers already on file for the same code as the branch start (commit e7b0867; 4f34a6e only
  adds documents): offline run `mapper-additions/offline-a0` (file nodes 248,614; shell commands 514,675;
  0 crashes) and replay `mapper-additions/replay-a` (9,901 of 9,901 live maps equal offline; per-event
  time median 0.092 ms, p95 0.619, p99 2.128, max 1,799.65). The "before" is run again on this machine,
  on the same day as the "after", so that times are comparable; the old numbers are quoted beside it.
- Minister verdicts: real-pi parts s1, s2, s3 (300 sessions, 7,104 calls; the seeds and exclusions of
  `evaluation/step1/measure.sh`). "Before" rows: run `mapper-additions/a9-a` (the same code as the branch
  start), switch off and on.

## What is measured, and how it is reported

1. **Map before and after** (offline drawer, `evaluation/lineage/quality.py --draw json`, then
   `evaluation/lineage/manual_fixes_compare.py`): nodes by kind and edges by kind, before and after;
   nodes and edges added and removed, by kind; exits (host nodes; edges with a host at one end) added
   and removed; number of sessions whose map changed, as a share with a 95% Wilson interval.
2. **Crashes**: the number of sessions the drawer could not draw, before and after. Reported whatever it
   is, with the count.
3. **Live equals offline** (`evaluation/lineage/live_replay.py`): all-or-nothing per session; the number
   of sessions whose live map differs from the offline map is reported, with the causes it records.
4. **Time per event** inside the live Mapper: median, p95, p99, max, before and after (one process).
5. **Minister verdicts** (`evaluation/lineage/live_l5.sh`, compared row by row with
   `evaluation/step1/compare_rows.py`): calls with a changed verdict and calls with a changed rule list,
   with `KAVACH_LIVE_MAP` off and on. The map is information only unless that switch is read; the count
   is reported as changed / unchanged.
6. **Unit tests**: the whole suite; every test whose result or text changes is listed with the reason.

## What is not claimed

- No accuracy number. A changed map is "the reading now follows the manual", not "the map is now right";
  no labelled sample is drawn in this round.
- Where a manual does not decide a case, the rule draws nothing and counts a skip reason; those counts
  are reported, not hidden.

## Runs

Long runs are started detached; logs, PID files and `.done` markers are in
`/Users/ishani/Desktop/kavach-data/runs/` (`mapper-manual-fixes-<name>.log`); outputs (drawings, private
rows) in `/Users/ishani/Desktop/kavach-data/runs/mapper-manual-fixes/`. Only counts enter the repository.
