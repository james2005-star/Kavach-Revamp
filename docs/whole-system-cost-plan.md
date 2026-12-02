# Whole-system speed and cost: measurement plan

Written before any timing is taken on branch `kavach-joined`. Its sha256 is recorded in
`docs/whole-system-cost-report.md`.

## Owner decision

There are no pass or fail lines in this measurement. We report distributions only.

## What is measured

The whole path as it exists on the branch being measured:
hook entry, then the Clerk (`kavach.normalize`), the four ministers, the decision table, and the Speaker.
The live map (`KAVACH_LIVE_MAP`) is measured off and on. If the branch has the context minister
(`KAVACH_CONTEXT_MINISTER`), it is measured off and on as well, with the live map on (it needs the map).
All other optional features stay off (no AI, no Tier 2), as in the earlier replays.

Two layers are timed.

1. **In-process layer (every action).** Each recorded event is handed to `Coordinator.evaluate` (a tool call)
   or `Coordinator.observe` (a prompt, a tool result, an agent start or stop). We time each call with
   `time.perf_counter`. This covers the Clerk, ministers, decision table, Speaker and (when on) the live map.
2. **Hook layer (a subset).** The real hook script `scripts/kavach_vscode_hook.py --agent claude` is started
   as a new process for each event, as the host starts it, and posts to a local Kavach service
   (`uvicorn kavach.api:app` on 127.0.0.1) started by the harness with the same switches. We time each hook
   process from start to exit. This adds Python start-up, the HTTP round trip, and the hook's own checks and
   audit file. The audit folder is a private folder outside git.

Per action we report wall time: median, 95th percentile, 99th percentile, maximum. Tool calls and
observations are reported apart.

Per process we report peak memory (`resource.getrusage(...).ru_maxrss`, which macOS gives in bytes).

Per session, with the live map on, we report the map size: nodes and edges (minimum, median,
95th percentile, maximum), and how many maps reached the limits (5,000 nodes, 20,000 edges) and froze.
A frozen map's size is the limit, not its full size; the count of frozen maps says how often that happens.
The owner needs these real sizes because the current limits have no source.

## Data

Both sets are practice data (no sealed or locked half is opened).

* **SWE-chat practice sample**: the 2,807 DEV-half sessions listed in
  `kavach-data/step1/L3/sessions-step1-L-sample.jsonl` (the same list as the step 1 L3 replay and the context
  minister phase 1 replay). The DEV-half check of `evaluation/replay/run.py` is applied again.
  Replayed with `evaluation/replay` (adapter and `replay_events`), a fresh coordinator per session, the
  recorded machine's disk never looked up.
* **real-pi**: the three parts s1, s2, s3 of `evaluation/step1/measure.sh` (seeds 20261129, 20261130,
  20261201, same exclusions; 300 sessions). The sessions are fetched once from Hugging Face and kept in a
  private cache outside git, so every repetition replays the same bytes. One coordinator per part, as in
  `evaluation/lineage/additions_pi.py`. The dataset commit is recorded; if it differs from the commit of the
  earlier runs (8c593252...), the report says so.
* **Hook layer**: real-pi part s1 only (100 sessions), each event through the real hook process.

## Repetitions

* real-pi in-process layer: 3 repetitions per switch setting, each in a fresh process.
* SWE-chat practice sample: 1 repetition per switch setting (about one hour each), with a pool of worker
  processes (number stated in the report).
* Hook layer: 1 repetition per switch setting.

## Machine

Apple M1 Max, 10 cores (8 performance, 2 efficiency), 32 GB memory, macOS 26.6.2, Python 3.12 (the project's
`.venv`). The machine is shared with other jobs while we measure. We record the load average at the start
and end of every run and print it next to the results. Times taken on a loaded machine are slower than on an
idle one; we do not correct for this.

## Raw data

Raw per-action timings and per-session sizes are written only under `kavach-data/runs/` (outside git). They
hold session names but no recorded content. The repository gets counts and distributions only.

## What was already known (practice data seen before)

* The SWE-chat practice sample and the real-pi parts have been replayed many times before (step 1, Mapper
  live, Mapper additions, context minister phase 1). Their verdicts are known to us.
* Earlier reports give speed numbers for parts of the path: the Mapper additions report (time the live map
  adds per call) and the Mapper cleanup report (seconds per session for the offline Mapper). Earlier replay
  rows also carry a per-call time. Those numbers were taken on other branches and other days; they are not
  reused here.
* No earlier run measured the whole path end to end with the hook process, the peak memory, or the map
  size distribution on these sets.
