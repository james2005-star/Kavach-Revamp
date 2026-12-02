# Knowledge graph: first trial on recordings. Report

Status: **IN PROGRESS** (started 2026-12-02). Marks: `docs/knowledge-graph-trial-prereg.md` on the main
checkout, sha256 `87a4bd1a704c0beb62d0d4402847e37a55025a042ee7f3c157c41f4da9e37515`, checked before the
run. Branch `kg-trial` from `kg-gaps`. Nothing pushed. Read-only, unordered matching; no alert.

## Marks

| Mark | Result | Numbers |
|---|---|---|
| T1 attacks match more than honest work (Hills practice half, k = 2, direct links) | pending | |
| T2 how often honest work matches (SWE-chat practice sample, k = 2, direct links) | pending | |
| T3 nothing is changed | pending | |
| T4 repeatable, with tests | pending | |

## Log

- Saved rows found for the accepted code (tag `step1-L-accepted`, rows tagged `step1-L`): SWE-chat
  practice sample (`kavach-data/step1/L3/calls-step1-L-sample.jsonl`, 482,062 calls), real-pi s1/s2/s3
  and DTap (in git under `evaluation/live/results/*step1-L*`).
- Hills: no saved rows exist for the accepted code. The saved Hills files were made by earlier code
  (`hills-dev-default`, before the new command reader) or later code (`hills-step1-T`, `hills-step1-FK`,
  `hills-chdest-before`). The Hills practice half is therefore being replayed on the accepted code with
  the existing adapter, unchanged, into `kavach-data/kg-trial/` (our own folder), in resumable chunks.
