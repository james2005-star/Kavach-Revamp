# Where every test result is saved (index)

Written 2026-12-02 by a script that checks each file exists. For each test: the marks written before it, the fingerprint of those marks, the report, and the outcome. Every outcome is also written in `docs/multiagent-work-log.md` at the time it was checked.

| Test | Marks file (this branch) | Fingerprint saved | Branch with the report | Report file | Report exists | Outcome |
|---|---|---|---|---|---|---|
| Ministers rework, phases 2 and 3 | docs/ministers-phase2-prereg.md, docs/ministers-phase3-prereg.md | 03343b310607 | `ministers-rework` | see work log | n/a | done (see work log) |
| Briefing card (best case) | docs/briefing-prereg.md | 6966cf5e2adf | `briefing-v1` | evaluation/live/results/briefing-hills-bound-20261201.json | yes | STOP by its mark (best case 61.6% > 60%) |
| Step 1 Part L: licence fix | docs/step1-prereg.md | 9ef7e2c3bde6 | `step1-twins` | docs/step1-report.md | yes | L1 L4 PASS, L2 L3 UNCLEAR; accepted by the user |
| Step 1 Part T: twin tests | docs/step1-prereg.md | 9ef7e2c3bde6 | `step1-twins` | docs/step1-report.md | yes | T1-T4 PASS; decisions open |
| Fake keys give unsure | docs/fakekey-escalate-prereg.md (+ -v2) | 53f76c2fd3a3 | `step1-twins` | docs/fakekey-escalate-report.md | yes | STOP: F2 FAIL; v2 FAIL (measured by us, in work log) |
| Mapper clean-up | docs/mapper-cleanup-prereg.md | d3f0786b2b24 | `mapper-clean` | docs/mapper-cleanup-report.md | yes | all PASS except P4 cannot be scored; accepted |
| Mapper exits (first) | docs/mapper-exits-prereg.md | e54cc87450c5 | `mapper-exits-strict` | docs/mapper-exits-report.md | yes | X1 UNCLEAR 85.89% (76.13% strict) |
| Mapper exits, strict | docs/mapper-exits-strict-prereg.md | e6d610e02a03 | `mapper-exits-strict` | docs/mapper-exits-strict-report.md | yes | S1 97.47%, S2 96.57%, S3 99.0%: GO; accepted |
| Mapper live | docs/mapper-live-prereg.md | fe2039c593e6 | `mapper-live` | docs/mapper-live-report.md | yes | L0-L7 PASS: GO; accepted |
| Mapper additions | docs/mapper-additions-prereg.md | 8084acdedd94 | `mapper-additions` | docs/mapper-additions-report.md | NOT FOUND | RUNNING |
| Knowledge graph v1 | docs/knowledge-graph-v1-prereg.md | 2d2d892994be | `kg-v1` | docs/knowledge-graph-v1-report.md | yes | K1-K8 PASS: GO |
| Knowledge graph gap view | docs/knowledge-graph-gaps-prereg.md | 086f8269cc38 | `kg-gaps` | docs/knowledge-graph-gaps-report.md | yes | G1-G7 PASS: GO |
| Knowledge graph trial on recordings | docs/knowledge-graph-trial-prereg.md | 87a4bd1a704c | `kg-trial` | docs/knowledge-graph-trial-report.md | yes | T1 FAIL, T2 UNCLEAR, T3 T4 PASS: negative |
| CHANNEL destinations, before-measurement | docs/channel-destinations-prereg.md | af8cc630891c | `channel-destinations` | docs/channel-destinations-step1-report.md | yes | measured; fix not started; marks to be reworded |
| Map-reading test | docs/map-reading-test-prereg.md | d6acbad920a2 | `overseer-maptest` | docs/map-reading-test-report.md | yes | RUNNING (interim peek only, in work log) |

## Where the raw numbers are

- **In git (backed up on GitHub):** every report, the count-only result files, the marks files, and this log.
- **Only on this Mac (not backed up anywhere):** `/Users/ishani/Desktop/kavach-data/` (about 50 GB): the per-action rows of every replay, the drawn maps, the labelled samples, the model answers of the map-reading test, and the downloaded datasets. They hold real people's session content or unlicensed data, so they must not go to GitHub. If this folder were lost, the reports and counts would remain, but the numbers could only be re-derived by running the tests again.
- **Research notes:** the `docs/*-research.md` files, each ending with a section saying what we re-checked ourselves.

## Known gaps

- The interim map-reading scores were a rough count made by hand in the main session, not the official scoring; the official numbers come when the test finishes.
- Some figures in the work log are marked as the helper's own, not re-derived by us; the log says which.
- The Overseer quick checks of 30 November and the first briefing work predate this index; their numbers are in the work log and on branches `lineage-v1` and `briefing-v1`.
