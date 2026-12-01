# Knowledge graph v1 (fixed half): build report

Status: **IN PROGRESS** (started 2026-12-01). Marks: `docs/knowledge-graph-v1-prereg.md` on the main
checkout (sha256 `2d2d892994be66936ee563a27e22b0daa981e7e72705d62a56b1aab214a71d52`, checked before the
build). Branch `kg-v1` from tag `step1-L-accepted` (e20f4ee). Nothing pushed.

## Marks

| Mark | Result | Numbers |
|---|---|---|
| K1 every node and edge has a real source | pending | |
| K2 rule links typed and backed | pending | |
| K3 step order copied, never inferred | pending | |
| K4 nothing in Kavach's decisions changes | pending | |
| K5 same graph every time, offline | pending | |
| K6 the covered family can be found | pending | |
| K7 information only | pending | |
| K8 licences and tests | pending | |

Decision: pending.

## Log

- Worktree `/Users/ishani/Desktop/Kavach-Revamp-kg` created on `kg-v1` at e20f4ee.
- Attack Flow corpus fetched again at commit 5f904bb7 into
  `kavach-data/standards/kg-sources/attack-flow/corpus/` (41 files, 10,059,297 bytes); url, commit,
  bytes and sha256 of each file recorded in `kg-sources/SOURCES.json`.
- Project environment (`.venv`, Python 3.12.15) has neither NetworkX nor PyYAML. Nothing was installed
  into it.
