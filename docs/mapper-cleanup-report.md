# Mapper clean-up: report

Marks: `docs/mapper-cleanup-prereg.md` on branch `multiagent-groundwork` (written and fingerprinted before
this work; sha256 `d3f0786b…7b06`, checked before the start). The marks file is not changed here.

All numbers are counts. No session content is in this file. Private outputs are in
`kavach-data/agentmap-runs/` (outside git).

## 1. Baselines, measured BEFORE any Mapper code change

Source: the saved old-Mapper drawings, `kavach-data/agentmap-runs/round4-full/drawings/*/graph.json`.
Tool: `evaluation/lineage/drawing_counts.py` (new, reads drawings only; it does not change the Mapper).

**Coverage:** the saved drawings cover all 9,901 sessions of the baseline run. The session names in
`specs/full-dev.json` and in `round4-full/report.json` are the same list in the same order, and every one
has a `graph.json`. All 9,901 source files are still on disk. The same list is used after the change.

| Baseline | Value |
|---|---|
| Drawings read | 9,901 of 9,901 |
| Command nodes | 107,828 |
| **J0: junk command nodes** (name is a POSIX reserved word, or only digits) | **0** |
| **Host nodes** (P5) | **5,102** |
| **File nodes with an exact basis** (`log-field`, `path-match`, `content-hash`) (P5) | **147,914** |
| File nodes (same as the saved report) | 249,163 |

The exact-basis count was taken two ways (from each node's `bases`, and from the edges) and both give 147,914.

### J0 is zero. What this means for mark P4
The old Mapper already drops reserved words and digit-only names before it draws a command node (its
`RESERVED` set and number test in `shellparse.py`). So by the fixed definition there is nothing to remove,
and "percent removed" is 0 of 0. P4 cannot be scored as a percentage. The mark is not moved or redefined
here. After the change the same count is reported again (it must still be 0).

Names that differ from a reserved word only by letter case (not junk by the fixed definition, shown for
completeness): 8 nodes.

### Exploratory count (NOT a mark), fixed here before the change
The saved drawings do hold odd command names that the fixed definition does not cover. To see whether the
new reader helps, this count is fixed now: a command node whose name is **not** all lower-case
program-name characters (`[a-z][a-z0-9_.+-]*`). It is an upper bound on odd names, not a junk count: real
programs with capitals fall in it too.

| Shape bucket (first match) | Old Mapper |
|---|---|
| has `=` | 211 |
| ends with `:` | 522 |
| starts with `.` | 301 |
| all upper case | 907 |
| starts with an upper-case letter | 2,384 |
| other | 2,606 |
| **Total odd-shaped** | **6,931** (6.43% of 107,828) |

### Other baseline numbers (from the saved `round4-full/report.json`, as quoted in the marks)
Crashes 0; identical on a second run 9,901; median 0.0113 s per session; junk-shaped file nodes 3,874
(strict 9,424); shell commands 514,675 (reader failed on 62; fallback used on 4,519); spawn links 93.07%.

## 2. After the change
Not measured yet. This section is filled in after the code change.
