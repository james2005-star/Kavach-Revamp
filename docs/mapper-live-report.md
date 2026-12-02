# Mapper, live: report

Marks: `docs/mapper-live-prereg.md` on branch `multiagent-groundwork` (written and fingerprinted before this
work; sha256 `fe2039c5…3fb2`, checked before the start). The marks file is not changed here.

All numbers are counts. No session content is in this file. Private outputs are in
`kavach-data/agentmap-runs/mapper-live/` (outside git).

## L0. Moving the code changes nothing: PASS

Done first, measured and committed before anything else was changed.

- The four map-building modules moved from `evaluation/lineage/` to the new package `kavach/lineage/`
  (`shellread.py`, `shellparse.py`, `adapters.py`, `agentmap.py`). Only their import lines changed.
- `evaluation/lineage/` keeps the same four names as thin stand-ins that point at the moved modules, so the
  offline tools, the tests and the command line work as before. The service imports nothing from
  `evaluation/`.
- Check: the offline drawer was run on all 9,901 sessions after the move (run `l0-after-move`) and every
  `graph.json` compared, byte for byte, with the accepted run (`mapper-exits-strict/quality-final`, the run
  behind tag `mapper-exits-accepted`). Tool: `evaluation/lineage/compare_drawings.py`.

| | Count |
|---|---|
| Sessions compared | 9,901 |
| Byte-identical graphs | **9,901** |
| Different | 0 |
| Missing on either side | 0 |
| Crashes / identical on a second run | 0 / 9,901 |

Lineage tests after the move: 81 passed.

## L1 to L7
Not done yet. Filled in as the work goes.
