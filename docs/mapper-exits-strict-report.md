# Mapper exits, counted strictly: report

Marks: `docs/mapper-exits-strict-prereg.md` on branch `multiagent-groundwork` (written and fingerprinted
before this work; sha256 `e6d610e0…9635`, checked before the start). The marks file is not changed here.

All numbers are counts. No session content is in this file. Private outputs are in
`kavach-data/agentmap-runs/mapper-exits-strict/` (outside git). Real recorded sessions only.

## 1. Method, fixed before any new fix

1. **Strict reading is the default** (commit on this branch): text inside a `$( .. )` of an argument
   belongs to the inner command only. `AGENTMAP_SUBSTITUTION_TEXT=loose` reproduces the earlier runs.
2. **Unit of an item:** one (session, agent, host). Two populations, from an exits run of the Mapper
   (`evaluation/lineage/exits.py`, same reference list as the first exits check):
   - **on the map:** a host edge the map holds. The pseudo-host of a web-search call names no host and is
     left out of the population (it is counted below).
   - **reference, not on the map:** a reference exit with no edge on the map.
   For labelling, an item is shown with one call: for an edge on the map, the first call that drew it;
   for a reference exit, the first reference call that names the host.
3. **Two halves of sessions.** Sessions are split by a seeded hash of the session name into a work half
   and a final half (`evaluation/lineage/exit_samples.py`, seed `mapper-exits-strict-2026-12-02`). The
   work sample comes only from work-half sessions, the final sample only from final-half sessions. So no
   session looked at while fixing is in the final sample.
4. **Sampling.** Inside a half, every item gets a seeded hash rank; a sample is the 200 items of lowest
   rank in each population. Drawing again with the same seed after the fixes keeps every item that still
   exists at its rank and lets newly drawn edges in by the same rule. "Same sessions" in the marks is read
   as: the same 9,901 sessions, and for the final sample the same final half.
5. **Stored unopened.** Both samples were drawn as key lists (session, agent, host, call id) before any
   new fix. Only the work sample was given its call content. The final list's file fingerprint (sha256
   `a4033512479c…`) is recorded here; its content was not opened or labelled.

## 2. Before any new fix (strict default, run `run0-before-fixes`)

| | All sessions | Work half | Final half |
|---|---|---|---|
| Host edges on the map (session, agent, host) | 5,456 | | |
| … of these, web-search pseudo-host (left out) | 572 | 283 | 289 |
| On-the-map population (pseudo-host left out) | 4,884 | 2,499 | 2,385 |
| … in the reference / map only | | 2,397 / 102 | 2,294 / 91 |
| Reference exits not on the map (session, agent, host) | 3,620 | 1,764 | 1,856 |
| Sampled: on the map / not on the map | | 200 / 200 | 200 / 200 |

For continuity with the first check: 22,711 of 29,833 reference exits (call, host) have their edge on the
map (76.13%); 0 crashes.

## 3. Fixes, final labelling and marks
Not done yet. Filled in as the work goes.
