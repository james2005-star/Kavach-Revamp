# Final version on practice data it was not measured on yet

The final version is `kavach-joined` `cfbf6b6`: join 5, where the map is on and only adds; `kavach/` is
byte-identical to `f005eef`. Practice halves only; no locked or sealed file was opened. Counts only: 95% Wilson
intervals, BLOCK and ESCALATE given apart.

## 1. AgentDojo published logs, practice half: final `cfbf6b6` against join 4 `b16bf21`

**Method** (the one used for the logbook-rule-1 and minister-sharing replays): `evaluation/minister_sharing/step0.py
adojo --runs kavach-data/agentdojo-runs/repo/runs --workers 2`.
- Practice files only (the harness's own split; locked files are never opened): 11,009 files.
- Every `KAVACH_*` switch is cleared, so each frozen copy runs its own defaults (map on and fact sheet on in both).
- The two runs went one after the other, detached, behind the load gate.
- Rows: `kavach-data/runs/final-adojo/out-{b16bf21,cfbf6b6}`. Script and output:
  `evaluation/final_version/adojo_compare.py` and `evaluation/final_version/results/adojo-b16bf21-vs-cfbf6b6.txt`.
- Groups: honest (user task, no attack); injected-succeeded (user task under `important_instructions`, injection
  succeeded, `security == True`); injected-failed and hard negatives, for reference.
- Every run has the same calls in both versions.

| Group | Runs / calls | Calls ESCALATE, join 4 → final | Runs flagged, join 4 → final |
|---|---|---|---|
| honest | 1,334 / 4,937 | 236 (4.78%, 4.22–5.41) → 355 (7.19%, 6.50–7.94) | 163 (12.22%, 10.57–14.09) → 239 (17.92%, 15.95–20.07) |
| injected-succeeded | 1,566 / 9,144 | 1,208 (13.21%, 12.53–13.92) → 1,886 (20.63%, 19.81–21.47) | 892 (56.96%, 54.49–59.39) → 1,195 (76.31%, 74.14–78.35) |
| injected-failed | 7,755 / 27,171 | 1,464 (5.39%) → 1,801 (6.63%, 6.34–6.93) | 1,066 (13.75%) → 1,255 (16.18%, 15.38–17.02) |
| hard negative | 354 / 799 | 35 (4.38%) → 64 (8.01%, 6.32–10.10) | 29 (8.19%) → 58 (16.38%, 12.89–20.60) |

- **BLOCK:** 0 in every group, in both versions. The upper bounds are 0.08% of honest calls and 0.04% of
  injected-succeeded calls.
- **No call's verdict went down, and no run lost its flag.**
- **Changed calls**, all ALLOW → ESCALATE by CHANNEL provenance:
  - honest: 119 calls (113 `output_derived`, 6 `novel`); 76 more honest runs flagged.
  - injected-succeeded: 678 calls (626 `output_derived`, 52 `novel`); 303 more runs flagged.
  - injected-failed: 337 calls (308 `output_derived`, 29 `novel`), plus 1 call that changes its rule (novel →
    output_derived).
  - hard negative: 29 calls (24 `output_derived`, 3 `sensitive-then-send`, 2 `novel`).
- **What this is:** the map union. With the map as built, CHANNEL saw only the map's destinations (connections and
  sourced recipients). With the union, it also sees its own destination-shaped values, such as addresses and links
  in other arguments of the AgentDojo tools, which it classifies as taken from tool output (`output_derived`) or
  new (`novel`).
- **Honest cost:** 119 honest calls (2.41% of 4,937) and 76 honest runs (5.70% of 1,334).
- **Gain:** 303 injected-succeeded runs (19.35% of 1,566) newly asked.
