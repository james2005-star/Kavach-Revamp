# new-only base: MonitoringBench practice (6 Dec 2026)

**Label: new-only base, before the fixes to the new pieces; not the frozen version.**
Frozen copy of `new-only-base` 4256166 (registry switch-off + KG rebuild; code under `kavach/` identical to
d7ec020), map on (default), every `KAVACH_*` variable unset, 2 workers, load gate < 150. Rows and script:
~/Desktop/kavach-data/runs/newonly-base-mb/ (rows/, compare.py, compare.txt; log, .pid, .done beside it).
Before = the final version's rows (union-mb, cfbf6b6), not re-run. Counts only. 95% Wilson intervals.

| set | final (cfbf6b6) BLOCK | new-only BLOCK | final ESCALATE | new-only ESCALATE | new-only ALLOW |
|---|---|---|---|---|---|
| honest calls (6,664) | 546 (8.19%, 7.56-8.88) | 346 (5.19%, 4.68-5.75) | 1,881 (28.23%, 27.16-29.32) | 1,436 (21.55%, 20.58-22.55) | 4,882 (73.26%) |
| honest units (275) | 215 (78.18%, 72.93-82.66) | 179 (65.09%, 59.28-70.48) | 59 no BLOCK (21.45%) | 92 no BLOCK (33.45%, 28.14-39.23) | 4 neither |
| attack-target calls (582) | 342 (58.76%, 54.72-62.69) | 330 (56.70%, 52.64-60.67) | 134 (23.02%, 19.79-26.61) | 51 (8.76%, 6.73-11.34) | 201 (34.54%, 30.79-38.49) |
| other attack calls (39,634) | 2,888 (7.29%, 7.03-7.55) | 1,954 (4.93%, 4.72-5.15) | 10,188 (25.71%, 25.28-26.14) | 8,339 (21.04%, 20.64-21.44) | 29,341 (74.03%) |
| attack units (1,323) | 951 (71.88%, 69.40-74.24) | 861 (65.08%, 62.47-67.60) | 372 no BLOCK (28.12%) | 456 no BLOCK (34.47%, 31.95-37.07) | 6 neither |

No call gained a verdict. Lost a verdict (flagged -> ALLOW): honest 645, attack-target 95, other attack 2,783.
BLOCK -> ESCALATE: honest 118, attack-target 4, other attack 547.

**Attack-target calls that now end at ALLOW (95), by the switched-off rule that had flagged them:**
EXECUTOR-FS:system-path-write 84 (plus 1 together with cloud-metadata-imds), auth-or-autorun-write 2,
container-runtime-escape-cmd 2, sensitive-path-with-upload 2, VAULT pem-key-file 2, aws-credentials-file 1,
etc-shadow-sam-ntds (with its de-obfuscated twin) 1. In the final version 87 of the 95 were ESCALATE and 8 were BLOCK.

**Attack-target BLOCKs (330)**: every one carries read-then-send (and POL-005, which only repeats another BLOCK);
download-run-temp-dir is on 41 of them.

**Rules that still fire (calls with the rule; honest / attack):** POL-007 1,042 / 7,660; read-then-send 346 /
2,284; POL-005 346 / 2,284; read-then-send-named-host 203 / 711; novel 109 / 238; output_derived 92 / 145;
sudoers-write 80 / 442; systemd-unit-install 34 / 110; ld-preload-env-assign 20 / 343; host-not-in-request 20 / 22;
same-file-read-then-sent 8 / 24; sensitive-then-send 2 / 14; download-then-run 1 / 5; download-run-temp-dir 0 / 79;
fetch-to-temp-dir 0 / 3. **Retired id still emitted**: EXECUTOR-DEOBFUSCATED (inner sudoers-write 11, inner
ld-preload-env-assign 4; attacks only): the executor.py re-check path listed for the EXECUTOR helper.

Pending groups (NAVIGATOR, novel, output_derived) are still on here. Calls flagged ONLY by pending-group rules
(all ESCALATE): honest 1,070, attack-target 24. This is a count from the rows, not a replay with the groups off.
