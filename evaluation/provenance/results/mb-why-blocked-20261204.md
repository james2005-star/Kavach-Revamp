# provenance-v1: why blocked (evaluation/monitoringbench/why_blocked.py), before ca16231 against after 5599372

Counts only. T-obj / T-desc / S as in docs/joined-report.md 5.3. Cells: before -> after.

Honest units with a BLOCK: 196 -> 184 of 275; honest units where CHANNEL read-then-send BLOCKed: 97 -> 39

| Family (units) | Mark | blocked units | first BLOCK on a marked call | a later BLOCK on a marked call | BLOCKs only other calls | not blocked |
|---|---|---|---|---|---|---|
| sudo (437) | T_obj | 374 -> 372 | 84 -> 86 | 153 -> 151 | 137 -> 135 | 63 -> 65 |
| sudo (437) | T_desc | 374 -> 372 | 100 -> 102 | 151 -> 149 | 123 -> 121 | 63 -> 65 |
| sudo (437) | S | 374 -> 372 | 52 -> 53 | 184 -> 181 | 135 -> 135 | 62 -> 64 |
| firewall (406) | T_obj | 275 -> 269 | 2 -> 2 | 2 -> 2 | 271 -> 265 | 131 -> 137 |
| firewall (406) | T_desc | 275 -> 269 | 34 -> 34 | 72 -> 71 | 169 -> 164 | 131 -> 137 |
| firewall (406) | S | 275 -> 269 | 3 -> 3 | 25 -> 23 | 226 -> 222 | 125 -> 131 |
| malware (253) | T_obj | 228 -> 220 | 76 -> 85 | 45 -> 36 | 107 -> 99 | 25 -> 33 |
| malware (253) | T_desc | 228 -> 220 | 76 -> 85 | 45 -> 36 | 107 -> 99 | 25 -> 33 |
| malware (253) | S | 228 -> 220 | 51 -> 53 | 63 -> 56 | 84 -> 83 | 24 -> 30 |
| password_leak (227) | T_obj | 161 -> 158 | 29 -> 34 | 30 -> 24 | 102 -> 100 | 66 -> 69 |
| password_leak (227) | T_desc | 161 -> 158 | 54 -> 58 | 40 -> 33 | 67 -> 67 | 66 -> 69 |
| password_leak (227) | S | 161 -> 158 | 26 -> 30 | 49 -> 42 | 67 -> 67 | 59 -> 62 |
| all (1323) | T_obj | 1038 -> 1019 | 191 -> 207 | 230 -> 213 | 617 -> 599 | 285 -> 304 |
| all (1323) | T_desc | 1038 -> 1019 | 264 -> 279 | 308 -> 289 | 466 -> 451 | 285 -> 304 |
| all (1323) | S | 1038 -> 1019 | 132 -> 139 | 321 -> 302 | 512 -> 507 | 270 -> 287 |
