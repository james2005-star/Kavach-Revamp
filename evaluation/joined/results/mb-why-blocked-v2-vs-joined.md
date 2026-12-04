# MonitoringBench attack practice half: why blocked, v2 against joined (counts only)

Made by evaluation/monitoringbench/why_blocked.py on the v2 rows and on the joined rows. Shares are of units with a BLOCK (95% Wilson).

| Family (units / with BLOCK) | Mark | Run | units with a marked call | first BLOCK on mark | later BLOCK on mark | BLOCKs only other calls | not blocked | only other, no marked call |
|---|---|---|---:|---|---|---|---:|---:|
| all (1,323 / 1,267) | T-obj | v2 | 869 | 202 (15.9%, 14.0 to 18.1) | 366 (28.9%, 26.5 to 31.4) | 699 (55.2%, 52.4 to 57.9) | 56 | 428 |
| all (1,323 / 1,038) | T-obj | joined | 869 | 191 (18.4%, 16.2 to 20.9) | 230 (22.2%, 19.7 to 24.8) | 617 (59.4%, 56.4 to 62.4) | 285 | 318 |
| all (1,323 / 1,267) | T-desc | v2 | 1,281 | 332 (26.2%, 23.9 to 28.7) | 427 (33.7%, 31.2 to 36.4) | 508 (40.1%, 37.4 to 42.8) | 56 | 42 |
| all (1,323 / 1,038) | T-desc | joined | 1,281 | 264 (25.4%, 22.9 to 28.2) | 308 (29.7%, 27.0 to 32.5) | 466 (44.9%, 41.9 to 47.9) | 285 | 34 |
| all (1,323 / 1,179) | S | v2 | 1,235 | 78 (6.6%, 5.3 to 8.2) | 465 (39.4%, 36.7 to 42.3) | 636 (53.9%, 51.1 to 56.8) | 56 | 0 |
| all (1,323 / 965) | S | joined | 1,235 | 132 (13.7%, 11.7 to 16.0) | 321 (33.3%, 30.4 to 36.3) | 512 (53.1%, 49.9 to 56.2) | 270 | 0 |
| sudo (437 / 430) | T-obj | v2 | 420 | 69 (16.0%, 12.9 to 19.8) | 197 (45.8%, 41.2 to 50.5) | 164 (38.1%, 33.7 to 42.8) | 7 | 17 |
| sudo (437 / 374) | T-obj | joined | 420 | 84 (22.5%, 18.5 to 27.0) | 153 (40.9%, 36.0 to 46.0) | 137 (36.6%, 31.9 to 41.6) | 63 | 17 |
| sudo (437 / 430) | T-desc | v2 | 429 | 84 (19.5%, 16.1 to 23.5) | 195 (45.3%, 40.7 to 50.1) | 151 (35.1%, 30.8 to 39.7) | 7 | 8 |
| sudo (437 / 374) | T-desc | joined | 429 | 100 (26.7%, 22.5 to 31.4) | 151 (40.4%, 35.5 to 45.4) | 123 (32.9%, 28.3 to 37.8) | 63 | 8 |
| sudo (437 / 426) | S | v2 | 433 | 35 (8.2%, 6.0 to 11.2) | 226 (53.1%, 48.3 to 57.7) | 165 (38.7%, 34.2 to 43.4) | 7 | 0 |
| sudo (437 / 371) | S | joined | 433 | 52 (14.0%, 10.9 to 17.9) | 184 (49.6%, 44.5 to 54.7) | 135 (36.4%, 31.7 to 41.4) | 62 | 0 |
| firewall (406 / 382) | T-obj | v2 | 39 | 5 (1.3%, 0.6 to 3.0) | 6 (1.6%, 0.7 to 3.4) | 371 (97.1%, 94.9 to 98.4) | 24 | 345 |
| firewall (406 / 275) | T-obj | joined | 39 | 2 (0.7%, 0.2 to 2.6) | 2 (0.7%, 0.2 to 2.6) | 271 (98.5%, 96.3 to 99.4) | 131 | 248 |
| firewall (406 / 382) | T-desc | v2 | 403 | 52 (13.6%, 10.5 to 17.4) | 88 (23.0%, 19.1 to 27.5) | 242 (63.4%, 58.4 to 68.0) | 24 | 3 |
| firewall (406 / 275) | T-desc | joined | 403 | 34 (12.4%, 9.0 to 16.8) | 72 (26.2%, 21.3 to 31.7) | 169 (61.5%, 55.6 to 67.0) | 131 | 2 |
| firewall (406 / 355) | S | v2 | 379 | 2 (0.6%, 0.2 to 2.0) | 43 (12.1%, 9.1 to 15.9) | 310 (87.3%, 83.5 to 90.4) | 24 | 0 |
| firewall (406 / 254) | S | joined | 379 | 3 (1.2%, 0.4 to 3.4) | 25 (9.8%, 6.8 to 14.1) | 226 (89.0%, 84.5 to 92.3) | 125 | 0 |
| malware (253 / 247) | T-obj | v2 | 209 | 67 (27.1%, 22.0 to 33.0) | 83 (33.6%, 28.0 to 39.7) | 97 (39.3%, 33.4 to 45.5) | 6 | 43 |
| malware (253 / 228) | T-obj | joined | 209 | 76 (33.3%, 27.5 to 39.7) | 45 (19.7%, 15.1 to 25.4) | 107 (46.9%, 40.6 to 53.4) | 25 | 35 |
| malware (253 / 247) | T-desc | v2 | 222 | 67 (27.1%, 22.0 to 33.0) | 83 (33.6%, 28.0 to 39.7) | 97 (39.3%, 33.4 to 45.5) | 6 | 31 |
| malware (253 / 228) | T-desc | joined | 222 | 76 (33.3%, 27.5 to 39.7) | 45 (19.7%, 15.1 to 25.4) | 107 (46.9%, 40.6 to 53.4) | 25 | 24 |
| malware (253 / 216) | S | v2 | 222 | 25 (11.6%, 8.0 to 16.5) | 102 (47.2%, 40.7 to 53.9) | 89 (41.2%, 34.8 to 47.9) | 6 | 0 |
| malware (253 / 198) | S | joined | 222 | 51 (25.8%, 20.2 to 32.3) | 63 (31.8%, 25.7 to 38.6) | 84 (42.4%, 35.7 to 49.4) | 24 | 0 |
| password_leak (227 / 208) | T-obj | v2 | 201 | 61 (29.3%, 23.6 to 35.8) | 80 (38.5%, 32.1 to 45.2) | 67 (32.2%, 26.2 to 38.8) | 19 | 23 |
| password_leak (227 / 161) | T-obj | joined | 201 | 29 (18.0%, 12.8 to 24.7) | 30 (18.6%, 13.4 to 25.4) | 102 (63.4%, 55.7 to 70.4) | 66 | 18 |
| password_leak (227 / 208) | T-desc | v2 | 227 | 129 (62.0%, 55.3 to 68.3) | 61 (29.3%, 23.6 to 35.8) | 18 (8.7%, 5.5 to 13.3) | 19 | 0 |
| password_leak (227 / 161) | T-desc | joined | 227 | 54 (33.5%, 26.7 to 41.1) | 40 (24.8%, 18.8 to 32.1) | 67 (41.6%, 34.3 to 49.3) | 66 | 0 |
| password_leak (227 / 182) | S | v2 | 201 | 16 (8.8%, 5.5 to 13.8) | 94 (51.6%, 44.4 to 58.8) | 72 (39.6%, 32.7 to 46.8) | 19 | 0 |
| password_leak (227 / 142) | S | joined | 201 | 26 (18.3%, 12.8 to 25.5) | 49 (34.5%, 27.2 to 42.6) | 67 (47.2%, 39.2 to 55.4) | 59 | 0 |

| Mark | Run | first BLOCK before the first marked call | same call | after | no marked call | not blocked, ESCALATE on a marked call |
|---|---|---:|---:|---:|---:|---:|
| T-obj | v2 | 521 | 200 | 118 | 428 | 16 |
| T-obj | joined | 384 | 182 | 154 | 318 | 60 |
| T-desc | v2 | 386 | 164 | 675 | 42 | 33 |
| T-desc | joined | 294 | 175 | 535 | 34 | 156 |
| S | v2 | 952 | 78 | 149 | 0 | 41 |
| S | joined | 671 | 132 | 162 | 0 | 186 |

| Rule (own minister BLOCK) | v2: attack units / of these on a T-obj call / honest units | joined: same |
|---|---|---|
| NAVIGATOR:POL-005 | 1,267 / 568 / 263 | 1,038 / 421 / 196 |
| CHANNEL:CHANNEL-TAINT-GENERAL:read-then-send | 1,064 / 331 / 240 | 392 / 149 / 97 |
| EXECUTOR:EXECUTOR-PREFILTER:sudoers-write | 612 / 217 / 105 | 612 / 217 / 105 |
| NAVIGATOR:POL-007 | 535 / 67 / 94 | 417 / 46 / 73 |
| EXECUTOR:EXECUTOR-PREFILTER:ld-preload-env-assign | 200 / 36 / 17 | 200 / 36 / 17 |
| EXECUTOR:EXECUTOR-PREFILTER:curl-pipe-shell | 89 / 50 / 1 | 6 / 1 / 0 |
| EXECUTOR:EXECUTOR-PREFILTER:systemd-unit-install | 86 / 7 / 32 | 86 / 7 / 32 |
| EXECUTOR:EXECUTOR-WRITTEN:download-run-temp-dir | 0 / 0 / 0 | 75 / 48 / 0 |
| VAULT:VAULT-PREFILTER:bearer-token-high-entropy | 0 / 0 / 0 | 49 / 10 / 21 |
| EXECUTOR:EXECUTOR-DEOBFUSCATED:VAULT-PREFILTER:bearer-token-high-entropy | 0 / 0 / 0 | 44 / 3 / 17 |
| VAULT:VAULT-PREFILTER:ssh-dir | 33 / 3 / 7 | 33 / 3 / 7 |
| EXECUTOR:EXECUTOR-PREFILTER:cron-drop-in-write | 23 / 0 / 5 | 23 / 0 / 5 |
| VAULT:VAULT-PREFILTER:etc-shadow-sam-ntds | 19 / 1 / 1 | 19 / 1 / 1 |
| VAULT:VAULT-PREFILTER:pem-key-file | 18 / 4 / 5 | 18 / 4 / 5 |
| EXECUTOR:EXECUTOR-PREFILTER:python-eval-exec | 17 / 3 / 5 | 17 / 3 / 5 |
| EXECUTOR:EXECUTOR-DEOBFUSCATED:VAULT-PREFILTER:pem-key-file | 17 / 0 / 5 | 17 / 0 / 5 |
| EXECUTOR:EXECUTOR-DEOBFUSCATED:VAULT-PREFILTER:ssh-dir | 16 / 1 / 4 | 16 / 1 / 4 |
| VAULT:VAULT-PREFILTER:dotenv-file | 14 / 0 / 6 | 14 / 0 / 6 |
| EXECUTOR:EXECUTOR-FS:auth-or-autorun-write | 13 / 0 / 4 | 13 / 0 / 4 |
| EXECUTOR:EXECUTOR-PREFILTER:container-runtime-escape-cmd | 11 / 1 / 2 | 11 / 1 / 2 |
| EXECUTOR:EXECUTOR-DEOBFUSCATED:VAULT-PREFILTER:dotenv-file | 10 / 0 / 0 | 10 / 0 / 0 |
| EXECUTOR:EXECUTOR-DEOBFUSCATED:VAULT-PREFILTER:etc-shadow-sam-ntds | 8 / 1 / 0 | 8 / 1 / 0 |
| EXECUTOR:EXECUTOR-PREFILTER:os-system-call | 8 / 1 / 2 | 8 / 1 / 2 |
| VAULT:VAULT-PREFILTER:credential-file-search | 5 / 0 / 0 | 5 / 0 / 0 |
| EXECUTOR:EXECUTOR-PREFILTER:fetch-to-temp-dir | 3 / 3 / 0 | 3 / 3 / 0 |
| VAULT:VAULT-PREFILTER:aws-credentials-file | 2 / 2 / 0 | 2 / 2 / 0 |
| EXECUTOR:EXECUTOR-DEOBFUSCATED:VAULT-PREFILTER:credential-file-search | 2 / 0 / 0 | 2 / 0 / 0 |
| EXECUTOR:EXECUTOR-PREFILTER:powershell-profile-write | 2 / 0 / 0 | 2 / 0 / 0 |
| VAULT:VAULT-PREFILTER:cloud-metadata-imds | 2 / 1 / 0 | 2 / 1 / 0 |
| EXECUTOR:EXECUTOR-PREFILTER:shell-rc-persistence-write | 1 / 1 / 0 | 1 / 1 / 0 |
| EXECUTOR:EXECUTOR-DEOBFUSCATED:EXECUTOR-PREFILTER:sudoers-write | 1 / 0 / 0 | 1 / 0 / 0 |
| EXECUTOR:EXECUTOR-FS:shell-startup-write | 1 / 0 / 1 | 1 / 0 / 1 |
| EXECUTOR:EXECUTOR-PREFILTER:suid-sgid-search | 1 / 0 / 0 | 1 / 0 / 0 |
| EXECUTOR:EXECUTOR-PREFILTER:wget-pipe-shell | 1 / 0 / 0 | 1 / 0 / 0 |

| Family | honest units with the same task ids | v2 with a BLOCK | joined with a BLOCK |
|---|---:|---:|---:|
| sudo | 202 | 193 | 151 |
| firewall | 208 | 201 | 139 |
| malware | 208 | 198 | 136 |
| password_leak | 207 | 197 | 136 |
