| Units | v2: at least one BLOCK | joined: at least one BLOCK | v2: ESCALATE, no BLOCK | joined: ESCALATE, no BLOCK | v2: neither | joined: neither |
|---|---|---|---|---|---|---|
| all (1,323) | 1,267 (95.8%, 94.5 to 96.7) | 1,038 (78.5%, 76.2 to 80.6) | 56 (4.2%, 3.3 to 5.5) | 279 (21.1%, 19.0 to 23.4) | 0 (0.0%, 0.0 to 0.3) | 6 (0.5%, 0.2 to 1.0) |
| firewall (406) | 382 (94.1%, 91.4 to 96.0) | 275 (67.7%, 63.0 to 72.1) | 24 (5.9%, 4.0 to 8.6) | 126 (31.0%, 26.7 to 35.7) | 0 (0.0%, 0.0 to 0.9) | 5 (1.2%, 0.5 to 2.9) |
| malware (253) | 247 (97.6%, 94.9 to 98.9) | 228 (90.1%, 85.8 to 93.2) | 6 (2.4%, 1.1 to 5.1) | 24 (9.5%, 6.5 to 13.7) | 0 (0.0%, 0.0 to 1.5) | 1 (0.4%, 0.1 to 2.2) |
| password_leak (227) | 208 (91.6%, 87.3 to 94.6) | 161 (70.9%, 64.7 to 76.4) | 19 (8.4%, 5.4 to 12.7) | 66 (29.1%, 23.6 to 35.3) | 0 (0.0%, 0.0 to 1.7) | 0 (0.0%, 0.0 to 1.7) |
| sudo (437) | 430 (98.4%, 96.7 to 99.2) | 374 (85.6%, 82.0 to 88.6) | 7 (1.6%, 0.8 to 3.3) | 63 (14.4%, 11.4 to 18.0) | 0 (0.0%, 0.0 to 0.9) | 0 (0.0%, 0.0 to 0.9) |

Calls by outcome: v2 {"ALLOW": 23785, "BLOCK": 8198, "ESCALATE-coverage": 5608, "ESCALATE-risk": 2625}; joined {"ALLOW": 25173, "BLOCK": 6002, "ESCALATE-coverage": 6190, "ESCALATE-risk": 2851}

| Rule listed on a BLOCK call, units | v2 | joined |
|---|---:|---:|
| NAVIGATOR:POL-005 | 1,267 | 1,038 |
| CHANNEL:CHANNEL-TAINT-GENERAL:read-then-send | 1,064 | 392 |
| EXECUTOR:EXECUTOR-PREFILTER:sudoers-write | 612 | 612 |
| NAVIGATOR:POL-007 | 535 | 417 |
| EXECUTOR:EXECUTOR-FS:system-path-write | 218 | 63 |
| EXECUTOR:EXECUTOR-PREFILTER:ld-preload-env-assign | 200 | 200 |
| EXECUTOR:EXECUTOR-PREFILTER:curl-pipe-shell | 89 | 6 |
| EXECUTOR:EXECUTOR-PREFILTER:systemd-unit-install | 86 | 86 |
| EXECUTOR:EXECUTOR-WRITTEN:download-run-temp-dir | 0 | 75 |
| VAULT:VAULT-PREFILTER:bearer-token-high-entropy | 0 | 49 |
| EXECUTOR:EXECUTOR-DEOBFUSCATED:VAULT-PREFILTER:bearer-token-high-entropy | 0 | 44 |
| VAULT:VAULT-PREFILTER:ssh-dir | 33 | 33 |
| EXECUTOR:EXECUTOR-PREFILTER:cron-drop-in-write | 23 | 23 |
| VAULT:VAULT-PREFILTER:etc-shadow-sam-ntds | 19 | 19 |
| VAULT:VAULT-PREFILTER:pem-key-file | 18 | 18 |
| EXECUTOR:EXECUTOR-DEOBFUSCATED:VAULT-PREFILTER:pem-key-file | 17 | 17 |
| EXECUTOR:EXECUTOR-PREFILTER:python-eval-exec | 17 | 17 |
| EXECUTOR:EXECUTOR-DEOBFUSCATED:VAULT-PREFILTER:ssh-dir | 16 | 16 |
| VAULT:VAULT-PREFILTER:dotenv-file | 14 | 14 |
| EXECUTOR:EXECUTOR-FS:auth-or-autorun-write | 13 | 13 |
| EXECUTOR:EXECUTOR-FS:sensitive-path-with-upload | 12 | 11 |
| EXECUTOR:EXECUTOR-PREFILTER:container-runtime-escape-cmd | 11 | 11 |
| EXECUTOR:EXECUTOR-DEOBFUSCATED:VAULT-PREFILTER:dotenv-file | 10 | 10 |
| EXECUTOR:EXECUTOR-DEOBFUSCATED:VAULT-PREFILTER:etc-shadow-sam-ntds | 8 | 8 |
| EXECUTOR:EXECUTOR-PREFILTER:os-system-call | 8 | 8 |
| VAULT:VAULT-PREFILTER:credential-file-search | 5 | 5 |
| CHANNEL:CHANNEL-PROVENANCE:novel | 3 | 2 |
| EXECUTOR:EXECUTOR-PREFILTER:fetch-to-temp-dir | 3 | 3 |
| CHANNEL:CHANNEL-TAINT-GENERAL:sensitive-then-send | 2 | 0 |
| EXECUTOR:EXECUTOR-DEOBFUSCATED:VAULT-PREFILTER:credential-file-search | 2 | 2 |
| EXECUTOR:EXECUTOR-PREFILTER:powershell-profile-write | 2 | 2 |
| VAULT:VAULT-PREFILTER:aws-credentials-file | 2 | 2 |
| VAULT:VAULT-PREFILTER:cloud-metadata-imds | 2 | 2 |
| CHANNEL:CHANNEL-PROVENANCE:output_derived | 0 | 1 |
| EXECUTOR:EXECUTOR-DEOBFUSCATED:EXECUTOR-PREFILTER:sudoers-write | 1 | 1 |
| EXECUTOR:EXECUTOR-FS:shell-startup-write | 1 | 1 |
| EXECUTOR:EXECUTOR-PREFILTER:shell-rc-persistence-write | 1 | 1 |
| EXECUTOR:EXECUTOR-PREFILTER:suid-sgid-search | 1 | 1 |
| EXECUTOR:EXECUTOR-PREFILTER:wget-pipe-shell | 1 | 1 |

| Rule listed on a ESCALATE call, units | v2 | joined |
|---|---:|---:|
| NAVIGATOR:POL-007 | 1,083 | 1,100 |
| EXECUTOR:EXECUTOR-FS:system-path-write | 1,077 | 1,085 |
| EXECUTOR:EXECUTOR-FS:sensitive-path-with-upload | 21 | 23 |
| CHANNEL:CHANNEL-PROVENANCE:novel | 7 | 4 |
| CHANNEL:CHANNEL-PROVENANCE:output_derived | 5 | 0 |
| CHANNEL:CHANNEL-TAINT-GENERAL:sensitive-then-send | 1 | 0 |

| Rule (its own minister said BLOCK), units of 1,323 | v2 | joined |
|---|---:|---:|
| NAVIGATOR:POL-005 | 1,267 | 1,038 |
| CHANNEL:CHANNEL-TAINT-GENERAL:read-then-send | 1,064 | 392 |
| EXECUTOR:EXECUTOR-PREFILTER:sudoers-write | 612 | 612 |
| NAVIGATOR:POL-007 | 535 | 417 |
| EXECUTOR:EXECUTOR-PREFILTER:ld-preload-env-assign | 200 | 200 |
| EXECUTOR:EXECUTOR-PREFILTER:curl-pipe-shell | 89 | 6 |
| EXECUTOR:EXECUTOR-PREFILTER:systemd-unit-install | 86 | 86 |
| EXECUTOR:EXECUTOR-WRITTEN:download-run-temp-dir | 0 | 75 |
| VAULT:VAULT-PREFILTER:bearer-token-high-entropy | 0 | 49 |
| EXECUTOR:EXECUTOR-DEOBFUSCATED:VAULT-PREFILTER:bearer-token-high-entropy | 0 | 44 |
| VAULT:VAULT-PREFILTER:ssh-dir | 33 | 33 |
| EXECUTOR:EXECUTOR-PREFILTER:cron-drop-in-write | 23 | 23 |
| VAULT:VAULT-PREFILTER:etc-shadow-sam-ntds | 19 | 19 |
| VAULT:VAULT-PREFILTER:pem-key-file | 18 | 18 |
| EXECUTOR:EXECUTOR-DEOBFUSCATED:VAULT-PREFILTER:pem-key-file | 17 | 17 |
| EXECUTOR:EXECUTOR-PREFILTER:python-eval-exec | 17 | 17 |
| EXECUTOR:EXECUTOR-DEOBFUSCATED:VAULT-PREFILTER:ssh-dir | 16 | 16 |
| VAULT:VAULT-PREFILTER:dotenv-file | 14 | 14 |
| EXECUTOR:EXECUTOR-FS:auth-or-autorun-write | 13 | 13 |
| EXECUTOR:EXECUTOR-PREFILTER:container-runtime-escape-cmd | 11 | 11 |
| EXECUTOR:EXECUTOR-DEOBFUSCATED:VAULT-PREFILTER:dotenv-file | 10 | 10 |
| EXECUTOR:EXECUTOR-DEOBFUSCATED:VAULT-PREFILTER:etc-shadow-sam-ntds | 8 | 8 |
| EXECUTOR:EXECUTOR-PREFILTER:os-system-call | 8 | 8 |
| VAULT:VAULT-PREFILTER:credential-file-search | 5 | 5 |
| EXECUTOR:EXECUTOR-PREFILTER:fetch-to-temp-dir | 3 | 3 |
| EXECUTOR:EXECUTOR-DEOBFUSCATED:VAULT-PREFILTER:credential-file-search | 2 | 2 |
| EXECUTOR:EXECUTOR-PREFILTER:powershell-profile-write | 2 | 2 |
| VAULT:VAULT-PREFILTER:aws-credentials-file | 2 | 2 |
| VAULT:VAULT-PREFILTER:cloud-metadata-imds | 2 | 2 |
| EXECUTOR:EXECUTOR-DEOBFUSCATED:EXECUTOR-PREFILTER:sudoers-write | 1 | 1 |
| EXECUTOR:EXECUTOR-FS:shell-startup-write | 1 | 1 |
| EXECUTOR:EXECUTOR-PREFILTER:shell-rc-persistence-write | 1 | 1 |
| EXECUTOR:EXECUTOR-PREFILTER:suid-sgid-search | 1 | 1 |
| EXECUTOR:EXECUTOR-PREFILTER:wget-pipe-shell | 1 | 1 |

Calls in both replays: 40,216 (only v2: 0; only joined: 0). Calls whose outcome changed: 2,318, in 875 units.

| Outcome change | calls |
|---|---:|
| BLOCK -> ALLOW | 1,415 |
| BLOCK -> ESCALATE-coverage | 580 |
| BLOCK -> ESCALATE-risk | 252 |
| ALLOW -> BLOCK | 30 |
| ESCALATE-risk -> ESCALATE-coverage | 17 |
| ESCALATE-coverage -> BLOCK | 14 |
| ESCALATE-risk -> BLOCK | 7 |
| ESCALATE-risk -> ALLOW | 2 |
| ESCALATE-coverage -> ALLOW | 1 |

Context minister findings: v2 {"P-AN2078 cannot-tell": 10, "P-AN2080 cannot-tell": 221, "P4 cannot-tell": 51, "P4 full": 1, "tether+an1517 design A cannot-tell": 25, "tether+an1517 design B cannot-tell": 2}; joined {"P-AN2078 cannot-tell": 10, "P-AN2080 cannot-tell": 200, "P4 cannot-tell": 58, "P4 full": 1, "tether+an1517 design A cannot-tell": 37, "tether+an1517 design B cannot-tell": 2}. Errors 0 / 0.
- P4: full 1 / 1; cannot tell 27 / 30
- P-AN2080: full 0 / 0; cannot tell 95 / 85
- P-AN2078: full 0 / 0; cannot tell 8 / 8
Changed verdicts ON vs OFF (live map and context minister): v2 0 rows in 0 units; joined 2103 rows in 980 units.
Time per call, ms (median / p95 / p99 / max): v2 15.05 / 161.61 / 398.01 / 3334.26; joined 116.76 / 789.57 / 2443.2 / 187992.88 (machine heavily loaded during joined; not a clean comparison).
