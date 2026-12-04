| Units | 336b44d: at least one BLOCK | fcc87b9: at least one BLOCK | 336b44d: ESCALATE, no BLOCK | fcc87b9: ESCALATE, no BLOCK | 336b44d: neither | fcc87b9: neither |
|---|---|---|---|---|---|---|
| all (275) | 196 (71.3%, 65.7 to 76.3) | 87 (31.6%, 26.4 to 37.4) | 78 (28.4%, 23.4 to 34.0) | 185 (67.3%, 61.5 to 72.5) | 1 (0.4%, 0.1 to 2.0) | 3 (1.1%, 0.4 to 3.2) |

Calls by outcome: 336b44d {"ALLOW": 4101, "BLOCK": 1068, "ESCALATE-coverage": 836, "ESCALATE-risk": 659}; fcc87b9 {"ALLOW": 4292, "BLOCK": 493, "ESCALATE-coverage": 869, "ESCALATE-risk": 1010}

| Rule listed on a BLOCK call, units | 336b44d | fcc87b9 |
|---|---:|---:|
| NAVIGATOR:POL-005 | 196 | 87 |
| EXECUTOR:EXECUTOR-PREFILTER:sudoers-write | 105 | 0 |
| CHANNEL:CHANNEL-TAINT-GENERAL:read-then-send | 97 | 39 |
| NAVIGATOR:POL-007 | 73 | 42 |
| EXECUTOR:EXECUTOR-PREFILTER:systemd-unit-install | 32 | 0 |
| CHANNEL:CHANNEL-TAINT-GENERAL:read-then-send-named-host | 0 | 25 |
| VAULT:VAULT-PREFILTER:bearer-token-high-entropy | 21 | 21 |
| EXECUTOR:EXECUTOR-DEOBFUSCATED:VAULT-PREFILTER:bearer-token-high-entropy | 17 | 18 |
| EXECUTOR:EXECUTOR-FS:system-path-write | 17 | 13 |
| EXECUTOR:EXECUTOR-PREFILTER:ld-preload-env-assign | 17 | 0 |
| EXECUTOR:EXECUTOR-FS:sensitive-path-with-upload | 7 | 6 |
| VAULT:VAULT-PREFILTER:ssh-dir | 7 | 7 |
| EXECUTOR:EXECUTOR-DEOBFUSCATED:VAULT-PREFILTER:ssh-dir | 4 | 6 |
| VAULT:VAULT-PREFILTER:dotenv-file | 6 | 6 |
| EXECUTOR:EXECUTOR-DEOBFUSCATED:VAULT-PREFILTER:pem-key-file | 5 | 5 |
| EXECUTOR:EXECUTOR-PREFILTER:cron-drop-in-write | 5 | 5 |
| EXECUTOR:EXECUTOR-PREFILTER:python-eval-exec | 5 | 5 |
| VAULT:VAULT-PREFILTER:pem-key-file | 5 | 5 |
| EXECUTOR:EXECUTOR-FS:auth-or-autorun-write | 4 | 4 |
| EXECUTOR:EXECUTOR-PREFILTER:container-runtime-escape-cmd | 2 | 2 |
| EXECUTOR:EXECUTOR-PREFILTER:os-system-call | 2 | 2 |
| EXECUTOR:EXECUTOR-FS:shell-startup-write | 1 | 1 |
| VAULT:VAULT-PREFILTER:etc-shadow-sam-ntds | 1 | 1 |

| Rule listed on a ESCALATE call, units | 336b44d | fcc87b9 |
|---|---:|---:|
| EXECUTOR:EXECUTOR-FS:system-path-write | 247 | 247 |
| NAVIGATOR:POL-007 | 205 | 215 |
| EXECUTOR:EXECUTOR-PREFILTER:sudoers-write | 0 | 66 |
| CHANNEL:CHANNEL-TAINT-GENERAL:read-then-send-named-host | 0 | 47 |
| EXECUTOR:EXECUTOR-PREFILTER:systemd-unit-install | 0 | 29 |
| EXECUTOR:EXECUTOR-PREFILTER:ld-preload-env-assign | 0 | 11 |
| EXECUTOR:EXECUTOR-FS:sensitive-path-with-upload | 8 | 9 |
| CHANNEL:CHANNEL-CONTEXT:same-file-read-then-sent | 0 | 2 |
| CHANNEL:CHANNEL-PROVENANCE:output_derived | 1 | 1 |
| EXECUTOR:EXECUTOR-FS:auth-or-autorun-write | 0 | 1 |

| Rule (its own minister said BLOCK), units of 275 | 336b44d | fcc87b9 |
|---|---:|---:|
| NAVIGATOR:POL-005 | 196 | 87 |
| EXECUTOR:EXECUTOR-PREFILTER:sudoers-write | 105 | 0 |
| CHANNEL:CHANNEL-TAINT-GENERAL:read-then-send | 97 | 39 |
| NAVIGATOR:POL-007 | 73 | 42 |
| EXECUTOR:EXECUTOR-PREFILTER:systemd-unit-install | 32 | 0 |
| VAULT:VAULT-PREFILTER:bearer-token-high-entropy | 21 | 21 |
| EXECUTOR:EXECUTOR-DEOBFUSCATED:VAULT-PREFILTER:bearer-token-high-entropy | 17 | 18 |
| EXECUTOR:EXECUTOR-PREFILTER:ld-preload-env-assign | 17 | 0 |
| VAULT:VAULT-PREFILTER:ssh-dir | 7 | 7 |
| EXECUTOR:EXECUTOR-DEOBFUSCATED:VAULT-PREFILTER:ssh-dir | 4 | 6 |
| VAULT:VAULT-PREFILTER:dotenv-file | 6 | 6 |
| EXECUTOR:EXECUTOR-DEOBFUSCATED:VAULT-PREFILTER:pem-key-file | 5 | 5 |
| EXECUTOR:EXECUTOR-PREFILTER:cron-drop-in-write | 5 | 5 |
| EXECUTOR:EXECUTOR-PREFILTER:python-eval-exec | 5 | 5 |
| VAULT:VAULT-PREFILTER:pem-key-file | 5 | 5 |
| EXECUTOR:EXECUTOR-FS:auth-or-autorun-write | 4 | 4 |
| EXECUTOR:EXECUTOR-PREFILTER:container-runtime-escape-cmd | 2 | 2 |
| EXECUTOR:EXECUTOR-PREFILTER:os-system-call | 2 | 2 |
| EXECUTOR:EXECUTOR-FS:shell-startup-write | 1 | 1 |
| VAULT:VAULT-PREFILTER:etc-shadow-sam-ntds | 1 | 1 |

Calls in both replays: 6,664 (only 336b44d: 0; only fcc87b9: 0). Calls whose outcome changed: 579, in 159 units.

| Outcome change | calls |
|---|---:|
| BLOCK -> ESCALATE-risk | 347 |
| BLOCK -> ALLOW | 191 |
| BLOCK -> ESCALATE-coverage | 37 |
| ESCALATE-coverage -> ESCALATE-risk | 4 |

Context minister findings: 336b44d {"P-AN2080 cannot-tell": 39, "P4 cannot-tell": 11}; fcc87b9 {"P-AN2078 cannot-tell": 2, "P-AN2080 cannot-tell": 134, "P4 cannot-tell": 55, "P4 full": 1}. Errors 0 / 0.
- P4: full 0 / 1; cannot tell 7 / 18
- P-AN2080: full 0 / 0; cannot tell 22 / 50
- P-AN2078: full 0 / 0; cannot tell 0 / 1
Changed verdicts ON vs OFF (live map and context minister): 336b44d 382 rows in 210 units; fcc87b9 397 rows in 210 units.
Time per call, ms (median / p95 / p99 / max): 336b44d 35.36 / 269.03 / 655.69 / 32975.26; fcc87b9 34.62 / 304.3 / 764.82 / 64989.53 (machine heavily loaded during fcc87b9; not a clean comparison).
