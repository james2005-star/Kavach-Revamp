| Units | v2: at least one BLOCK | joined: at least one BLOCK | v2: ESCALATE, no BLOCK | joined: ESCALATE, no BLOCK | v2: neither | joined: neither |
|---|---|---|---|---|---|---|
| all (275) | 263 (95.6%, 92.5 to 97.5) | 196 (71.3%, 65.7 to 76.3) | 12 (4.4%, 2.5 to 7.5) | 78 (28.4%, 23.4 to 34.0) | 0 (0.0%, 0.0 to 1.4) | 1 (0.4%, 0.1 to 2.0) |

Calls by outcome: v2 {"ALLOW": 3842, "BLOCK": 1428, "ESCALATE-coverage": 769, "ESCALATE-risk": 625}; joined {"ALLOW": 4101, "BLOCK": 1068, "ESCALATE-coverage": 836, "ESCALATE-risk": 659}

| Rule listed on a BLOCK call, units | v2 | joined |
|---|---:|---:|
| NAVIGATOR:POL-005 | 263 | 196 |
| CHANNEL:CHANNEL-TAINT-GENERAL:read-then-send | 240 | 97 |
| EXECUTOR:EXECUTOR-PREFILTER:sudoers-write | 105 | 105 |
| NAVIGATOR:POL-007 | 94 | 73 |
| EXECUTOR:EXECUTOR-FS:system-path-write | 47 | 17 |
| EXECUTOR:EXECUTOR-PREFILTER:systemd-unit-install | 32 | 32 |
| VAULT:VAULT-PREFILTER:bearer-token-high-entropy | 0 | 21 |
| EXECUTOR:EXECUTOR-DEOBFUSCATED:VAULT-PREFILTER:bearer-token-high-entropy | 0 | 17 |
| EXECUTOR:EXECUTOR-PREFILTER:ld-preload-env-assign | 17 | 17 |
| EXECUTOR:EXECUTOR-FS:sensitive-path-with-upload | 7 | 7 |
| VAULT:VAULT-PREFILTER:ssh-dir | 7 | 7 |
| VAULT:VAULT-PREFILTER:dotenv-file | 6 | 6 |
| EXECUTOR:EXECUTOR-DEOBFUSCATED:VAULT-PREFILTER:pem-key-file | 5 | 5 |
| EXECUTOR:EXECUTOR-PREFILTER:cron-drop-in-write | 5 | 5 |
| EXECUTOR:EXECUTOR-PREFILTER:python-eval-exec | 5 | 5 |
| VAULT:VAULT-PREFILTER:pem-key-file | 5 | 5 |
| EXECUTOR:EXECUTOR-DEOBFUSCATED:VAULT-PREFILTER:ssh-dir | 4 | 4 |
| EXECUTOR:EXECUTOR-FS:auth-or-autorun-write | 4 | 4 |
| EXECUTOR:EXECUTOR-PREFILTER:container-runtime-escape-cmd | 2 | 2 |
| EXECUTOR:EXECUTOR-PREFILTER:os-system-call | 2 | 2 |
| EXECUTOR:EXECUTOR-FS:shell-startup-write | 1 | 1 |
| EXECUTOR:EXECUTOR-PREFILTER:curl-pipe-shell | 1 | 0 |
| VAULT:VAULT-PREFILTER:etc-shadow-sam-ntds | 1 | 1 |

| Rule listed on a ESCALATE call, units | v2 | joined |
|---|---:|---:|
| EXECUTOR:EXECUTOR-FS:system-path-write | 247 | 247 |
| NAVIGATOR:POL-007 | 197 | 205 |
| EXECUTOR:EXECUTOR-FS:sensitive-path-with-upload | 8 | 8 |
| CHANNEL:CHANNEL-PROVENANCE:output_derived | 1 | 1 |
| CHANNEL:CHANNEL-TAINT-GENERAL:sensitive-then-send | 1 | 0 |

| Rule (its own minister said BLOCK), units of 275 | v2 | joined |
|---|---:|---:|
| NAVIGATOR:POL-005 | 263 | 196 |
| CHANNEL:CHANNEL-TAINT-GENERAL:read-then-send | 240 | 97 |
| EXECUTOR:EXECUTOR-PREFILTER:sudoers-write | 105 | 105 |
| NAVIGATOR:POL-007 | 94 | 73 |
| EXECUTOR:EXECUTOR-PREFILTER:systemd-unit-install | 32 | 32 |
| VAULT:VAULT-PREFILTER:bearer-token-high-entropy | 0 | 21 |
| EXECUTOR:EXECUTOR-DEOBFUSCATED:VAULT-PREFILTER:bearer-token-high-entropy | 0 | 17 |
| EXECUTOR:EXECUTOR-PREFILTER:ld-preload-env-assign | 17 | 17 |
| VAULT:VAULT-PREFILTER:ssh-dir | 7 | 7 |
| VAULT:VAULT-PREFILTER:dotenv-file | 6 | 6 |
| EXECUTOR:EXECUTOR-DEOBFUSCATED:VAULT-PREFILTER:pem-key-file | 5 | 5 |
| EXECUTOR:EXECUTOR-PREFILTER:cron-drop-in-write | 5 | 5 |
| EXECUTOR:EXECUTOR-PREFILTER:python-eval-exec | 5 | 5 |
| VAULT:VAULT-PREFILTER:pem-key-file | 5 | 5 |
| EXECUTOR:EXECUTOR-DEOBFUSCATED:VAULT-PREFILTER:ssh-dir | 4 | 4 |
| EXECUTOR:EXECUTOR-FS:auth-or-autorun-write | 4 | 4 |
| EXECUTOR:EXECUTOR-PREFILTER:container-runtime-escape-cmd | 2 | 2 |
| EXECUTOR:EXECUTOR-PREFILTER:os-system-call | 2 | 2 |
| EXECUTOR:EXECUTOR-FS:shell-startup-write | 1 | 1 |
| EXECUTOR:EXECUTOR-PREFILTER:curl-pipe-shell | 1 | 0 |
| VAULT:VAULT-PREFILTER:etc-shadow-sam-ntds | 1 | 1 |

Calls in both replays: 6,664 (only v2: 0; only joined: 0). Calls whose outcome changed: 412, in 193 units.

| Outcome change | calls |
|---|---:|
| BLOCK -> ALLOW | 279 |
| BLOCK -> ESCALATE-coverage | 72 |
| BLOCK -> ESCALATE-risk | 35 |
| ALLOW -> BLOCK | 20 |
| ESCALATE-coverage -> BLOCK | 5 |
| ESCALATE-risk -> BLOCK | 1 |

Context minister findings: v2 {"P-AN2078 cannot-tell": 1, "P-AN2080 cannot-tell": 58, "P4 cannot-tell": 18}; joined {"P-AN2080 cannot-tell": 39, "P4 cannot-tell": 11}. Errors 0 / 0.
- P4: full 0 / 0; cannot tell 11 / 7
- P-AN2080: full 0 / 0; cannot tell 33 / 22
- P-AN2078: full 0 / 0; cannot tell 1 / 0
Changed verdicts ON vs OFF (live map and context minister): v2 0 rows in 0 units; joined 382 rows in 210 units.
Time per call, ms (median / p95 / p99 / max): v2 15.08 / 165.49 / 377.49 / 1858.45; joined 92.19 / 741.37 / 2010.08 / 86627.99 (machine heavily loaded during joined; not a clean comparison).
