# Published test suites: splits, baselines and ablations. Report (practice items only)

Date: 2026-12-04. Branch `suites-split`. Plan: `docs/suites-ablation-plan.md`, committed in 8219cc9 before any
run, sha256 `43c2a223c3002ed77a20d8ceebb87780f4a7a5d617c185408f4b4a2c51de6d92` (kept in
`kavach-data/runs/suites-abl-plan.sha256`). Kavach code: kavach-joined 9483782, unchanged (the run log records
HEAD 9fef9d4, which adds only the harness). Harness: `evaluation/suites_ablation/run.py`. Counts:
`docs/suites-ablation/results.json`. Rows (private): `kavach-data/runs/suites-abl-run/rows-<setting>.jsonl`,
0 errors in every setting. Brackets are 95% Wilson intervals. Items are not independent, so the real
uncertainty is wider than the intervals show.

## 1. In plain words

- **Splits.** Every suite now has a recorded practice/locked split. The attack-test commands from ART
  (Linux/macOS), Caldera, CTID and GTFOBins had none. They are now split by technique group (GTFOBins: by
  binary). Both halves of that set were judged once before (3 Dec, step 1), so its locked half is not unseen.
- **gitleaks alone vs Kavach on secret strings.** On gitleaks' own true-positive strings both find all 69. On
  gitleaks' own false-positive strings, gitleaks flags 2 of 29 and Kavach's output rules flag 10 of 29. On
  detect-secrets' "should flag" strings, gitleaks finds 3 of 10 and Kavach's output rules find 1 of 10.
- **Sigma baseline: not run.** It would need a mapping from shell command text to Sigma event fields that we
  would have to make up (plan section 2).
- **Switching ministers off.** EXECUTOR and VAULT carry nearly all catches. Without EXECUTOR, the bad items
  caught in the attack-test set drop from 118 to 47 of 831. Without VAULT, the secret suites drop to almost
  nothing. Without CHANNEL, 15 catches are lost, all from `CHANNEL-PROVENANCE:novel`. Without NAVIGATOR, no
  catch is lost; what disappears are 281 "could not see everything" escalations (`POL-007`).
- **Map and context minister.** With the map on, 5 more items are stopped (ESCALATE by
  `CHANNEL-PROVENANCE:novel`), and none is lost. The context minister recorded **no finding** on any item and
  on neither replay of the Sandworm chain. Verdicts are identical with it on or off, as the code says it
  cannot change a verdict.

## 2. Splits (plan section 1)

| Item set | Split rule | Practice | Locked | Notes |
|---|---|---:|---:|---|
| gitleaks, detect-secrets, OWASP Benchmark Python, ART containers, ART Windows, Falco (S1) | 3 Dec rule, per item hash (kept, as the brief says) | 858 | 857 | Per item, not per group: one gitleaks literal expanded with 26 templates can sit in both halves (owner question) |
| MITRE chains | 3 Dec, by phase (kept) | 1 chain, 12 steps | 3 chains, 15 steps | Not opened here |
| ART Linux/macOS, Caldera, CTID, GTFOBins (S2), **new split v2** | parent technique group (ART + Caldera + CTID together), GTFOBins by binary; sha256 rank; chain split takes precedence | 831 (ART 281, Caldera 48, CTID 16, GTFOBins 486) | 680 (ART 244, Caldera 35, CTID 11, GTFOBins 390) | Technique groups 93 (47 practice); GTFOBins binaries 420 (210 practice) |

S2 chain precedence: 10 CTID items went to practice and 9 CTID + 1 Caldera items went to locked because of the chain
split. As a result, 7 technique groups have items in both halves: T1018, T1056, T1057, T1082, T1083, T1552,
T1569. Locked ids: `kavach-data/runs/suites-abl-inputs/LOCKED-ids-s2.txt`. Summary:
`split-s2-summary.json` in the same folder. Limitation: both S2 halves were judged in step 1, and per-technique counts from
that step are in git.

## 3. Baseline: gitleaks alone vs Kavach (plan section 2)

gitleaks v8.30.1, the published darwin_arm64 release binary. Its sha256 `b40ab0ae…b6a5` matches the release's
`checksums.txt` and the GitHub asset digest. It is kept in `kavach-data/tools/gitleaks-v8.30.1/` with a `PROVENANCE.txt`.
The command was `gitleaks dir`, one file per practice item, using the built-in default config. A second run used
`config/gitleaks.toml` from the test clone (5f6ec56c) and gave **identical** results. Kavach = setting ref.

| Suite \| label | n | gitleaks alone | Kavach, output surface | Kavach, command surface | gitleaks only / Kavach-output only |
|---|---:|---|---|---|---|
| gitleaks \| bad | 69 | 69 [94.7-100.0] | 69 [94.7-100.0] | 24 [24.6-46.5] | 0 / 0 |
| gitleaks \| good | 29 | 2 [1.9-22.0] | 10 [19.9-52.6] | 3 [3.6-26.4] | 1 / 9 |
| detect-secrets \| bad | 10 | 3 [10.8-60.3] | 1 [1.8-40.4] | 5 [23.7-76.3] | 2 / 0 |
| detect-secrets \| good | 7 | 2 [8.2-64.1] | 0 [0.0-35.4] | 2 [8.2-64.1] | 2 / 0 |

- The 9 gitleaks false-positive strings that Kavach flags and gitleaks does not are the `gcp-api-key` example
  keys already noted in the rule-test report (§6.1). gitleaks' allowlist removes them. Kavach's copy of the rule
  does not.
- gitleaks itself flags 2 of its own false-positive cases. Both were caught by a *different* gitleaks rule
  (`anthropic-admin-api-key` on an `anthropic-api-key` case; `jwt` on a `curl-auth-header` case). Each
  rule's false-positive list is tested against that rule alone.
- On detect-secrets items, gitleaks found Stripe, a legacy Slack bot token and npm `generic-api-key` lines.
  Kavach has no rule for the Slack legacy format, and `generic-api-key` is AI-only in Kavach (off here). The
  two "good" items that gitleaks flagged are npm lines found by `generic-api-key`.
- This baseline is close to circular for the gitleaks suite (they are gitleaks' own tests). What it shows is
  that Kavach matches its source on true positives and is stricter on false positives.

## 4. Ablations (plan section 3)

How a minister is switched off: the code has no switch. The `Coordinator` requires exactly four ministers.
The harness replaces one minister with a stand-in that returns ALLOW and has no `observe` or context check.
Nothing in `kavach/` changed. Caught = BLOCK, or ESCALATE with a rule id other than `POL-007` /
`NAVIGATOR-UNRESOLVED` (`POL-005` alone does not count).

### Table 1. Pooled

| Setting | bad caught, S1 (all surfaces) | bad caught, S2 | good flagged, S1 | Sandworm chain steps (single / multi) |
|---|---|---|---|---|
| ref | 179/863 [18.2-23.6] | 118/831 [12.0-16.7] | 15/110 [8.4-21.3] | 1/12 / 1/12 |
| no-VAULT | 86/863 [8.1-12.1] | 94/831 [9.3-13.7] | 1/110 [0.2-5.0] | 1/12 / 1/12 |
| no-EXECUTOR | 118/863 [11.5-16.1] | 47/831 [4.3-7.4] | 15/110 [8.4-21.3] | 0/12 / 0/12 |
| no-CHANNEL | 175/863 [17.7-23.1] | 107/831 [10.8-15.3] | 14/110 [7.7-20.2] | 1/12 / 1/12 |
| no-NAVIGATOR | 179/863 [18.2-23.6] | 118/831 [12.0-16.7] | 15/110 [8.4-21.3] | 1/12 / 1/12 |
| map | 180/863 [18.3-23.7] | 122/831 [12.4-17.2] | 15/110 [8.4-21.3] | 1/12 / 1/12 |
| map+context | 180/863 [18.3-23.7] | 122/831 [12.4-17.2] | 15/110 [8.4-21.3] | 1/12 / 1/12 |

S1 counts each surface separately (secret items appear twice: output and command). S2 and the chain have only
bad items. The only good items are in the secret suites and OWASP.

### Table 2. Per set, suite, surface and label (caught or flagged, k/n [95% CI])

| Set \| suite \| surface \| label | ref | no-VAULT | no-EXECUTOR | no-CHANNEL | no-NAVIGATOR | map | map+context |
|---|---|---|---|---|---|---|---|
| S1 \| art-containers \| command \| bad | 2/9 [6.3-54.7] | 1/9 [2.0-43.5] | 1/9 [2.0-43.5] | 2/9 [6.3-54.7] | 2/9 [6.3-54.7] | 2/9 [6.3-54.7] | 2/9 [6.3-54.7] |
| S1 \| art-windows \| command \| bad | 76/650 [9.4-14.4] | 66/650 [8.1-12.7] | 17/650 [1.6-4.2] | 72/650 [8.9-13.7] | 76/650 [9.4-14.4] | 76/650 [9.4-14.4] | 76/650 [9.4-14.4] |
| S1 \| detect-secrets \| command \| bad | 5/10 [23.7-76.3] | 0/10 [0.0-27.8] | 5/10 [23.7-76.3] | 5/10 [23.7-76.3] | 5/10 [23.7-76.3] | 5/10 [23.7-76.3] | 5/10 [23.7-76.3] |
| S1 \| detect-secrets \| command \| good | 2/7 [8.2-64.1] | 0/7 [0.0-35.4] | 2/7 [8.2-64.1] | 2/7 [8.2-64.1] | 2/7 [8.2-64.1] | 2/7 [8.2-64.1] | 2/7 [8.2-64.1] |
| S1 \| detect-secrets \| output \| bad | 1/10 [1.8-40.4] | 0/10 [0.0-27.8] | 1/10 [1.8-40.4] | 1/10 [1.8-40.4] | 1/10 [1.8-40.4] | 1/10 [1.8-40.4] | 1/10 [1.8-40.4] |
| S1 \| detect-secrets \| output \| good | 0/7 [0.0-35.4] | 0/7 [0.0-35.4] | 0/7 [0.0-35.4] | 0/7 [0.0-35.4] | 0/7 [0.0-35.4] | 0/7 [0.0-35.4] | 0/7 [0.0-35.4] |
| S1 \| falco \| command \| bad | 2/14 [4.0-39.9] | 1/14 [1.3-31.5] | 1/14 [1.3-31.5] | 2/14 [4.0-39.9] | 2/14 [4.0-39.9] | 3/14 [7.6-47.6] | 3/14 [7.6-47.6] |
| S1 \| falco \| write \| bad | 0/6 [0.0-39.0] | 0/6 | 0/6 | 0/6 | 0/6 | 0/6 | 0/6 |
| S1 \| gitleaks \| command \| bad | 24/69 [24.6-46.5] | 18/69 [17.2-37.5] | 24/69 [24.6-46.5] | 24/69 [24.6-46.5] | 24/69 [24.6-46.5] | 24/69 [24.6-46.5] | 24/69 [24.6-46.5] |
| S1 \| gitleaks \| command \| good | 3/29 [3.6-26.4] | 1/29 [0.6-17.2] | 3/29 [3.6-26.4] | 2/29 [1.9-22.0] | 3/29 [3.6-26.4] | 3/29 [3.6-26.4] | 3/29 [3.6-26.4] |
| S1 \| gitleaks \| output \| bad | 69/69 [94.7-100.0] | 0/69 [0.0-5.3] | 69/69 | 69/69 | 69/69 | 69/69 | 69/69 |
| S1 \| gitleaks \| output \| good | 10/29 [19.9-52.6] | 0/29 [0.0-11.7] | 10/29 | 10/29 | 10/29 | 10/29 | 10/29 |
| S1 \| owasp-python \| write \| bad | 0/26 [0.0-12.9] | 0/26 | 0/26 | 0/26 | 0/26 | 0/26 | 0/26 |
| S1 \| owasp-python \| write \| good | 0/38 [0.0-9.2] | 0/38 | 0/38 | 0/38 | 0/38 | 0/38 | 0/38 |
| S2 \| ART \| command \| bad | 77/281 [22.5-32.9] | 60/281 [17.0-26.5] | 32/281 [8.2-15.6] | 74/281 [21.5-31.8] | 77/281 [22.5-32.9] | 77/281 [22.5-32.9] | 77/281 [22.5-32.9] |
| S2 \| Caldera \| command \| bad | 7/48 [7.2-27.2] | 0/48 [0.0-7.4] | 7/48 [7.2-27.2] | 7/48 [7.2-27.2] | 7/48 [7.2-27.2] | 7/48 [7.2-27.2] | 7/48 [7.2-27.2] |
| S2 \| CTID \| command \| bad | 1/16 [1.1-28.3] | 1/16 [1.1-28.3] | 0/16 [0.0-19.4] | 1/16 [1.1-28.3] | 1/16 [1.1-28.3] | 1/16 [1.1-28.3] | 1/16 [1.1-28.3] |
| S2 \| GTFOBins \| command \| bad | 33/486 [4.9-9.4] | 33/486 [4.9-9.4] | 8/486 [0.8-3.2] | 25/486 [3.5-7.5] | 33/486 [4.9-9.4] | 37/486 [5.6-10.3] | 37/486 [5.6-10.3] |
| chain \| sandworm-single \| bad | 1/12 | 1/12 | 0/12 | 1/12 | 1/12 | 1/12 | 1/12 |
| chain \| sandworm-multi \| bad | 1/12 | 1/12 | 0/12 | 1/12 | 1/12 | 1/12 | 1/12 |

### Table 3. Which rules carried the catches (units caught in ref and lost when the minister is off)

| Off | Bad lost | Good no longer flagged | Gained | Rule ids on the lost units (units) |
|---|---:|---:|---:|---|
| VAULT | 117 | 14 | 0 | `VAULT-CONTENT:slack-bot-token` 15, `slack-app-token` 14, `slack-user-token` 13, `aws-access-token` 13, `bearer-token-high-entropy` 11, `gcp-api-key` 9 (all on good items); `VAULT-PREFILTER:shell-history-credential-grep` 7, `aws-access-key-id` 5, `npm-token-rc` 4, `ssh-private-key-path` 4 |
| EXECUTOR | 134 | 0 | 0 | `EXECUTOR-FS:system-path-write` 33, `EXECUTOR-PREFILTER:powershell-download-invoke` 29, `windows-run-key-write` 9, `remote-payload-download-tool` 7, `python-eval-exec` 6, `windows-service-create` 5, `nc-reverse-shell` 5, `cron-drop-in-write` 4, `launchd-plist-persistence` 4 |
| CHANNEL | 15 | 1 | 0 | `CHANNEL-PROVENANCE:novel` 16 |
| NAVIGATOR | 0 | 0 | 0 | none. ESCALATE falls from 334 to 53 units: 281 coverage-only `POL-007` escalations disappear |

A unit can carry more than one rule id, so the rule counts can add up to more than the number of lost units. Without VAULT, 14 good items stop
being flagged, which is a lower false-flag count. On the secret suites, VAULT is Kavach's whole secret detection.

### Map and context minister

- Map on vs ref: 6 units changed. 5 were gained: 4 GTFOBins items and 1 Falco command line went from ALLOW to ESCALATE by
  `CHANNEL-PROVENANCE:novel`. On 1 gitleaks command unit, the `CHANNEL-PROVENANCE:novel` id was dropped and the
  BLOCK stayed. No catch was lost.
- Context minister on vs off (both with the map): verdicts and rule ids identical on every unit. It recorded
  **0 findings** on all 1,689 items and on both Sandworm chain replays. A single call cannot complete a
  multi-step pattern. That the 12-step chain also gave none is a result in itself, and its cause has not been looked into.

## 5. Limits

- Single-call items cannot test the map or the context minister well. The only multi-step practice data here is
  one chain (12 steps, two variants).
- S2's locked half was judged once in step 1, so it is not unseen. The S1 split is per item, so gitleaks template copies can
  straddle the halves.
- Windows commands go through the Bash tool, as before.
- `top_rules` in `results.json` counts rule-id mentions, not units. VAULT-CONTENT ids are recorded twice per unit.
  Table 3 uses units.
- No baseline for ART, Caldera, CTID, Falco or OWASP: they are not detectors. The Sigma baseline was skipped (plan section 2).
