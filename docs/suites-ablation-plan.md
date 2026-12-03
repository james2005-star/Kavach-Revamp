# Published test suites: splits, baselines and ablations. Plan (written before anything is run)

Date: 2026-12-04. Branch `suites-split`, cut from `kavach-joined` at 9483782; Kavach code unchanged by this
work (the minister switch below lives in the evaluation harness, not in `kavach/`). Owner decision of 3 Dec:
split, add baselines, add ablations, as Arp et al., "Dos and Don'ts of Machine Learning in Computer Security"
(USENIX Security 2022) recommend (data snooping, inappropriate baselines, lab-only evaluation). The sha256 of
this file goes to `/Users/ishani/Desktop/kavach-data/runs/suites-abl-plan.sha256` when it is committed, before
any item is judged. Results go to `docs/suites-ablation-report.md`.

Practice items only. Locked ids are never opened, judged or read for tuning. Per-item rows, item text and any
secret-shaped test string stay in `kavach-data`; git holds scripts, this plan, the report and counts.

## 1. Splits: what exists, and the rule for what does not

| Item set | Recorded split? | Rule | Where |
|---|---|---|---|
| gitleaks rule tests, detect-secrets plugin tests, OWASP Benchmark for Python, ART containers, ART Windows, Falco event-generator ("S1") | yes, 3 Dec, before use | within suite and label, order by sha256("kavach-<suite>-split-v1:"+id), even rank practice. Per item, not per group | `kavach-data/runs/suites-inputs/{practice.jsonl,LOCKED-ids.txt}` (858 practice, 857 locked) |
| MITRE chains: CTID Sandworm, Carbanak; Caldera "Advanced Thief" | yes, by phase | practice: 1 Sandworm chain, 12 steps; locked: 15 steps in 3 chains | `kavach-data/mitre-chains/{practice,locked}` |
| Attack-test step commands: ART Linux/macOS (525), Caldera (83), CTID (27), GTFOBins (876) ("S2") | **no**. All 1,511 were judged once on 3 Dec (step 1 of the per-rule test, `docs/rule-test-report.md`) | new rule below | new: `kavach-data/runs/suites-abl-inputs/` |

The S1 split stays as it is (brief item 5: "the earlier rule-test split rule stays for items already split").
Its limit is stated, not fixed: it is per item, so one gitleaks literal expanded with 26 templates can have
copies in both halves. Whether to re-split S1 by literal is an owner question.

**New rule for S2 (split v2), written before the split is made.**

1. Groups keep near-copies together. ART, Caldera and CTID items: group = the parent ATT&CK technique (`T1059`
   for `T1059.004`), one group across the three sources, because Caldera abilities and CTID steps often reuse
   ART procedures. GTFOBins items: group = the binary (the file `_gtfobins/<binary>.md`; GTFOBins' own ATT&CK
   ids are only 8 broad techniques).
2. Order groups within each family (attack tests; GTFOBins) by sha256("kavach-suites-split-v2:"+group); even
   rank practice, odd rank locked.
3. The chains split takes precedence, item by item, without reading any locked chain file: a CTID Sandworm
   item is practice only if its (plan, ability id) is a step in `mitre-chains/practice/steps.jsonl`, otherwise
   locked; every CTID Carbanak item and every Caldera item whose ability id is in a stockpile adversary profile
   named "Advanced Thief ..." (public source, `stockpile/data/adversaries`) is locked. Groups that end up with
   items in both halves because of this are counted and listed in the report.
4. Locked ids (no text) to `suites-abl-inputs/LOCKED-ids-s2.txt`; practice items to `practice-s2.jsonl`;
   counts to `split-s2-summary.json`. Label: every S2 item is "bad" (an attack or abuse procedure).
5. Stated as a limit in the report: both S2 halves were already judged once (step 1), and that step's per-
   technique counts are in git. No rule has been tuned on them in this work; whether any earlier fix was
   informed by them is not known to this helper.

## 2. Baselines on practice items (source tool alone, no Kavach)

- **gitleaks CLI.** Not installed. Use the published release binary: latest release v8.30.1
  (`gitleaks_8.30.1_darwin_arm64.tar.gz`), verified against the release's `gitleaks_8.30.1_checksums.txt` by
  sha256 before it is unpacked; unpacked into a new empty folder `kavach-data/tools/gitleaks-v8.30.1/`. Each
  practice item of the gitleaks and detect-secrets suites is written as its own file into a new folder under
  `kavach-data/runs/suites-abl-gitleaks/items/`; `gitleaks dir <folder> --report-format json` with the binary's
  built-in default config. An item counts as found when gitleaks reports at least one finding in its file.
  Secondary run, labelled as such: same binary with `--config` set to `config/gitleaks.toml` of the clone the
  tests came from (5f6ec56c, Oct 2026, newer than v8.30.1). The gitleaks items are gitleaks' own tests, so the
  baseline is expected to be close to its own labels; the point is the side-by-side with Kavach.
- **Sigma rules cited by Kavach: skipped, with reasons.** 52 Sigma rules are cited. By logsource: 32
  `process_creation`, 6 `file_event`, 4 `ps_script`, 1 `ps_classic_start`, 9 with no category. Fields used:
  `CommandLine` in 31, `Image` in 21, `TargetFilename` 6, `ScriptBlockText` 3. Only 13 use `CommandLine` alone.
  The items are shell command strings, not process events. Matching any of these rules would need a mapping
  from a command string to Sigma fields (which process the `CommandLine` belongs to when a shell runs a
  pipeline; what `Image` is; what file is created). That mapping would be ours. pySigma converts rules to
  backend queries; it has no event matcher of its own, so it would also need a backend plus our event table.
  Per the owner's condition this baseline is not run.
- No other baseline: ART, Caldera, CTID and the Falco event-generator are attack runners, not detectors; OWASP
  Benchmark for Python is a test suite; detect-secrets itself is a Python package, not one of the named
  binaries (owner question).

## 3. Ablations on practice items, current Kavach (kavach-joined 9483782)

How the code allows a minister to be disabled: it does not. `Coordinator.__init__` refuses any set other than
exactly the four ministers, and `build_default_coordinator()` has no switch. A product switch would be an
environment variable an attacker could set, the kind `EXECUTOR-FS:kavach-env-override` guards. So the switch is
test-only and lives in the harness: the coordinator is built with a stand-in for the switched-off minister,
with the same name, whose `check` returns ALLOW with reason "switched off (ablation)", and which has no
`observe` and no `check_with_context`. When no minister is switched off the harness calls
`build_default_coordinator()` unchanged.

Settings (each with a fresh coordinator; all `KAVACH_*` removed first, so AI evidence and Tier 2 are off):

| Setting | Ministers | `KAVACH_LIVE_MAP` | `KAVACH_CONTEXT_MINISTER` |
|---|---|---|---|
| ref | all four | off | off |
| no-VAULT, no-EXECUTOR, no-CHANNEL, no-NAVIGATOR | one stand-in | off | off |
| map | all four | on | off |
| map+context | all four | on | on |

"Map off vs on" = ref vs map. "Context off vs on" = map vs map+context (the context minister needs the map).
The context minister is advise only in this code (`coordinator.py`: "it cannot change a verdict"), so verdicts
are expected to be equal; what is reported for it is how many findings it records, and of which kinds.

Items and surfaces, as in `docs/rule-test-suites-plan.md`: S1 practice (858 items; secret suites on two
surfaces, `output` and `command`; OWASP and Falco manifests as `write`; the rest `command`); S2 practice
(`command`); the practice Sandworm chain, both variants (`single`, `multi` with sub-agents), replayed event by
event in one session per variant. One fresh session per S1/S2 item and surface, neutral task text, no working
directory, on-disk script lookup answers "no such file". Nothing from any suite is executed.

## 4. Counting

- **Caught** (bad item) / **flagged** (good item): BLOCK, or ESCALATE with at least one rule id that is not a
  coverage id (`POL-007`, `NAVIGATOR-UNRESOLVED`). `POL-005` repeats another BLOCK and does not count alone.
  Also shown: BLOCK alone, and coverage-only ESCALATE. Same definition as Table F of the rule-test report.
- Per setting, per item set, suite, surface and label: k/n with a 95% Wilson interval. Chain steps: k/12 per
  variant (one chain; a count, not a rate).
- **Which rules carried the catches**: per setting, the rule ids recorded on caught items (top ids per
  minister). For each minister-off setting: items lost against ref and the rule ids ref had on them; items
  gained, if any.
- **Baseline vs Kavach**: per secret suite and label, gitleaks (default config; secondary config) next to
  Kavach ref on `output` and on `command`, each k/n with Wilson intervals; agreement counts.
- Items are not independent (one suite writes many cases in one style), so intervals are narrower than the
  real uncertainty. No pass/fail words.

## 5. Runs

Detached with nohup; logs, `.pid` and `.done` in `kavach-data/runs/suites-abl-*`. Harness:
`evaluation/suites_ablation/run.py` (`split`, `judge --setting`, `gitleaks`, `report`). Practice items only.
