# Ad-hoc analysis scripts (moved from a temporary session folder, 2026-11-30)

These are one-off scripts used for the "caught by luck" audit and the paper numbers. They are not
part of the test suite and are not tuned or maintained. Run from the repo root with the venv active.

- `dtap_attrib.py`, `dtap_one.py`, `dtap_why.py`, `dtap_why2.py`: attribute every DTap stop to its cause
  (BLOCK / rule ESCALATE / coverage-only / sandbox artefact / allowed). Source of the 36/6/47/9/2 split.
- `failure_class_probes.py`: the 42 failure-class probes (33 -> 40 after the post-freeze fixes).
- `compare_rows.py`: diff two replay row files.
- `pull_blocks.py`: pull the BLOCK rows out of a held-out replay for review.

Some scripts read result files under `evaluation/live/results/`. Never overwrite the `20261129-*` files.

Added for the ministers rework (2026-12-01, see `docs/ministers-audit.md`):

- `diff_runs.py`: row-by-row diff of two full replay sets (real-pi s1/s2/s3, rogue-security, DTap) by file tag.
- `ministers_rule_counts.py`: how often each rule id appears in existing result files.
- `build_rule_registry.py` + `rule_registry_bootstrap_table.py`: one-off bootstrap of `kavach/data/rule_registry.json`.
- `verify_standard_ids.py`: cited ATT&CK / CWE ids against the official files (`$KAVACH_STANDARDS_DIR`).
- `check_attack_support.py` + `attack_support_terms.py`: does ATT&CK text name the artifact a rule matches.
- `render_ministers_audit.py`: the generated tables of the audit.
