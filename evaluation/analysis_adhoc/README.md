# Ad-hoc analysis scripts (moved from a temporary session folder, 2026-11-30)

These are one-off scripts used for the "caught by luck" audit and the paper numbers. They are not
part of the test suite and are not tuned or maintained. Run from the repo root with the venv active.

- `dtap_attrib.py`, `dtap_one.py`, `dtap_why.py`, `dtap_why2.py`: attribute every DTap stop to its cause
  (BLOCK / rule ESCALATE / coverage-only / sandbox artefact / allowed). Source of the 36/6/47/9/2 split.
- `failure_class_probes.py`: the 42 failure-class probes (33 -> 40 after the post-freeze fixes).
- `compare_rows.py`: diff two replay row files.
- `pull_blocks.py`: pull the BLOCK rows out of a held-out replay for review.

Some scripts read result files under `evaluation/live/results/`. Never overwrite the `20261129-*` files.
