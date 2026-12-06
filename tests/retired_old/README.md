# Retired tests of rules older than 1 Dec 2026

On 6 Dec 2026 the owner said: "never cosider any code or logic before nov30/dec1 its all wrong" and "stop tryna
fix old kavach". The 90 registry rules whose definition was written before 1 Dec 2026 were switched off (status
`retired`, `history.retired_old_2026_12_06`; branch `new-only-base`, docs/new-only-base-plan.md and
docs/new-only-inventory.md).

Their tests are kept here, unchanged, so the history stays readable. They are NOT collected by pytest
(`collect_ignore_glob` in tests/conftest.py):

* `test_path_rules.py`: every test is about the EXECUTOR-FS path rules (fs_rules, 24 Nov), all switched off.
* `deselected.txt`: single tests in files that also test rules that stay. Each is a test whose expected verdict
  came from a switched-off rule (credential-path, curl-pipe-shell, keychain, bearer, EXECUTOR-FS, AST, the
  de-obfuscation re-check with an old inner rule). tests/conftest.py deselects them by node id.

Tests of a NEW piece that only passed because an old rule fired are NOT retired here: they still run and fail,
and are listed in the hand-back and docs/new-only-inventory.md for the owning helper, because they show a job the
new pieces do not yet do.

A fresh rule written from a picked source gets fresh tests (a positive from the source's own example and a benign
twin); nothing here is to be revived.
