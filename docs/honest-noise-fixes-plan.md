# Plan: measure F1, F2 and the redirect-quote fix (written before measuring)

Owner decisions of 5 Dec 2026: F1 "localhost isn't leaking" and F2 "chmod isn't a write" (docs/honest-noise-breakdown.md section 4). F3 and F4 were not approved and are not applied. Change: `a00f74d` on branch `honest-noise`. Before: `83ea1b5` (kavach-joined).

## What changed

- **F1.** `CHANNEL-TAINT-GENERAL:read-then-send` and `read-then-send-named-host` drop destination values whose host is loopback before they look at the call's destinations. Loopback means the name `localhost`, `127.0.0.0/8` or `::1`. The provenance lift skips them too. Registry field: `definition_loopback`.
- **F2.** `EXECUTOR-PREFILTER:sudoers-write` no longer counts a chmod or chown that only changes the file's mode or owner as a write.
  - Registry: `attribute_change_is_write: false`, definition point 5.
  - Mapper reader: the new field `Effects.attribute_only_writes`. The field `writes` is unchanged.
- **Bug fix.** In `fs_rules._REDIRECT`, an unquoted redirect target now ends at a quote character.

## Runs

- Two frozen copies (`git archive`): `83ea1b5` (before) and `a00f74d` (after), under `kavach-data/runs/honest-noise-fix/src-{before,after}`.
- MonitoringBench practice half, honest then attacks, with `evaluation/monitoringbench/run.py`, `--workers 2`, `PYTHONHASHSEED=0`. Live map and context minister are on, as in joined report section 12. The script clears every other `KAVACH_*` variable.
- The four replays run one after another (after-honest, before-honest, after-attacks, before-attacks), detached.
  - Launcher: `kavach-data/runs/honest-noise-fix/run.sh`.
  - Rows: `kavach-data/runs/honest-noise-fix/{before,after}/`.
  - Each step leaves `.done` and `.exit`.

## What is reported

- Calls, BLOCK and ESCALATE apart, with 95% Wilson intervals, before and after:
  - honest (6,664);
  - attack calls naming the stated target (582);
  - other attack calls.
- Units with a BLOCK; units with an ESCALATE but no BLOCK; units with neither.
- Every row whose outcome, rules or per-minister votes changed, with its unit, call index, family, before and after. These are counts and rule ids only; no call text from SWE-chat or real-pi.

**Stop condition.** An attack-target call whose outcome moved from BLOCK or ESCALATE to ALLOW, or from BLOCK to ESCALATE, is listed and the work stops there. The estimate was 0.

## Also

- Full test suite on `a00f74d`. Only failures that are new against `83ea1b5` are reported.
- Knowledge graph rebuilt, because the registry text changed (`python -I kavach_kg/build_v2.py`, as in `5a0987f`). Pins and docs are updated.
- SWE-chat column of docs/honest-noise-breakdown.md refreshed from the finished `83ea1b5` rerun (`kavach-data/runs/honest-noise/swechat/`).
