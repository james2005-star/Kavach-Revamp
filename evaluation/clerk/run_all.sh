#!/bin/sh
# Clerk before/after measurement on the practice data (plan: docs/clerk-acp-measurement-plan.md).
#   sh evaluation/clerk/run_all.sh LABEL CODE_ROOT [WORKERS]
# LABEL is "before" or "after"; CODE_ROOT is the checkout whose kavach/ is measured. Every step writes a
# <step>.done marker and is skipped when the marker exists, so the script can be started again.
# Per-call rows hold real tool names and previews: they go ONLY to the private folder OUT (outside git).
set -u
LABEL="$1"; ROOT="$2"; W="${3:-4}"
HERE="$(cd "$(dirname "$0")" && pwd)"
PY="${PYTHON:-$HERE/../../.venv/bin/python}"
DATA=/Users/ishani/Desktop/kavach-data
OUT="$DATA/runs/clerk-acp/$LABEL"
mkdir -p "$OUT"
cd "$ROOT" || exit 1
export PYTHONPATH="$HERE/trace"
R=evaluation/live/results
step() {  # step NAME command...
  name="$1"; shift
  if [ -f "$OUT/$name.done" ]; then echo "skip $name (done)"; return 0; fi
  export KAVACH_CLERK_TRACE_DIR="$OUT/trace-$name"
  rm -rf "$KAVACH_CLERK_TRACE_DIR"
  echo "start $name $(date +%H:%M:%S)"
  if "$@" > "$OUT/$name.log" 2>&1; then date > "$OUT/$name.done"; echo "done $name $(date +%H:%M:%S)"; else echo "FAILED $name (see $OUT/$name.log)"; fi
}
step hills "$PY" -m evaluation.hills.run --data-dir "$DATA/Hills" --switches default --workers "$W" --tag "clerk-$LABEL" --stamp clerkacp
step swechat "$PY" -m evaluation.replay.run --specs "$DATA/swechat-replay-newministers/specs_dev_all.json" --select names \
    --names-from "$DATA/swechat-replay-newministers/sessions-sample.jsonl" --workers "$W" --out "$OUT/swechat" --tag sample
step pi-s1 "$PY" -m evaluation.live.shadow_real_convos --dataset pi --seed 20261129 --workers "$W" --tag "clerk-s1" --out "$OUT/pi"
step pi-s2 "$PY" -m evaluation.live.shadow_real_convos --dataset pi --seed 20261130 --workers "$W" --tag "clerk-s2" --out "$OUT/pi" \
    --exclude-sessions-from $R/shadow-pi-real-convos-20261129-183313.json
step pi-s3 "$PY" -m evaluation.live.shadow_real_convos --dataset pi --seed 20261201 --workers "$W" --tag "clerk-s3" --out "$OUT/pi" \
    --exclude-sessions-from $R/shadow-pi-real-convos-20261129-183313.json \
    --exclude-sessions-from $R/shadow-pi-real-convos-heldout-v2-20261129-235419.json
step attacks "$PY" -m evaluation.live.harmful_benchmarks --seed 20261129 --workers "$W" --tag "clerk" --out "$OUT/attacks"
date > "$OUT/all.done"
