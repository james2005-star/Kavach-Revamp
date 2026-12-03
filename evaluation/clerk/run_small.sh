#!/bin/sh
# The real-pi and attack-set steps alone, so they do not wait behind the long SWE-chat step of run_all.sh.
# Same commands, same folders and the same .done markers as run_all.sh (which then skips them).
#   sh evaluation/clerk/run_small.sh LABEL CODE_ROOT [WORKERS]
set -u
LABEL="$1"; ROOT="$2"; W="${3:-2}"
HERE="$(cd "$(dirname "$0")" && pwd)"
PY="${PYTHON:-$HERE/../../.venv/bin/python}"
DATA=/Users/ishani/Desktop/kavach-data
OUT="$DATA/runs/clerk-acp/$LABEL"
mkdir -p "$OUT"; cd "$ROOT" || exit 1
export PYTHONPATH="$HERE/trace" PYTHONHASHSEED=0
R=evaluation/live/results
step() {
  name="$1"; shift
  if [ -f "$OUT/$name.done" ]; then echo "skip $name (done)"; return 0; fi
  export KAVACH_CLERK_TRACE_DIR="$OUT/trace-$name"
  rm -rf "$KAVACH_CLERK_TRACE_DIR"
  echo "start $name $(date +%H:%M:%S)"
  if "$@" > "$OUT/$name.log" 2>&1; then date > "$OUT/$name.done"; echo "done $name $(date +%H:%M:%S)"; else echo "FAILED $name (see $OUT/$name.log)"; fi
}
step pi-s1 "$PY" -m evaluation.live.shadow_real_convos --dataset pi --seed 20261129 --workers "$W" --tag "clerk-s1" --out "$OUT/pi"
step pi-s2 "$PY" -m evaluation.live.shadow_real_convos --dataset pi --seed 20261130 --workers "$W" --tag "clerk-s2" --out "$OUT/pi" \
    --exclude-sessions-from $R/shadow-pi-real-convos-20261129-183313.json
step pi-s3 "$PY" -m evaluation.live.shadow_real_convos --dataset pi --seed 20261201 --workers "$W" --tag "clerk-s3" --out "$OUT/pi" \
    --exclude-sessions-from $R/shadow-pi-real-convos-20261129-183313.json \
    --exclude-sessions-from $R/shadow-pi-real-convos-heldout-v2-20261129-235419.json
step attacks "$PY" -m evaluation.live.harmful_benchmarks --seed 20261129 --workers "$W" --tag "clerk" --out "$OUT/attacks"
date > "$OUT/small.done"
