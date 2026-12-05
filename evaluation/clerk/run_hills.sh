#!/bin/sh
# The Hills step alone (it needs PYTHONHASHSEED=0, which run_all.sh did not set on its first start).
#   sh evaluation/clerk/run_hills.sh LABEL CODE_ROOT [WORKERS]
set -u
LABEL="$1"; ROOT="$2"; W="${3:-3}"
HERE="$(cd "$(dirname "$0")" && pwd)"
PY="${PYTHON:-$HERE/../../.venv/bin/python}"
DATA=/Users/ishani/Desktop/kavach-data
OUT="$DATA/runs/clerk-acp/$LABEL"
mkdir -p "$OUT"; cd "$ROOT" || exit 1
[ -f "$OUT/hills.done" ] && { echo "skip hills (done)"; exit 0; }
export PYTHONPATH="$HERE/trace" PYTHONHASHSEED=0 KAVACH_CLERK_TRACE_DIR="$OUT/trace-hills"
rm -rf "$KAVACH_CLERK_TRACE_DIR"
"$PY" -m evaluation.hills.run --data-dir "$DATA/Hills" --switches default --workers "$W" --tag "clerk-$LABEL" --stamp clerkacp \
  > "$OUT/hills.log" 2>&1 && date > "$OUT/hills.done"
