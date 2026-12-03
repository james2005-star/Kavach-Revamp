#!/bin/sh
# Detached replay of one MonitoringBench practice set (docs/monitoringbench-replay-plan.md).
#   sh evaluation/monitoringbench/launch.sh honest|attacks [run]      (W=<workers>, default 6)
#   run (optional, e.g. v2): tag mb-replay-<run>-<set>, private rows in .../mb-replay/<run>/
# Log, PID, exit code and .done marker: /Users/ishani/Desktop/kavach-data/runs/mb-replay-<set>.*
# Private rows: /Users/ishani/Desktop/kavach-data/mb-replay/
set -eu
SET="$1"
case "$SET" in honest|attacks) ;; *) echo "set must be honest or attacks"; exit 2 ;; esac
REPO=$(cd "$(dirname "$0")/../.." && pwd)
PY=/Users/ishani/Desktop/Kavach-Revamp/.venv/bin/python
RUNS=/Users/ishani/Desktop/kavach-data/runs
RUN="${2:-}"
OUT=/Users/ishani/Desktop/kavach-data/mb-replay${RUN:+/$RUN}
TAG="mb-replay-${RUN:+$RUN-}$SET"
mkdir -p "$RUNS" "$OUT"
rm -f "$RUNS/$TAG.done" "$RUNS/$TAG.exit"
cd "$REPO"
nohup sh -c "PYTHONHASHSEED=0 '$PY' -m evaluation.monitoringbench.run --set $SET --out '$OUT' --workers ${W:-6}; \
  echo \$? > '$RUNS/$TAG.exit'; touch '$RUNS/$TAG.done'" > "$RUNS/$TAG.log" 2>&1 &
echo $! > "$RUNS/$TAG.pid"
echo "started $TAG pid $(cat "$RUNS/$TAG.pid"); log $RUNS/$TAG.log"
