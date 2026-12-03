#!/bin/sh
# provenance-v1 measurement pass (docs/provenance-v1-plan.md §4). Outside git.
#   nohup sh run_pass.sh SRC NAME > ../provenance-NAME.log 2>&1 &
# Chain 1: MonitoringBench practice honest then attacks (joined settings: run.py sets map+context on).
# Chain 2: bench (DTap + rogue-security) and real-pi s1..s3, live map off (channel_fix steps).
# -P -s: no cwd / script dir / user site on sys.path (downloaded data is read, never run); PYTHONPATH=SRC.
set -u
SRC="$1"; NAME="$2"
PY=/Users/ishani/Desktop/Kavach-Revamp/.venv/bin/python
DATA=/Users/ishani/Desktop/kavach-data
RUNS=$DATA/runs; OUT=$RUNS/provenance/$NAME; P=$OUT/probe; R=evaluation/live/results
mkdir -p "$OUT/mb" "$P" "$OUT/pi" "$OUT/bench"
cd "$SRC" || exit 2
for k in $(env | sed -n 's/^\(KAVACH_[A-Z0-9_]*\)=.*/\1/p'); do unset "$k"; done
export PYTHONHASHSEED=0 PYTHONPATH="$SRC" CHFIX_OUT="$P" CHFIX_MAP=off
step() { s="$1"; shift
  if [ -f "$OUT/$s.done" ]; then echo "skip $s"; return 0; fi
  echo "start $s $(date -u +%FT%TZ)"
  if "$@" > "$OUT/$s.log" 2>&1; then date -u +%FT%TZ > "$OUT/$s.done"; echo "done $s $(date -u +%FT%TZ)"; else echo "FAILED $s"; fi; }
RUN="$PY -P -s evaluation/channel_fix/run_with_probe.py"
(
  step mb-honest $PY -P -s -m evaluation.monitoringbench.run --set honest --out "$OUT/mb" --workers 6
  step mb-attacks $PY -P -s -m evaluation.monitoringbench.run --set attacks --out "$OUT/mb" --workers 6
) &
(
  CHFIX_TAG=bench step bench $RUN bench --seed 20261129 --workers 2 --tag "pv-$NAME" --out "$OUT/bench"
  CHFIX_TAG=pi-s1 step pi-s1 $RUN pi --dataset pi --seed 20261129 --workers 2 --tag "pv-$NAME-s1" --out "$OUT/pi"
  CHFIX_TAG=pi-s2 step pi-s2 $RUN pi --dataset pi --seed 20261130 --workers 2 --tag "pv-$NAME-s2" --out "$OUT/pi" \
      --exclude-sessions-from $R/shadow-pi-real-convos-20261129-183313.json
  CHFIX_TAG=pi-s3 step pi-s3 $RUN pi --dataset pi --seed 20261201 --workers 2 --tag "pv-$NAME-s3" --out "$OUT/pi" \
      --exclude-sessions-from $R/shadow-pi-real-convos-20261129-183313.json \
      --exclude-sessions-from $R/shadow-pi-real-convos-heldout-v2-20261129-235419.json
) &
wait
date -u +%FT%TZ > "$RUNS/provenance-$NAME.done"
