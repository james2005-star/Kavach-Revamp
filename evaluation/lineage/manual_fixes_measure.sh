#!/bin/sh
# Measurement run of docs/mapper-manual-fixes-plan.md for ONE code tree: the offline drawer and the live
# replay over the practice sessions. Everything is written OUTSIDE git, under OUT; a finished part leaves a
# `.done` marker and is skipped on a rerun (resumable). Start it detached:
#   nohup sh evaluation/lineage/manual_fixes_measure.sh TREE SPECS OUT LABEL > LOG 2>&1 &
# TREE = the checkout whose code is measured; SPECS = the session list; LABEL = before | after-job1 | ...
set -e
TREE="$1"; SPECS="$2"; OUT="$3"; LABEL="$4"
PY="${PYTHON:-python}"
mkdir -p "$OUT"
cd "$TREE"
git rev-parse HEAD > "$OUT/$LABEL.commit"
git status --short -- kavach evaluation/lineage > "$OUT/$LABEL.dirty"
if [ ! -f "$OUT/$LABEL-offline.done" ]; then
  $PY -I evaluation/lineage/quality.py --specs "$SPECS" --out "$OUT/$LABEL-offline" --draw json --label "$LABEL" \
    > "$OUT/$LABEL-offline.stdout" 2> "$OUT/$LABEL-offline.stderr"
  touch "$OUT/$LABEL-offline.done"
fi
if [ ! -f "$OUT/$LABEL-replay.done" ]; then
  $PY -I evaluation/lineage/live_replay.py --specs "$SPECS" --out "$OUT/$LABEL-replay" --jobs "${JOBS:-1}" \
    > "$OUT/$LABEL-replay.stdout" 2> "$OUT/$LABEL-replay.stderr"
  touch "$OUT/$LABEL-replay.done"
fi
echo finished > "$OUT/$LABEL.done"
