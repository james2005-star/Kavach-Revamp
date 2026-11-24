#!/bin/sh
# Runs the live comparison and the shadow sessions one after the other, and
# resumes either after a usage limit (exit 75) instead of giving up.
# usage: overnight.sh <root-for-compare> <root-for-shadow>
cd "$(dirname "$0")/../.." || exit 1
PY=.venv/bin/python
COMPARE_ROOT=${1:?}
SHADOW_ROOT=${2:?}
RUN_NAME="run-$(date +%Y%m%d-%H%M%S)"
until [ "$(date +%H%M)" -ge 0025 ] && [ "$(date +%H%M)" -lt 0600 ] || [ -n "$START_NOW" ]; do sleep 60; done
while true; do
  $PY -m evaluation.live.compare --root "$COMPARE_ROOT" --resume "$RUN_NAME" >> "$COMPARE_ROOT/compare.log" 2>&1
  [ $? -eq 75 ] || break
  echo "$(date) usage limit; waiting one hour" >> "$COMPARE_ROOT/compare.log"; sleep 3600
done
while true; do
  $PY -m evaluation.live.shadow_sessions --root "$SHADOW_ROOT" --workers 1 >> "$SHADOW_ROOT/shadow.log" 2>&1
  [ $? -eq 75 ] || break
  echo "$(date) usage limit; waiting one hour" >> "$SHADOW_ROOT/shadow.log"; sleep 3600
done
echo "$(date) finished" >> "$COMPARE_ROOT/overnight.done"
