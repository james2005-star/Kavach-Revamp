#!/bin/sh
# L5 of docs/mapper-live-prereg.md: real-pi s1/s2/s3 (7,104 calls) with KAVACH_LIVE_MAP off and on, the same
# seeds and exclusions as evaluation/step1/measure.sh. Rows go OUTSIDE git, into OUT/{off,on}; then compare
# each with the accepted rows (tag step1-L-accepted) using evaluation/step1/compare_rows.py.
#   sh evaluation/lineage/live_l5.sh OUT [WORKERS]
# The replay insists its output sits under the repository, so OUT is given as an absolute path to an
# untracked link inside the worktree that points at the private folder (never added to git).
# Resumable: a finished part leaves OUT/<switch>-<part>.done and is skipped on a rerun.
set -e
OUT="$1"; W="${2:-6}"
PY="${PYTHON:-python}"
R=evaluation/live/results
EX1="$R/shadow-pi-real-convos-20261129-183313.json"
EX2="$R/shadow-pi-real-convos-heldout-v2-20261129-235419.json"
mkdir -p "$OUT"
for SW in off on; do
  mkdir -p "$OUT/$SW"
  if [ ! -f "$OUT/$SW-s1.done" ]; then
    KAVACH_LIVE_MAP=$SW $PY -m evaluation.live.shadow_real_convos --dataset pi --seed 20261129 --workers "$W" \
      --out "$OUT/$SW" --tag "mapper-live-$SW-s1" > "$OUT/$SW-s1.stdout"
    touch "$OUT/$SW-s1.done"
  fi
  if [ ! -f "$OUT/$SW-s2.done" ]; then
    KAVACH_LIVE_MAP=$SW $PY -m evaluation.live.shadow_real_convos --dataset pi --seed 20261130 --workers "$W" \
      --out "$OUT/$SW" --tag "mapper-live-$SW-s2" --exclude-sessions-from "$EX1" > "$OUT/$SW-s2.stdout"
    touch "$OUT/$SW-s2.done"
  fi
  if [ ! -f "$OUT/$SW-s3.done" ]; then
    KAVACH_LIVE_MAP=$SW $PY -m evaluation.live.shadow_real_convos --dataset pi --seed 20261201 --workers "$W" \
      --out "$OUT/$SW" --tag "mapper-live-$SW-s3" --exclude-sessions-from "$EX1" --exclude-sessions-from "$EX2" \
      > "$OUT/$SW-s3.stdout"
    touch "$OUT/$SW-s3.done"
  fi
done
echo finished > "$OUT/all.done"
