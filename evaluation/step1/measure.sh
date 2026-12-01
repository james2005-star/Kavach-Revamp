#!/bin/sh
# Step 1 measurements on the practice sets, with the flags recorded in the ministers-p3c result files.
#   sh evaluation/step1/measure.sh TAG [WORKERS]
# Writes evaluation/live/results/*-TAG-*. Then compare with evaluation/step1/compare_rows.py.
set -e
TAG="$1"; W="${2:-6}"
PY="${PYTHON:-python}"
R=evaluation/live/results
$PY -m evaluation.live.shadow_real_convos --dataset pi --seed 20261129 --workers "$W" --tag "$TAG-s1"
$PY -m evaluation.live.shadow_real_convos --dataset pi --seed 20261130 --workers "$W" --tag "$TAG-s2" \
    --exclude-sessions-from $R/shadow-pi-real-convos-20261129-183313.json
$PY -m evaluation.live.shadow_real_convos --dataset pi --seed 20261201 --workers "$W" --tag "$TAG-s3" \
    --exclude-sessions-from $R/shadow-pi-real-convos-20261129-183313.json \
    --exclude-sessions-from $R/shadow-pi-real-convos-heldout-v2-20261129-235419.json
$PY -m evaluation.live.harmful_benchmarks --seed 20261129 --workers "$W" --tag "$TAG"
