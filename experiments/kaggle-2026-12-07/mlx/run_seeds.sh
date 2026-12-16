#!/bin/bash
# All seeds one after another: seed 0 fully, then 1, then 2 (owner's decision 2026-12-15). Stops at the first failure;
# running it again carries on from the .done markers.   usage: caffeinate -dimsu bash run_seeds.sh [seeds...]
HERE="$(cd "$(dirname "$0")" && pwd)"
for s in "${@:-0 1 2}"; do for seed in $s; do KAVACH_SEED=$seed bash "$HERE/run_all.sh" || exit 1; done; done
