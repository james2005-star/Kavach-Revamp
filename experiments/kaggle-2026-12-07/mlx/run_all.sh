#!/bin/bash
# Final MLX run for ONE seed (KAVACH_SEED, default 0), in the handoff's order. Each part is skipped if its .done marker exists, so after a crash
# or restart the same command carries on. Results are published (data only) after each guard.
# usage: caffeinate -dimsu bash run_all.sh        (env: KAVACH_ROOT run folder, KAVACH_NO_PUSH=1 to skip pushing)
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
EXP="$(dirname "$HERE")"
REPO="$(git -C "$HERE" rev-parse --show-toplevel)"
ROOT="${KAVACH_ROOT:-$HOME/Desktop/Kavach/mlx-final}"
PY="$ROOT/venv/bin/python"
SEED="${KAVACH_SEED:-0}"
RUNS="$ROOT/runs/final_seed$SEED"
BRANCH="claude/lucid-pasteur-p3y3kh"
mkdir -p "$RUNS"
say() { echo "[$(date '+%Y-%m-%d %H:%M:%S')] $*"; }
fail() { say "FAILED: $*"; exit 1; }

tables() {   # pauroc + extra tables on a folder holding scores.csv
  [ -f "$1/tables.done" ] && return 0
  "$PY" "$EXP/pauroc.py" "$1" && "$PY" "$EXP/extra_tables.py" "$1" && date > "$1/tables.done" || fail "tables $1"
}
publish() {  # guard name; pushes results only
  [ "${KAVACH_NO_PUSH:-0}" = 1 ] && return 0
  [ -f "$RUNS/$1/publish.done" ] && return 0
  if "$PY" "$HERE/publish_results.py" "$1" "$RUNS/$1" "$REPO" "$BRANCH" "$SEED"; then date > "$RUNS/$1/publish.done"
  else say "PUBLISH FAILED for $1 (results are safe in $RUNS/$1); carrying on"; fi
}
bench() {    # guard name, adapter folder ("" = untrained)
  [ -f "$RUNS/$1/bench/bench.done" ] || {
    say "TEST $1 start"
    KAVACH_ADAPTER="$2" KAVACH_BENCH_OUT="$RUNS/$1/bench" KAVACH_CACHE="$ROOT/download_cache" \
      "$PY" "$HERE/bench_after_round_mlx.py" || fail "test $1"
    say "TEST $1 done"; }
  tables "$RUNS/$1/bench"
}
guard() {    # guard name: train, test, tables, publish
  [ -f "$RUNS/$1/train.done" ] || {
    say "TRAIN $1 start"
    KAVACH_GUARD="$1" KAVACH_SEED="$SEED" KAVACH_QUESTIONS="$ROOT/data/$1_questions.jsonl" KAVACH_OUT="$RUNS/$1" \
      "$PY" "$HERE/train_round_mlx.py" || fail "train $1"
    say "TRAIN $1 done"; }
  bench "$1" "$RUNS/$1/adapter"
  publish "$1"
}

export KAVACH_REAL_CHECK_FILE="$ROOT/runs/real_model_check.json"   # seed-independent, made once
[ -f "$KAVACH_REAL_CHECK_FILE" ] || fail "run the real-model check first (KAVACH_REAL_CHECK)"
guard honest3
guard attack
[ -f "$RUNS/two_adapters/bench/scores.csv" ] || {
  mkdir -p "$RUNS/two_adapters/bench"
  "$PY" "$EXP/combine_adapters.py" "$RUNS/honest3/bench" "$RUNS/attack/bench" "$RUNS/two_adapters/bench" || fail "combine"; }
tables "$RUNS/two_adapters/bench"
[ -f "$RUNS/two_adapters/bench/summary.json" ] || "$PY" "$HERE/summarize_scores.py" "$RUNS/two_adapters/bench" \
  "$RUNS/honest3/bench/summary.json" "$RUNS/attack/bench/summary.json" || fail "two-adapter summary"
publish two_adapters
guard round3
guard round2
guard round1
if [ "$SEED" = 0 ]; then bench before ""; publish before; fi   # the untrained model has no seed
say "SEED $SEED ALL DONE"
