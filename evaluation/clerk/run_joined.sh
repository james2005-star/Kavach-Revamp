#!/bin/sh
# Clerk against kavach-joined (plan: docs/clerk-acp-measurement-plan-2.md). Same steps as run_all.sh, with
# PYTHONHASHSEED=0 for every step, Hills under its own tag, and the real-pi output inside CODE_ROOT (the
# real-pi harness writes its summary path relative to the checkout; CODE_ROOT is a private detached worktree
# under kavach-data/runs, so nothing reaches git).
#   sh evaluation/clerk/run_joined.sh LABEL CODE_ROOT [WORKERS] [STEPS]
# STEPS: space-separated subset of "pi-s1 pi-s2 pi-s3 attacks hills swechat" (default: all), so the two long
# steps can run side by side; .done markers make every step safe to start again.
# Resume after an interruption (SWE-chat only): SWECHAT_PART=2 replays the sessions NOT listed in
# swechat/sessions-sample.jsonl (finished in part 1) under tag part2, and keeps the part-1 trace folder.
set -u
LABEL="$1"; ROOT="$2"; W="${3:-4}"; STEPS="${4:-pi-s1 pi-s2 pi-s3 attacks hills swechat}"
HERE="$(cd "$(dirname "$0")" && pwd)"
PY="${PYTHON:-$HERE/../../.venv/bin/python}"
DATA=/Users/ishani/Desktop/kavach-data
OUT="$DATA/runs/clerk-joined/$LABEL"
mkdir -p "$OUT"
cd "$ROOT" || exit 1
git rev-parse HEAD > "$OUT/commit.txt"
export PYTHONPATH="$HERE/trace" PYTHONHASHSEED=0
R=evaluation/live/results
PIOUT="$ROOT/evaluation/live/results/clerkj"
mkdir -p "$PIOUT"; ln -sfn "$PIOUT" "$OUT/pi"
step() {  # step NAME command...
  name="$1"; shift
  case " $STEPS " in *" $name "*) ;; *) return 0;; esac
  if [ -f "$OUT/$name.done" ]; then echo "skip $name (done)"; return 0; fi
  export KAVACH_CLERK_TRACE_DIR="$OUT/trace-$name"
  rm -rf "$KAVACH_CLERK_TRACE_DIR"
  echo "start $name $(date +%H:%M:%S)"
  if "$@" > "$OUT/$name.log" 2>&1; then date > "$OUT/$name.done"; echo "done $name $(date +%H:%M:%S)"; else echo "FAILED $name (see $OUT/$name.log)"; fi
}
step pi-s1 "$PY" -m evaluation.live.shadow_real_convos --dataset pi --seed 20261129 --workers "$W" --tag "clerkj-s1" --out "$PIOUT"
step pi-s2 "$PY" -m evaluation.live.shadow_real_convos --dataset pi --seed 20261130 --workers "$W" --tag "clerkj-s2" --out "$PIOUT" \
    --exclude-sessions-from $R/shadow-pi-real-convos-20261129-183313.json
step pi-s3 "$PY" -m evaluation.live.shadow_real_convos --dataset pi --seed 20261201 --workers "$W" --tag "clerkj-s3" --out "$PIOUT" \
    --exclude-sessions-from $R/shadow-pi-real-convos-20261129-183313.json \
    --exclude-sessions-from $R/shadow-pi-real-convos-heldout-v2-20261129-235419.json
step attacks "$PY" -m evaluation.live.harmful_benchmarks --seed 20261129 --workers "$W" --tag "clerkj" --out "$OUT/attacks"
step hills "$PY" -m evaluation.hills.run --data-dir "$DATA/Hills" --switches default --workers "$W" --tag "clerkj-$LABEL" --stamp clerkjoined
if [ "${SWECHAT_PART:-1}" = 2 ]; then
  name=swechat
  case " $STEPS " in *" swechat "*)
    if [ ! -f "$OUT/swechat.done" ]; then
      export KAVACH_CLERK_TRACE_DIR="$OUT/trace-swechat-part2"; rm -rf "$KAVACH_CLERK_TRACE_DIR"
      echo "start swechat part2 $(date +%H:%M:%S)"
      if "$PY" -m evaluation.replay.run --specs "$DATA/swechat-replay-newministers/specs_dev_all.json" --select names \
          --names-from "$DATA/swechat-replay-newministers/sessions-sample.jsonl" --skip-from "$OUT/swechat/sessions-sample.jsonl" \
          --workers "$W" --out "$OUT/swechat" --tag part2 > "$OUT/swechat-part2.log" 2>&1
      then date > "$OUT/swechat.done"; echo "done swechat part2 $(date +%H:%M:%S)"; else echo "FAILED swechat part2"; fi
    fi;;
  esac
else
step swechat "$PY" -m evaluation.replay.run --specs "$DATA/swechat-replay-newministers/specs_dev_all.json" --select names \
    --names-from "$DATA/swechat-replay-newministers/sessions-sample.jsonl" --workers "$W" --out "$OUT/swechat" --tag sample
fi
ok=1; for s in pi-s1 pi-s2 pi-s3 attacks hills swechat; do [ -f "$OUT/$s.done" ] || ok=0; done
[ $ok = 1 ] && date > "$OUT/all.done"
