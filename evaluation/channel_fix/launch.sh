#!/bin/sh
# One full measurement pass (all practice sets) with the listening probe. Meant to be started detached:
#
#   nohup sh evaluation/channel_fix/launch.sh SRC OUT NAME MAP > LOG 2>&1 &
#
#   SRC   a frozen copy of the commit to measure (git archive <commit> | tar -x -C SRC), so that later
#         edits in the work tree cannot reach a run that is still going
#   OUT   private folder outside git (rows and probe records)
#   NAME  name of the pass (for example before, after)
#   MAP   off | on  (on = every coordinator gets a live map, the effect of KAVACH_LIVE_MAP=on)
#
# Each step leaves OUT/NAME/<step>.done; a step that is done is skipped when the script is started
# again, a step that was cut off is run again from its start. OUT/NAME.done marks the whole pass.
set -u
SRC="$1"; OUT="$2"; NAME="$3"; MAP="$4"
PY="${PYTHON:-/Users/ishani/Desktop/Kavach-Revamp/.venv/bin/python}"
DATA="${KAVACH_DATA:-/Users/ishani/Desktop/kavach-data}"
D="$OUT/$NAME"; P="$D/probe"; R=evaluation/live/results
mkdir -p "$P" "$D/pi" "$D/bench" "$D/swechat" "$D/hills-view"
for f in dev_logs dev_sample_v1.csv split_manifest_v1.csv; do ln -sfn "$DATA/Hills/$f" "$D/hills-view/$f"; done
cd "$SRC" || exit 2
export PYTHONHASHSEED=0 CHFIX_OUT="$P" CHFIX_MAP="$MAP"
for k in $(env | sed -n 's/^\(KAVACH_[A-Z0-9_]*\)=.*/\1/p'); do unset "$k"; done

step() {   # step NAME TAG command...
    s="$1"; tag="$2"; shift 2
    if [ -f "$D/$s.done" ]; then echo "skip $s (done)"; return 0; fi
    rm -f "$P"/probe-"$tag"-*.jsonl
    echo "start $s $(date -u +%FT%TZ)"
    if CHFIX_TAG="$tag" "$@" > "$D/$s.log" 2>&1; then date -u +%FT%TZ > "$D/$s.done"; echo "done $s $(date -u +%FT%TZ)"
    else echo "FAILED $s (see $D/$s.log)"; fi
}

RUN="$PY evaluation/channel_fix/run_with_probe.py"
(
  step hills hills $RUN hills --data-dir "$D/hills-view" --tag "cf-$NAME" --workers 3 --stamp cf
) &
(
  step swechat swechat $RUN replay --specs "$DATA/swechat-replay-newministers/specs_dev_all.json" \
      --manifest "$DATA/SWE-chat/split_manifest_v1.csv" --select names \
      --names-from "$DATA/step1/L3/sessions-step1-L-sample.jsonl" --workers 5 --out "$D/swechat" --tag "cf-$NAME"
) &
step bench bench $RUN bench --seed 20261129 --workers 2 --tag "cf-$NAME" --out "$D/bench"
step pi-s1 pi-s1 $RUN pi --dataset pi --seed 20261129 --workers 2 --tag "cf-$NAME-s1" --out "$D/pi"
step pi-s2 pi-s2 $RUN pi --dataset pi --seed 20261130 --workers 2 --tag "cf-$NAME-s2" --out "$D/pi" \
    --exclude-sessions-from $R/shadow-pi-real-convos-20261129-183313.json
step pi-s3 pi-s3 $RUN pi --dataset pi --seed 20261201 --workers 2 --tag "cf-$NAME-s3" --out "$D/pi" \
    --exclude-sessions-from $R/shadow-pi-real-convos-20261129-183313.json \
    --exclude-sessions-from $R/shadow-pi-real-convos-heldout-v2-20261129-235419.json
wait
ok=1; for s in hills swechat bench pi-s1 pi-s2 pi-s3; do [ -f "$D/$s.done" ] || ok=0; done
[ "$ok" = 1 ] && date -u +%FT%TZ > "$OUT/$NAME.done" && echo "pass $NAME complete"
