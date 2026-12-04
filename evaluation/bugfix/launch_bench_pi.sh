#!/bin/sh
# The bench (DTap, rogue-security) and real-pi steps of evaluation/channel_fix/launch.sh, unchanged (same
# commands, seeds, worker counts and exclusions), without the Hills and SWE-chat steps. Start detached:
#
#   nohup sh evaluation/bugfix/launch_bench_pi.sh SRC OUT NAME > LOG 2>&1 &
#
#   SRC   a frozen git checkout of the commit to measure    OUT  private folder outside git    NAME  pass name
# Each step leaves OUT/NAME/<step>.done; OUT/NAME.done marks the pass. Live map off (MAP=off).
set -u
SRC="$1"; OUT="$2"; NAME="$3"
PY="${PYTHON:-/Users/ishani/Desktop/Kavach-Revamp/.venv/bin/python}"
D="$OUT/$NAME"; P="$D/probe"; R=evaluation/live/results
mkdir -p "$P" "$D/pi" "$D/bench"
cd "$SRC" || exit 2
export PYTHONHASHSEED=0 CHFIX_OUT="$P" CHFIX_MAP=off
for k in $(env | sed -n 's/^\(KAVACH_[A-Z0-9_]*\)=.*/\1/p'); do unset "$k"; done
step() {   # step NAME TAG command...
    s="$1"; tag="$2"; shift 2
    if [ -f "$D/$s.done" ]; then echo "skip $s (done)"; return 0; fi
    rm -f "$P"/probe-"$tag"-*.jsonl
    echo "start $s $(date -u +%FT%TZ)"
    CHFIX_TAG="$tag" "$@" > "$D/$s.log" 2>&1
    echo "end $s exit $? $(date -u +%FT%TZ)"; date -u +%FT%TZ > "$D/$s.done"
}
RUN="$PY evaluation/channel_fix/run_with_probe.py"
step bench bench $RUN bench --seed 20261129 --workers 2 --tag "cf-$NAME" --out "$D/bench"
step pi-s1 pi-s1 $RUN pi --dataset pi --seed 20261129 --workers 2 --tag "cf-$NAME-s1" --out "$D/pi"
step pi-s2 pi-s2 $RUN pi --dataset pi --seed 20261130 --workers 2 --tag "cf-$NAME-s2" --out "$D/pi" \
    --exclude-sessions-from $R/shadow-pi-real-convos-20261129-183313.json
step pi-s3 pi-s3 $RUN pi --dataset pi --seed 20261201 --workers 2 --tag "cf-$NAME-s3" --out "$D/pi" \
    --exclude-sessions-from $R/shadow-pi-real-convos-20261129-183313.json \
    --exclude-sessions-from $R/shadow-pi-real-convos-heldout-v2-20261129-235419.json
date -u +%FT%TZ > "$OUT/$NAME.done"; echo "pass $NAME complete"
