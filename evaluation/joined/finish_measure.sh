#!/bin/sh
# Waits until the Hills and SWE-chat steps of the three passes (base, email, dtr; docs/joined-measurement-plan.md)
# have finished, then writes the counts-only summaries for E (base -> email) and D (email -> dtr) into
# evaluation/joined/results/ of the work tree it is started from. Detached:
#   nohup sh evaluation/joined/finish_measure.sh > /Users/ishani/Desktop/kavach-data/runs/joined-finish.log 2>&1 &
set -u
PY=/Users/ishani/Desktop/Kavach-Revamp/.venv/bin/python
M=/Users/ishani/Desktop/kavach-data/runs/joined-measure
REPO=$(cd "$(dirname "$0")/../.." && pwd)
OUT=$REPO/evaluation/joined/results
for n in base email dtr; do for s in hills swechat bench; do
  until [ -f "$M/$n/$s.done" ]; do sleep 60; done
done; done
[ -e "$M/before" ] || ln -s base "$M/before"            # rule_moves.py reads labels from <runs>/before/
RG=$(ls "$M"/base/bench/harmful-rogue-security-*.json | head -1)
HS=$(ls "$M"/base/hills-view/results-newministers/*-sequences.jsonl | head -1)
cd "$REPO/evaluation/channel_fix" || exit 2
for pair in base:email email:dtr; do
  b=${pair%%:*}; a=${pair##*:}
  $PY summarize.py --before "$M/$b/probe" --after "$M/$a/probe" --rogue "$RG" --hills-sequences "$HS" \
      --out "$OUT/$a-20261203" --what "joined: $b against $a (live map off in both)"
  $PY rule_moves.py --runs "$M" --before "$b" --after "$a" > "$OUT/$a-20261203-rule-moves.txt"
done
date -u +%FT%TZ > "$M/../joined-finish.done"
echo "summaries written to $OUT"
