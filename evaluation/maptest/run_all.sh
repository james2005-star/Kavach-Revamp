#!/bin/zsh
# run_all.sh -- the whole map-reading test, smaller models first. Resumable: just run it again.
# After each arm/model it rescores and commits the counts (never pushes).
set -u
REPO="${0:A:h:h:h}"
DATA="/Users/ishani/Desktop/kavach-data/maptest"
LOG="$DATA/run.log"
cd "$REPO" || exit 1

if ! curl -s -m 5 http://localhost:11434/api/version >/dev/null; then
  (ollama serve >>"$DATA/ollama-serve.log" 2>&1 &)
  sleep 8
fi

one() {  # arm model [layout]
  local arm="$1" model="$2" layout="${3:-}"
  local try
  for try in 1 2 3; do
    if [[ -n "$layout" ]]; then
      python3 -I evaluation/maptest/run.py --arm "$arm" --model "$model" --layout "$layout" >>"$LOG" 2>&1 && break
    else
      python3 -I evaluation/maptest/run.py --arm "$arm" --model "$model" >>"$LOG" 2>&1 && break
    fi
    echo "$(date '+%F %T') RETRY $try $arm $model $layout" >>"$LOG"
    sleep 30
  done
  echo "$(date '+%F %T') FINISHED-OR-GAVE-UP $arm $model $layout" >>"$LOG"
  python3 -I evaluation/maptest/score.py >/dev/null 2>>"$LOG"
  git add evaluation/maptest/results docs/map-reading-test-report.md >>"$LOG" 2>&1
  git commit -q -m "maptest: counts after arm $arm, $model $layout

Co-Authored-By: Claude Fable 5.2 <noreply@anthropic.com>" >>"$LOG" 2>&1
}

one B qwen2.5vl:3b spring
one B qwen2.5vl:3b circle
for m in qwen3:8b gemma4:12b gpt-oss:20b gemma4:26b; do
  one A "$m"
  one C "$m"
done
echo "$(date '+%F %T') ALL DONE" >>"$LOG"
