#!/bin/sh
# Play one hand-written replay kit through the REAL Kavach hook.
#   ./play.sh vault            waits for Enter before each action (recommended on stage)
#   ./play.sh vault auto       plays by itself, 2 seconds between actions
# Nothing is executed. The key-shaped values are made up at run time by replay.py. Practice data.
set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"
PORT="${KAVACH_DEMO_PORT:-8188}"
KIT="${1:-}"
if [ -z "$KIT" ] || [ ! -f "$HERE/kavach-code/scripts/demo/kits/$KIT.jsonl" ]; then
  echo "Usage: ./play.sh <kit> [auto]. Kits in this folder:" >&2
  ls "$HERE/kavach-code/scripts/demo/kits/" | sed 's/\.jsonl$//' >&2
  exit 1
fi
if [ ! -x "$HERE/venv/bin/python" ]; then echo "Run ./setup.sh first." >&2; exit 1; fi
MODE="--step"
[ "${2:-}" = "auto" ] && MODE="--delay=2"
exec "$HERE/venv/bin/python" "$HERE/kavach-code/scripts/demo/replay.py" "$HERE/kavach-code/scripts/demo/kits/$KIT.jsonl" \
  $MODE --api-url "http://127.0.0.1:$PORT" --practice "$HERE/practice-project"
