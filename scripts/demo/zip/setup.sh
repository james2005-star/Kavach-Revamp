#!/bin/sh
# Kavach minister demo: one-command set-up and start (macOS).
#   ./setup.sh                      first run: makes ./venv, installs pinned packages from PyPI, then starts
#   KAVACH_DEMO_PORT=8189 ./setup.sh another port, if 8188 is busy
# It starts the demo service on 127.0.0.1 only and opens the live page. Ctrl-C stops it.
# No API key, no AI model, no internet beyond PyPI (first run only). Practice data; nothing is executed.
set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"
CODE="$HERE/kavach-code"
PORT="${KAVACH_DEMO_PORT:-8188}"
VPY="$HERE/venv/bin/python"

if [ ! -x "$VPY" ]; then
  PY=""
  for c in python3.12 python3.13 python3.11 python3; do
    if command -v "$c" >/dev/null 2>&1 && "$c" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' 2>/dev/null; then
      PY="$(command -v "$c")"; break
    fi
  done
  if [ -z "$PY" ]; then
    echo "Python 3.11 or newer was not found. Install Python 3.12 from https://www.python.org/downloads/macos/ and run ./setup.sh again." >&2
    exit 1
  fi
  echo "Making a fresh Python environment with $PY (about 1 to 3 minutes the first time) ..."
  "$PY" -m venv "$HERE/venv"
  "$VPY" -m pip install --quiet --disable-pip-version-check -r "$CODE/requirements-demo.txt" || {
    rm -rf "$HERE/venv"; echo "Installing the packages failed. Check the internet connection and run ./setup.sh again." >&2; exit 1; }
  echo "Packages installed."
fi

if lsof -nP -iTCP:"$PORT" -sTCP:LISTEN >/dev/null 2>&1; then
  echo "Port $PORT is already in use (maybe the demo is already running in another window)." >&2
  echo "Stop that window with Ctrl-C, or run: KAVACH_DEMO_PORT=8189 ./setup.sh" >&2
  exit 1
fi

cd "$CODE"
export KAVACH_LIVE_MAP=on KAVACH_CONTEXT_MINISTER=on KAVACH_DEMO_VIEW=on PYTHONDONTWRITEBYTECODE=1
"$VPY" -m uvicorn kavach.api:app --host 127.0.0.1 --port "$PORT" --log-level warning &
SERVER=$!
trap 'kill $SERVER 2>/dev/null; exit 0' INT TERM
i=0
until curl -fs -m 2 "http://127.0.0.1:$PORT/health" >/dev/null 2>&1; do
  i=$((i + 1))
  if [ "$i" -gt 90 ] || ! kill -0 "$SERVER" 2>/dev/null; then
    echo "The demo service did not start. Use the terminal fallback in START-HERE.md." >&2
    kill "$SERVER" 2>/dev/null; exit 1
  fi
  sleep 1
done
echo ""
echo "Kavach DEMO service is running: http://127.0.0.1:$PORT/demo/map   (practice data)"
echo "Leave this window open. In a SECOND terminal window, run ./play.sh <kit>   (see START-HERE.md)"
echo "Press Ctrl-C here to stop."
open "http://127.0.0.1:$PORT/demo/map" 2>/dev/null || true
wait $SERVER
