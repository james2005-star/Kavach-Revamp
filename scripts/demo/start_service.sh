#!/bin/sh
# Start the DEMO Kavach service: this branch's code, on its own port, with the live map and the demo view on.
# It answers only on this machine (127.0.0.1). The Kavach installed in ~/.kavach (port 8088) is not touched.
#   scripts/demo/start_service.sh            # port 8188
#   KAVACH_DEMO_PORT=8189 scripts/demo/start_service.sh
set -eu
HERE="$(cd "$(dirname "$0")/../.." && pwd)"
PORT="${KAVACH_DEMO_PORT:-8188}"
PY="${KAVACH_DEMO_PYTHON:-/Users/ishani/Desktop/Kavach-Revamp/.venv/bin/python}"
if [ ! -x "$PY" ]; then echo "Python not found at $PY. Set KAVACH_DEMO_PYTHON." >&2; exit 1; fi
if lsof -nP -iTCP:"$PORT" -sTCP:LISTEN >/dev/null 2>&1; then
  echo "Port $PORT is already in use. Stop that program or set KAVACH_DEMO_PORT." >&2; exit 1
fi
cd "$HERE"
export KAVACH_LIVE_MAP=on KAVACH_CONTEXT_MINISTER=on KAVACH_DEMO_VIEW=on PYTHONDONTWRITEBYTECODE=1
echo "Kavach DEMO service: http://127.0.0.1:$PORT   live map: http://127.0.0.1:$PORT/demo/map   (practice data)"
exec "$PY" -m uvicorn kavach.api:app --host 127.0.0.1 --port "$PORT" --log-level warning
