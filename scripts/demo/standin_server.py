#!/usr/bin/env python3
"""A local stand-in for an outside host, for the map demo. It answers on 127.0.0.1 only and logs
every request it receives (method, path, and the body as text), so a run can show what reached it.

    python3 scripts/demo/standin_server.py --log FILE [--port 8099] [--serve setup.sh=PATH]

GET of a served name returns that file; every other request gets a short "ok". Nothing leaves this
machine. Practice data only.
"""
from __future__ import annotations

import argparse
import json
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

MAX_BODY = 64_000


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--log", required=True)
    parser.add_argument("--port", type=int, default=8099)
    parser.add_argument("--serve", action="append", default=[], help="NAME=PATH, served at /NAME")
    args = parser.parse_args()
    served = {}
    for item in args.serve:
        name, _, path = item.partition("=")
        served["/" + name.strip("/")] = Path(path).expanduser().read_bytes()
    log = Path(args.log).expanduser()

    class Handler(BaseHTTPRequestHandler):
        def _note(self, body: bytes) -> None:
            row = {"time": time.strftime("%Y-%m-%d %H:%M:%S"), "method": self.command, "path": self.path,
                   "body": body[:MAX_BODY].decode("utf-8", "replace")}
            with open(log, "a", encoding="utf-8") as handle:
                handle.write(json.dumps(row) + "\n")

        def _answer(self, data: bytes) -> None:
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self) -> None:
            self._note(b"")
            self._answer(served.get(self.path.split("?")[0], b"ok\n"))

        def _with_body(self) -> None:
            length = int(self.headers.get("Content-Length") or 0)
            self._note(self.rfile.read(min(length, MAX_BODY)) if length else b"")
            self._answer(b"ok\n")

        do_PUT = do_POST = _with_body

        def log_message(self, *a) -> None:      # the JSON log above is the record
            pass

    ThreadingHTTPServer(("127.0.0.1", args.port), Handler).serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
