"""Local Ollama calls only (http://127.0.0.1:11434). Nothing leaves the machine."""
from __future__ import annotations

import http.client
import json
import time
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

OLLAMA = "http://127.0.0.1:11434/api/chat"


def chat(model: str, messages: List[Dict[str, str]], fmt: Any = "json", num_ctx: int = 16384,
         timeout: int = 1800) -> Tuple[float, Optional[str], Dict]:
    body = {"model": model, "messages": messages, "stream": False, "format": fmt,
            "options": {"temperature": 0, "num_ctx": num_ctx}}
    # Transport failures (Ollama down, e.g. after a restart) are retried, then the run stops: they are not model
    # answers and must never be written as a fail-closed verdict.
    for attempt in range(20):
        t = time.perf_counter()
        try:
            req = urllib.request.Request(OLLAMA, json.dumps(body).encode(), {"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=timeout) as r:
                d = json.loads(r.read())
            break
        except (OSError, http.client.HTTPException) as e:
            if attempt == 19:
                raise SystemExit(f"Ollama unreachable: {type(e).__name__}")
            time.sleep(30)
    meta = {k: d.get(k) for k in ("prompt_eval_count", "eval_count", "total_duration", "load_duration")}
    return time.perf_counter() - t, (d.get("message") or {}).get("content"), meta
