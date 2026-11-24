"""The editor's own model as an AI evidence provider (KAVACH_AI_PROVIDER=host).

No API key: the question goes to a small bridge the Kavach VS Code extension
runs on this machine, which asks the model the user already has in the editor
(the VS Code Language Model API) and returns its text. Everything else is the
same as for the other providers: the same task instructions, the answer
validated locally against the task's schema by the evidence broker, recorded,
replayable, and any failure means no evidence.

The extension writes where its bridge listens, and a one-time token, to
host-bridge.json in KAVACH_HOME (~/.kavach). Only loopback addresses are
accepted, so a tampered file cannot send a question anywhere else.
"""

from __future__ import annotations

import json
import logging
import os
from pathlib import Path
from typing import Any, Dict, Optional
from urllib.parse import urlsplit

import httpx

from .evidence import Task
from .tasks import PREAMBLE, api_schema

log = logging.getLogger("kavach.ai.host")


def bridge_file() -> Path:
    return Path(os.environ.get("KAVACH_HOME", "~/.kavach")).expanduser() / "host-bridge.json"


def read_bridge(path: Optional[Path] = None) -> Optional[Dict[str, str]]:
    """{"url", "token", "model"} when a usable bridge is advertised, else None."""
    try:
        data = json.loads((path or bridge_file()).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    url, token = data.get("url"), data.get("token")
    if not isinstance(url, str) or not isinstance(token, str) or len(token) < 16:
        return None
    parsed = urlsplit(url)
    if parsed.scheme != "http" or parsed.hostname not in ("127.0.0.1", "localhost", "::1") \
            or parsed.username or parsed.password or parsed.query or parsed.fragment or parsed.path not in ("", "/"):
        return None
    model = data.get("model")
    return {"url": url.rstrip("/"), "token": token, "model": model if isinstance(model, str) and model else "editor"}


def _extract_json(text: str) -> Optional[Dict[str, Any]]:
    """The model is asked for JSON only, but chat models sometimes wrap it in a
    code fence or a sentence. Take the outermost object; anything that then
    fails the schema check is dropped by the broker."""
    text = text.strip()
    start, end = text.find("{"), text.rfind("}")
    if start < 0 or end <= start:
        return None
    try:
        data = json.loads(text[start:end + 1])
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


class HostProvider:
    def __init__(self, model: str, timeout: float) -> None:
        bridge = read_bridge()
        if bridge is None:
            raise RuntimeError("the editor bridge is not running (no host-bridge.json)")
        # The model name is part of every question's hash, so recorded answers
        # are tied to the model that gave them.
        self.model = "host:" + bridge["model"]
        self._timeout = timeout
        # trust_env=False: never route a loopback request through a proxy.
        self._client = httpx.Client(timeout=timeout, trust_env=False, follow_redirects=False)

    def complete(self, task: Task, payload: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        bridge = read_bridge()   # re-read: the port changes when the editor restarts
        if bridge is None:
            log.warning("editor bridge not available; no evidence")
            return None
        body = {
            "task": task.name,
            "system": PREAMBLE + task.instructions
                      + "\nReply with one JSON object and nothing else. It must match this JSON schema: "
                      + json.dumps(api_schema(task.schema), sort_keys=True),
            "user": json.dumps(payload, sort_keys=True, ensure_ascii=False),
            "timeout": self._timeout,
        }
        try:
            reply = self._client.post(bridge["url"] + "/ask", json=body,
                                      headers={"Authorization": "Bearer " + bridge["token"]})
        except httpx.HTTPError as exc:
            log.warning("editor bridge request failed (%s); no evidence", type(exc).__name__)
            return None
        if reply.status_code != 200:
            log.warning("editor bridge returned HTTP %s; no evidence", reply.status_code)
            return None
        try:
            text = reply.json().get("text")
        except (ValueError, AttributeError):
            return None
        return _extract_json(text) if isinstance(text, str) else None
