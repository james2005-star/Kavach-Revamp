"""The "host" AI evidence provider: questions go to the editor's model through
a loopback bridge run by the VS Code extension. No real model is called."""
from __future__ import annotations

import json
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from kavach.ai import from_env
from kavach.ai.evidence import AIEvidence, Task
from kavach.ai.host_provider import HostProvider, _extract_json, read_bridge

TASK = Task(name="test.simple", version=1, instructions="Say whether it is ok.",
            schema={"type": "object", "properties": {"ok": {"type": "boolean"}}, "required": ["ok"],
                    "additionalProperties": False})
TOKEN = "t" * 32


@contextmanager
def bridge(tmp_path, monkeypatch, reply_text='{"ok": true}', status=200, delay=0.0):
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["content-length"])))
            seen.append({"path": self.path, "auth": self.headers.get("authorization"), "body": body})
            if delay:
                import time
                time.sleep(delay)
            data = json.dumps({"text": reply_text}).encode()
            self.send_response(status)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *_):
            return

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setenv("KAVACH_HOME", str(tmp_path))
    (tmp_path / "host-bridge.json").write_text(json.dumps(
        {"url": "http://127.0.0.1:%d" % server.server_address[1], "token": TOKEN, "model": "gpt-test"}))
    try:
        yield seen
    finally:
        server.shutdown()
        server.server_close()


def test_question_goes_to_the_bridge_with_the_token_and_the_answer_is_used(tmp_path, monkeypatch):
    with bridge(tmp_path, monkeypatch) as seen:
        provider = HostProvider("editor", 4.0)
        assert provider.model == "host:gpt-test"
        assert provider.complete(TASK, {"command": "ls"}) == {"ok": True}
    assert seen[0]["path"] == "/ask" and seen[0]["auth"] == "Bearer " + TOKEN
    assert "never decide" in seen[0]["body"]["system"] and "JSON schema" in seen[0]["body"]["system"]
    assert json.loads(seen[0]["body"]["user"]) == {"command": "ls"}


def test_fenced_or_chatty_json_is_accepted_and_non_json_is_no_evidence(tmp_path, monkeypatch):
    assert _extract_json('Sure:\n```json\n{"ok": false}\n```') == {"ok": False}
    assert _extract_json("I cannot help with that.") is None
    assert _extract_json("[1, 2]") is None
    with bridge(tmp_path, monkeypatch, reply_text="no json here"):
        assert HostProvider("editor", 4.0).complete(TASK, {}) is None


@pytest.mark.parametrize("status", [401, 429, 500, 503])
def test_bridge_errors_mean_no_evidence(tmp_path, monkeypatch, status):
    with bridge(tmp_path, monkeypatch, status=status):
        assert HostProvider("editor", 4.0).complete(TASK, {}) is None


def test_an_answer_that_breaks_the_schema_is_dropped_by_the_broker(tmp_path, monkeypatch):
    with bridge(tmp_path, monkeypatch, reply_text='{"ok": "yes", "allow": true}'):
        ai = AIEvidence("live", provider=HostProvider("editor", 4.0))
        assert ai.ask(TASK, {"command": "ls"}) is None


def test_a_slow_bridge_times_out_to_no_evidence(tmp_path, monkeypatch):
    with bridge(tmp_path, monkeypatch, delay=1.0):
        ai = AIEvidence("live", provider=HostProvider("editor", 0.3), timeout=0.3)
        assert ai.ask(TASK, {"command": "ls"}) is None


def test_only_a_loopback_bridge_with_a_token_is_accepted(tmp_path):
    path = tmp_path / "host-bridge.json"
    for bad in ({"url": "https://example.com", "token": TOKEN}, {"url": "http://10.0.0.2:9", "token": TOKEN},
                {"url": "http://127.0.0.1:9/x", "token": TOKEN}, {"url": "http://127.0.0.1:9", "token": "short"},
                {"url": "http://u:p@127.0.0.1:9", "token": TOKEN}, ["not", "an", "object"]):
        path.write_text(json.dumps(bad))
        assert read_bridge(path) is None, bad
    path.write_text("{broken")
    assert read_bridge(path) is None
    assert read_bridge(tmp_path / "missing.json") is None


def test_no_bridge_means_ai_evidence_is_off_not_an_error(tmp_path, monkeypatch):
    monkeypatch.setenv("KAVACH_HOME", str(tmp_path))
    monkeypatch.setenv("KAVACH_AI", "live")
    monkeypatch.setenv("KAVACH_AI_PROVIDER", "host")
    assert from_env().mode == "off"


def test_from_env_builds_the_host_provider_and_answers_are_recorded_and_replayable(tmp_path, monkeypatch):
    record = tmp_path / "record.jsonl"
    monkeypatch.setenv("KAVACH_AI", "live")
    monkeypatch.setenv("KAVACH_AI_PROVIDER", "host")
    monkeypatch.setenv("KAVACH_AI_RECORD", str(record))
    with bridge(tmp_path, monkeypatch) as seen:
        ai = from_env()
        assert ai.mode == "live" and ai.model == "host:gpt-test"
        answer = ai.ask(TASK, {"command": "ls"})
        assert answer.data == {"ok": True} and answer.source == "live"
    row = json.loads(record.read_text().splitlines()[0])
    assert row["model"] == "host:gpt-test" and row["answer"] == {"ok": True}
    assert "ls" not in record.read_text()          # the payload is never recorded
    replay = AIEvidence("replay", record_path=record, model="host:gpt-test")
    again = replay.ask(TASK, {"command": "ls"})
    assert again.data == {"ok": True} and again.source == "replay" and len(seen) == 1
