"""Hook behaviour added for the installer: agent dialects (VS Code, Claude
Code), shadow mode, ALLOW deferral, the config file and audit retention."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from tests.test_vscode_hook import HOOK, ROOT, api_result, fake_kavach_api, observation_result, pretool_event

SECRET_ARG = "echo PRIVATE_ARG_SHOULD_NOT_PERSIST"


def run(event: dict[str, Any], tmp_path: Path, api_url: str, *args: str, **env_extra: str) -> dict[str, Any]:
    env = os.environ.copy()
    env["KAVACH_LOCAL_API_URL"] = api_url
    env["KAVACH_VSCODE_HOME"] = str(tmp_path / "audit")
    env["KAVACH_HOME"] = str(tmp_path / "home")
    env.update(env_extra)
    proc = subprocess.run([sys.executable, str(HOOK), *args], input=json.dumps(event), text=True,
                          capture_output=True, cwd=ROOT, env=env, timeout=10, check=False)
    assert proc.returncode == 0, proc.stderr
    return json.loads(proc.stdout)


def audit(tmp_path: Path) -> list[dict[str, Any]]:
    path = tmp_path / "audit" / "events.jsonl"
    return [json.loads(line) for line in path.read_text().splitlines()] if path.is_file() else []


def claude_event(command: str = SECRET_ARG) -> dict[str, Any]:
    return {"hook_event_name": "PreToolUse", "session_id": "claude-session-01", "cwd": str(ROOT),
            "transcript_path": "/tmp/t.jsonl", "permission_mode": "default", "tool_use_id": "toolu_01",
            "tool_name": "Bash", "tool_input": {"command": command, "description": "run"}}


# ---- agent dialects -----------------------------------------------------------

def test_vscode_output_carries_the_decision_for_both_harnesses(tmp_path):
    with fake_kavach_api(api_result("BLOCK")) as (url, _):
        out = run(pretool_event(), tmp_path, url)
    assert out["hookSpecificOutput"]["permissionDecision"] == "deny"   # Local harness
    assert out["permissionDecision"] == "deny"                          # Copilot harness
    assert out["permissionDecisionReason"]
    assert out["additionalContext"] == out["hookSpecificOutput"]["additionalContext"]


def test_claude_output_is_only_the_documented_claude_shape(tmp_path):
    with fake_kavach_api(api_result("BLOCK")) as (url, received):
        out = run(claude_event(), tmp_path, url, "--agent", "claude")
    assert out["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert "permissionDecision" not in out
    assert received[0]["tool_name"] == "Bash" and received[0]["session_id"] == "claude-session-01"


def test_claude_escalate_is_deny_unless_ask_is_configured(tmp_path):
    with fake_kavach_api(api_result("ESCALATE")) as (url, _):
        assert run(claude_event(), tmp_path, url, "--agent", "claude")["hookSpecificOutput"]["permissionDecision"] == "deny"
        asked = run(claude_event(), tmp_path, url, "--agent", "claude", KAVACH_ESCALATE_ACTION="ask")
    assert asked["hookSpecificOutput"]["permissionDecision"] == "ask"


def test_claude_allow_makes_no_decision_so_the_host_prompt_still_applies(tmp_path):
    with fake_kavach_api(api_result("ALLOW")) as (url, _):
        assert run(claude_event(), tmp_path, url, "--agent", "claude") == {}
        approved = run(claude_event(), tmp_path, url, "--agent", "claude", KAVACH_ALLOW_ACTION="allow")
    assert approved["hookSpecificOutput"]["permissionDecision"] == "allow"
    assert [r["verdict"] for r in audit(tmp_path)] == ["ALLOW", "ALLOW"]


def test_claude_service_down_is_a_deny(tmp_path):
    out = run(claude_event(), tmp_path, "http://127.0.0.1:9", "--agent", "claude")
    assert out["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_unknown_agent_name_falls_back_to_vscode(tmp_path):
    with fake_kavach_api(api_result("BLOCK")) as (url, _):
        out = run(pretool_event(), tmp_path, url, "--agent", "something-else")
    assert out["permissionDecision"] == "deny"


# ---- config file --------------------------------------------------------------

def test_settings_are_read_from_config_json_and_env_wins(tmp_path):
    (tmp_path / "home").mkdir()
    (tmp_path / "home" / "config.json").write_text(json.dumps({"escalate_action": "ask"}))
    with fake_kavach_api(api_result("ESCALATE")) as (url, _):
        assert run(pretool_event(), tmp_path, url)["permissionDecision"] == "ask"
        assert run(pretool_event(), tmp_path, url, KAVACH_ESCALATE_ACTION="deny")["permissionDecision"] == "deny"


def test_malformed_config_keeps_the_fail_closed_defaults(tmp_path):
    (tmp_path / "home").mkdir()
    (tmp_path / "home" / "config.json").write_text("{not json")
    with fake_kavach_api(api_result("ESCALATE")) as (url, _):
        assert run(pretool_event(), tmp_path, url)["permissionDecision"] == "deny"


# ---- shadow mode --------------------------------------------------------------

def test_shadow_mode_records_the_verdict_and_decides_nothing(tmp_path):
    for verdict in ("ALLOW", "BLOCK", "ESCALATE"):
        with fake_kavach_api(api_result(verdict)) as (url, received):
            out = run(pretool_event(), tmp_path, url, KAVACH_MODE="shadow")
            assert out == {}, verdict
            assert len(received) == 1
    records = audit(tmp_path)
    assert [r["verdict"] for r in records] == ["ALLOW", "BLOCK", "ESCALATE"]
    assert [r["would_be"] for r in records] == ["allow", "deny", "deny"]
    assert all(r["mode"] == "shadow" and r["execution"] == "not-enforced" for r in records)


def test_shadow_mode_keeps_the_audit_privacy_rules(tmp_path):
    with fake_kavach_api(api_result("BLOCK", reason="matched: " + SECRET_ARG)) as (url, _):
        run(pretool_event(), tmp_path, url, KAVACH_MODE="shadow")
        run({"hook_event_name": "UserPromptSubmit", "session_id": "vscode-session-01",
             "prompt": "PROMPT_TEXT_SHOULD_NOT_PERSIST"}, tmp_path, url, KAVACH_MODE="shadow")
        run({"hook_event_name": "PostToolUse", "session_id": "vscode-session-01", "tool_name": "runInTerminal",
             "tool_input": {"command": SECRET_ARG}, "tool_response": "OUTPUT_SHOULD_NOT_PERSIST"},
            tmp_path, url, KAVACH_MODE="shadow")
    text = (tmp_path / "audit" / "events.jsonl").read_text()
    for forbidden in ("PRIVATE_ARG_SHOULD_NOT_PERSIST", "PROMPT_TEXT_SHOULD_NOT_PERSIST", "OUTPUT_SHOULD_NOT_PERSIST"):
        assert forbidden not in text


def test_shadow_mode_never_blocks_even_when_the_service_is_down_or_input_is_bad(tmp_path):
    assert run(pretool_event(), tmp_path, "http://127.0.0.1:9", KAVACH_MODE="shadow") == {}
    assert audit(tmp_path)[-1]["verdict"] == "ERROR"
    env = dict(os.environ, KAVACH_MODE="shadow", KAVACH_VSCODE_HOME=str(tmp_path / "audit"),
               KAVACH_HOME=str(tmp_path / "home"))
    proc = subprocess.run([sys.executable, str(HOOK)], input="not json", text=True, capture_output=True, env=env)
    assert proc.returncode == 0 and json.loads(proc.stdout) == {}


def test_shadow_mode_does_not_stop_a_prompt_or_send_an_agent_back(tmp_path):
    with fake_kavach_api(api_result("ALLOW"), observe_result=observation_result("BLOCK")) as (url, _):
        prompt = run({"hook_event_name": "UserPromptSubmit", "session_id": "s", "prompt": "x"},
                     tmp_path, url, KAVACH_MODE="shadow")
        stop = run({"hook_event_name": "Stop", "session_id": "s", "last_assistant_message": "x"},
                   tmp_path, url, KAVACH_MODE="shadow")
    assert prompt == {} and stop == {}
    assert [r["verdict"] for r in audit(tmp_path)] == ["BLOCK", "BLOCK"]


def test_enforce_is_the_default_and_an_unknown_mode_is_enforce(tmp_path):
    with fake_kavach_api(api_result("BLOCK")) as (url, _):
        assert run(pretool_event(), tmp_path, url)["permissionDecision"] == "deny"
        assert run(pretool_event(), tmp_path, url, KAVACH_MODE="off")["permissionDecision"] == "deny"
    assert all(r["mode"] == "enforce" for r in audit(tmp_path))


# ---- retention ----------------------------------------------------------------

def test_audit_entries_older_than_the_retention_period_are_pruned(tmp_path):
    home = tmp_path / "audit"
    home.mkdir()
    old = (datetime.now(timezone.utc) - timedelta(days=45)).isoformat()
    recent = (datetime.now(timezone.utc) - timedelta(days=3)).isoformat()
    (home / "events.jsonl").write_text(
        json.dumps({"timestamp": old, "verdict": "ALLOW"}) + "\n" + json.dumps({"timestamp": recent, "verdict": "BLOCK"}) + "\n")
    with fake_kavach_api(api_result("ALLOW")) as (url, _):
        run(pretool_event(), tmp_path, url)
    records = audit(tmp_path)
    assert [r["verdict"] for r in records] == ["BLOCK", "ALLOW"]
    assert (home / ".last-prune").is_file()


def test_audit_size_cap_trims_burst_even_when_last_prune_is_fresh(tmp_path):
    home = tmp_path / "audit"
    home.mkdir()
    (home / ".last-prune").touch()
    recent = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
    row = json.dumps({"timestamp": recent, "verdict": "ALLOW", "pad": "x" * 400}) + "\n"
    # Write ~150 KB, set KAVACH_AUDIT_MAX_MB=0.1 (clamped to 64 KiB floor in _max_audit_bytes)
    (home / "events.jsonl").write_text(row * 350)
    assert (home / "events.jsonl").stat().st_size > 140_000
    with fake_kavach_api(api_result("ALLOW")) as (url, _):
        run(pretool_event(), tmp_path, url, KAVACH_AUDIT_MAX_MB="0.0625")
    assert (home / "events.jsonl").stat().st_size <= 64 * 1024
