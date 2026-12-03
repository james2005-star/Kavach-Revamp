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
