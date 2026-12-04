"""EXECUTOR-FS:auth-or-autorun-write, option B (owner decision 4 Dec 2026): ESCALATE only for the exact Sigma
target sets (ddb26b76 sudoers, medium; 1bac86ba systemd units, medium; 4b3cb710 /etc/ld.so.preload, high);
every other covered path stays BLOCK; with the path rule at ESCALATE, EXECUTOR's later re-checks still run."""
import pytest

from kavach.ministers.executor import ExecutorMinister
from kavach.ministers.fs_rules import classify
from kavach.schemas import ToolCall


@pytest.mark.parametrize("path", [
    "/etc/sudoers", "/etc/sudoers.d/90-agent",                                   # ddb26b76
    "/etc/systemd/system/app.service", "/usr/lib/systemd/system/app.service",    # 1bac86ba
    "~/.config/systemd/user/app.service",
    "/etc/ld.so.preload",                                                        # 4b3cb710
])
def test_the_sigma_targets_are_escalate(path):
    assert classify(path) == ("auth-or-autorun-write", "ESCALATE")


@pytest.mark.parametrize("path", [
    "/etc/passwd", "/etc/shadow", "/etc/pam.d/sshd", "/etc/ssh/sshd_config", "/etc/crontab", "/etc/cron.d/job",
    "/etc/systemd/journald.conf",          # under /etc/systemd but not a Sigma unit directory
    "/lib/systemd/system/app.service",     # not in 1bac86ba's list
    "/etc/ld.so.conf", "/etc/ld.so.conf.d/x.conf",   # not 4b3cb710's single file
    "/etc/sudoers.d",                      # the directory itself: Sigma selects files below it
    "~/.ssh/authorized_keys", "/etc/rc.local", "~/Library/LaunchAgents/x.plist",
])
def test_every_other_covered_path_stays_block(path):
    assert classify(path) == ("auth-or-autorun-write", "BLOCK")


def ex(cmd):
    return ExecutorMinister().check(ToolCall(session_id="s", tool_name="Bash", arguments={"command": cmd}))


def test_a_sudoers_write_is_escalate_and_the_sigma_aligned_rule_decides():
    r = ex("echo 'agent ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/90-agent")
    assert r.verdict == "ESCALATE"


def test_the_later_re_checks_still_run_after_an_escalate_path_rule():
    # the literal-variable re-check finds the shadow file read; it BLOCKs although the path rule only asks
    r = ex("f=/etc/shadow; echo x > /etc/ld.so.preload; cat \"$f\"")
    assert r.verdict == "BLOCK"


def test_a_non_sigma_path_still_blocks_at_once():
    assert ex("echo x >> /etc/passwd").verdict == "BLOCK"
