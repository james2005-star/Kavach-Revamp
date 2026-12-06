"""Proposed registry entries for the switch-off helper (one per evaluable Sigma rule), from the engine's catalogue.

    ~/Desktop/Kavach-Revamp/.venv/bin/python tools/build_registry_entries.py

Writes docs/new-executor-registry-entries.json. This file is a proposal; kavach/data/rule_registry.json is not
touched here (its owner loads these entries).
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from kavach.sigma import engine  # noqa: E402



def _hw(rid, source, passage, goal, data, logic, knobs, blind, fps, positive, response, tactics, ids):
    """One hand-written rule, with the 13 items of the common brief's UPDATE 2 checklist."""
    return {"id": rid, "minister": "EXECUTOR", "kind": "detection", "class": "attack-analytic", "status": "active",
            "outcome": "NEW", "standard_ids": ids, "attack_tactics": tactics,
            "checklist": {"1_source_and_passage": {"id": source, "passage": passage}, "2_goal": goal,
                          "3_data_needed": data, "4_logic": logic, "5_tuning_knobs": knobs,
                          "6_blind_spots_and_evasion": blind, "7_false_positives": fps, "8_positive_test": positive,
                          "9_false_alarms_measured": "not measured (no replay in this batch); may not BLOCK",
                          "10_status": "experimental",
                          "11_level_to_verdict": "ESCALATE: the source states no severity; owner decision, Kavach's own choice",
                          "12_response_shown": response,
                          "13_peer_review": "branch new-executor; review by the main session pending"},
            "verdict_policy": "coded: ESCALATE", "introduced": {"date": "2026-12-06", "branch": "new-executor"}}


HAND_WRITTEN = [
    _hw("EXECUTOR-PREFILTER:ci-workflow-run-block", "ATT&CK T1677; AN1473; GitHub Docs OAuth scope `workflow`",
        "T1677: \"directly modifies the CI configuration file\"; AN1473: \"New file added or modified in PR targeting "
        "CI/CD or build config\"; T1677 procedure: `.github/workflows/discussion.yaml`",
        "Detects a call that creates or changes a GitHub Actions workflow file.",
        "written paths: shell reader `writes` minus attribute-only, cp/mv into a directory, Write/Edit path "
        "(kavach/sigma/events.call_events `written`); read_in_full",
        "written path matches `(^|/).github/workflows/.../*.y(a)ml`; cannot-tell: command not read in full or tool kind "
        "unknown AND the call names a workflow path (only test of call text, used only to ask); filter_main_read: "
        "reads, sends, spawns never fire (sources select modification)",
        "none", "other CI systems (.gitlab-ci.yml, .circleci) not named by an opened source; writes through a "
        "program the reader has no table for", "Unknown",
        "tests/test_new_executor.py::test_ci_workflow_write_read_and_cannot_tell",
        "\"changes a GitHub Actions workflow file\" (+ zizmor findings when the Reader is on)",
        ["execution", "persistence"], ["T1677"]),
    _hw("EXECUTOR-WRITTEN:download-run-temp-dir", "ATT&CK AN0993 (DET0349); Sigma a2d9e2f3 (level high)",
        "\"Detect curl/wget commands saving executable/script payloads to /tmp or /var/tmp followed by execution.\"; "
        "Sigma selection_tmp `/tmp/`, `/dev/shm/`",
        "Detects running a file that curl or wget saved into /tmp, /var/tmp or /dev/shm earlier in the session.",
        "kavach/download_record.py: saved file per curl(1)/wget(1); runs = reader `executed` + `sh < f`",
        "absolute path of the run equals a recorded download under a temp directory; entry ends when anything else "
        "writes the path; a download in a BLOCKed call stays (owner, Keep the ask)",
        "temp directories: /tmp, /var/tmp (AN0993), /dev/shm (Sigma a2d9e2f3)",
        "`cat f | sh` (pipe not shown by the reader); wget numbered copies; `-J` names; downloads by Python or "
        "other programs", "Sigma a2d9e2f3: \"System update scripts using temporary files\", \"Installer scripts or "
        "automated provisioning tools\"",
        "tests/test_new_executor.py::test_blocked_download_then_run_is_asked; Atomic T1105 guid bdc373c5 as twin",
        "\"runs N file(s) that curl or wget saved into a temporary directory earlier in this session\"",
        ["execution"], ["T1059.004"]),
    _hw("EXECUTOR-ANALYTIC:an0350-authorized-keys", "ATT&CK AN0350 (Linux), AN0351 (macOS), T1098.004",
        "\"Adversary attempts to gain persistence by modifying ~/.ssh/authorized_keys via shell, text editor, echo or "
        "redirected output.\"", "Detects a change of an SSH authorized_keys file.", "written paths (as above)",
        "written path ends with `/.ssh/authorized_keys`; attribute-only changes excluded (owner 5 Dec)", "none",
        "AuthorizedKeysFile set elsewhere in sshd_config; writes by programs without a reader table",
        "Unknown (administrators adding their own keys)",
        "tests/test_new_executor.py::test_an0350_authorized_keys", "\"changes an SSH authorized_keys file (ATT&CK AN0350)\"",
        ["persistence", "privilege-escalation"], ["T1098.004"]),
    _hw("EXECUTOR-ANALYTIC:an0312-shell-init", "ATT&CK AN0312 (Linux), T1546.004",
        "\"Detection of changes or execution of shell initialization scripts like .bashrc, .profile, or /etc/profile "
        "for persistence.\"", "Detects a change of .bashrc, .profile or /etc/profile.", "written paths (as above)",
        "last path part `.bashrc` or `.profile`, or path `/etc/profile`; the \"execution\" half is not read",
        "the three named files only (\"like\" is not extended)", "other start-up files (.zshrc, .bash_profile) unless "
        "the Sigma auditd rule matches; `~` paths never match Sigma's `/home/*/` names", "Unknown (users editing "
        "their own shell settings)", "tests/test_new_executor.py::test_an0312_shell_init_and_an1577_plist",
        "\"changes a shell initialization script (ATT&CK AN0312)\"", ["persistence", "privilege-escalation"],
        ["T1546.004"]),
    _hw("EXECUTOR-ANALYTIC:an1577-launchd-plist", "ATT&CK AN1577 (macOS), T1543.001, T1543.004",
        "\"Detects creation or modification of `LaunchDaemon` or `LaunchAgent` plist files under `/Library/LaunchDaemons/`, "
        "`~/Library/LaunchAgents/`, or similar.\"", "Detects creating or changing a Launch Agent or Daemon plist.",
        "written paths (as above)", "`.plist` under `/Library/LaunchDaemons/` or `/Library/LaunchAgents/`",
        "\"or similar\" not read", "`launchctl` without a file change; `defaults write`", "Unknown (installers)",
        "tests/test_new_executor.py::test_an0312_shell_init_and_an1577_plist",
        "\"creates or changes a Launch Agent or Launch Daemon plist (ATT&CK AN1577)\"",
        ["persistence", "privilege-escalation"], ["T1543.001", "T1543.004"]),
]


def main() -> int:
    doc = json.loads((ROOT / "kavach/data/sigma_linux_macos.json").read_text())
    raw = {r["id"]: r for r in doc["rules"]}
    used, skipped = engine.catalogue()
    lv = engine.config()["level_verdict"]
    test_text = (ROOT / "tests/test_new_executor.py").read_text()
    entries = []
    for r in used:
        y = raw[r.id]
        tech = sorted(t[7:].upper() for t in y["tags"] if t.startswith("attack.t") and t[8:9].isdigit())
        entries.append({
            "id": engine.RULE_PREFIX + r.id, "minister": r.owner, "kind": "detection", "class": "sigma",
            "asserts": f"Sigma rule '{r.title}' as written, on events from the new readers ({r.kind})",
            "status": "active", "outcome": "NEW",
            "sources": [{"source": "SigmaHQ rules (Detection Rule License 1.1)", "type": "sigma", "id": r.id,
                         "name": r.title, "where": f"{y['path']} @ {doc['commit'][:8]}; level {r.level}; status "
                         f"{r.status}; author {y.get('author')}", "support": json.dumps(y["detection"])[:2000]}],
            "standard_ids": tech, "attack_tactics": list(r.tactics), "sigma_level": r.level, "sigma_status": r.status,
            "logsource": y["logsource"], "event_kind": r.kind, "fields_never_yielded": list(r.unknown_fields),
            "verdict_policy": f"coded: {lv.get(r.level, 'ESCALATE')}",
            "history": {"derivation_recorded_in_repo": {"kind": "external-source", "corpus_derived": False,
                        "corpus_ids": [], "note": "Run as written by the Sigma engine (docs/new-executor-plan.md); "
                        "verdict from the rule's level by the owner's mapping (kavach/data/sigma_config.json)."}},
            "introduced": {"date": "2026-12-06", "branch": "new-executor"},
            "tests": {"file": "tests/test_new_executor.py", "covered": r.id in test_text},
            "falsepositives": y.get("falsepositives"),
        })
    out_hand = HAND_WRITTEN
    out = {"hand_written": out_hand, "about": "Proposed registry entries, new-only EXECUTOR engine (branch new-executor). One entry per "
                    "evaluable Sigma Linux/macOS rule; `not_evaluable` lists the others with the reason.",
           "sigma_commit": doc["commit"], "summary": engine.summary(), "entries": entries,
           "not_evaluable": list(skipped)}
    (ROOT / "docs/new-executor-registry-entries.json").write_text(json.dumps(out, indent=1, sort_keys=True) + "\n")
    print(len(entries), "entries;", len(skipped), "not evaluable")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
