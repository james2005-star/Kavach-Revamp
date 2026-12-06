"""EXECUTOR, new-only (docs/new-executor-plan.md). Every verdict here comes from a picked public source:

1. The Sigma engine (kavach/sigma): the pinned SigmaHQ Linux and macOS rules whose ATT&CK tactic maps to
   EXECUTOR, run as written on events from the new shell reader. Verdict = the rule's own level through the
   owner's level mapping (kavach/data/sigma_config.json; default: review levels ESCALATE, informational noted).
2. EXECUTOR-PREFILTER:ci-workflow-run-block, a hand-written analytic rule (its sources are prose, no machine rule):
   ATT&CK T1677 "directly modifies the CI configuration file"; AN1473 "New file added or modified in PR
   targeting CI/CD or build config"; the T1677 procedure example names `.github/workflows/discussion.yaml`.
   Fires when a path the call writes (shell reader; Write / Edit path) is a workflow file under
   `.github/workflows/` ending `.yml` / `.yaml`. Sources say review: ESCALATE. "Cannot tell" (the reader could
   not read the command, or Kavach cannot tell what kind of action the call is) while the call names a workflow
   path: ESCALATE as well, never stronger than a known write (rule audit EA7, fix item X12).
3. EXECUTOR-WRITTEN:download-run-temp-dir: ATT&CK AN0993 "Detect curl/wget commands saving executable/script
   payloads to /tmp or /var/tmp followed by execution", on the one download record (kavach/download_record.py);
   the coordinator hands the matches over. ESCALATE (owner decision 4 Dec 2026; AN0993 states no level; Sigma
   a2d9e2f3, also cited, is level high = review).

4. Three ATT&CK analytic rules, written fresh on 6 Dec 2026 for jobs no Sigma Linux/macOS rule covers on the
   readers' events (each a single-call sentence; ATT&CK states no severity, so each asks):
   * EXECUTOR-ANALYTIC:an0350-authorized-keys (T1098.004, Linux; AN0351 macOS): "Adversary attempts to gain
     persistence by modifying ~/.ssh/authorized_keys via shell, text editor, echo or redirected output."
     Fires on a written path ending `/.ssh/authorized_keys`.
   * EXECUTOR-ANALYTIC:an0312-shell-init (T1546.004, Linux): "Detection of changes or execution of shell
     initialization scripts like .bashrc, .profile, or /etc/profile for persistence." Fires on a written path whose
     last part is `.bashrc` or `.profile`, or that is `/etc/profile` (the three files the sentence names; the
     "execution" half is not read). The Sigma auditd rule naming `/home/*/` cannot match `~` paths,
     whose home directory the reader never expands.
   * EXECUTOR-ANALYTIC:an1577-launchd-plist (T1543.001 / T1543.004, macOS): "Detects creation or modification of
     `LaunchDaemon` or `LaunchAgent` plist files under `/Library/LaunchDaemons/`, `~/Library/LaunchAgents/`, or
     similar." Fires on a written `.plist` path under `/Library/LaunchDaemons/` or `/Library/LaunchAgents/`
     (system or user; "or similar" is not read).

Nothing old is called: not the raw-text pattern loop, the path rules, the re-checks or decoding of before 1 Dec.
"""
from __future__ import annotations

import re
from typing import List, Optional

from .. import rule_registry
from ..schemas import MinisterResult, ToolCall
from ..sigma import engine
from ..sigma.events import CallEvents

CI_WORKFLOW = "EXECUTOR-PREFILTER:ci-workflow-run-block"
DOWNLOAD_RUN_TEMP_DIR = "EXECUTOR-WRITTEN:download-run-temp-dir"
_WORKFLOW_PATH = re.compile(r"(?:^|/)\.github/workflows/[^/]+(?:/[^/]+)*\.ya?ml$")
# Only used to decide whether a call that the reader could NOT read names a workflow file (then "cannot tell"
# asks); never used on a call the reader read. The path form of the T1677 procedure example.
_WORKFLOW_MENTION = re.compile(r"\.github[/\\]workflows[/\\][^\s'\"]*\.ya?ml")
ANALYTICS = (
    ("EXECUTOR-ANALYTIC:an0350-authorized-keys", "changes an SSH authorized_keys file (ATT&CK AN0350)",
     lambda p: p.endswith("/.ssh/authorized_keys")),
    ("EXECUTOR-ANALYTIC:an0312-shell-init", "changes a shell initialization script (ATT&CK AN0312)",
     lambda p: p.rsplit("/", 1)[-1] in (".bashrc", ".profile") or p == "/etc/profile"),
    ("EXECUTOR-ANALYTIC:an1577-launchd-plist", "creates or changes a Launch Agent or Launch Daemon plist (ATT&CK AN1577)",
     lambda p: p.endswith(".plist") and ("/Library/LaunchDaemons/" in p or "/Library/LaunchAgents/" in p)),
)
_LEVEL_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}


def _strings(x) -> List[str]:
    if isinstance(x, str):
        return [x]
    if isinstance(x, dict):
        return [s for v in x.values() for s in _strings(v)]
    if isinstance(x, (list, tuple)):
        return [s for v in x for s in _strings(v)]
    return []


def ci_workflow(call: ToolCall, events: CallEvents) -> Optional[str]:
    """"write" (a workflow file is written), "cannot-tell", or None."""
    if any(_WORKFLOW_PATH.search(p) for p, _raw in events.written):
        return "write"
    unread = (events.kind == "execute" and not events.read_in_full) or events.kind == "other"
    if unread and events.kind != "read" and any(_WORKFLOW_MENTION.search(s) for s in _strings(call.arguments)):
        from .. import actionkind
        kind = actionkind.classify(call.tool_name, call.arguments, (call.context or {}).get("cwd")).kind
        if kind in ("read", "send", "spawn"):
            return None                   # nothing is written by a read, a send or a spawn
        return "cannot-tell"
    return None


def _reader_note(call: ToolCall, whole=None) -> str:
    """The Reader's information for a workflow change (KAVACH_READER, 3 Dec 2026; zizmor docs/usage.md v1.33.1,
    "Exit codes"): what zizmor reports on the whole file after the change, attached to the question. Changes no
    verdict (registry field `reader.verdict`). The whole file: a Write's content, or the file after an edit as the
    coordinator applied it (the logbook's `whole-file` call fact, written by the coordinator only)."""
    from .. import reader
    if not reader.enabled():
        return ""
    args = call.arguments or {}
    # `whole`: (path, content) from the logbook's `whole-file` call fact (information only)
    if isinstance(whole, (list, tuple)) and len(whole) == 2 and _WORKFLOW_PATH.search(str(whole[0])):
        content = whole[1]
    elif isinstance(args.get("content"), str) and _WORKFLOW_PATH.search(str(args.get("file_path") or "")):
        content = args["content"]
    else:
        return ""
    facts = reader.workflow_facts(content)
    if facts.status == "unavailable":
        return ""
    if facts.status == "clean":
        return f"; {facts.tool} {facts.tool_version} reports no findings"
    return f"; {reader.describe(facts)}"


def _whole(view):
    """(path, content) of the `whole-file` call fact (information only: it changes no verdict), or None."""
    obj = view.call_object("whole-file") if view is not None else None
    return obj if isinstance(obj, (list, tuple)) and len(obj) == 2 else None


def _result(verdict: str, matched_id: str, reason: str, diagnostics: dict) -> MinisterResult:
    return MinisterResult(minister="EXECUTOR", verdict=verdict, reason=reason, matched_id=matched_id,
                          confidence=1.0, diagnostics=diagnostics)


def vote(call: ToolCall, view=None) -> MinisterResult:
    """EXECUTOR's vote. Its inputs come from the logbook (kavach/facts.py; logbook-v2): the call's reading and its
    Sigma hits (`call-reading`, `sigma-hits`, kavach/callfacts.py, written once by the coordinator) and the
    download-run fact (`download-run`, written by the coordinator from the ledger's download-saved entries). With no
    view (EXECUTOR used on its own) the call's reading is computed by the same function and no download is known."""
    from .. import callfacts
    reading = callfacts.from_view(view, call)
    hits, events = reading.hits.get("EXECUTOR", []), reading.events
    facts_read = []
    if view is not None and view.call_fact("sigma-hits") is not None:
        facts_read.append(view.call_fact("sigma-hits").id)
    diagnostics: dict = {"level": "deterministic", "mode": "deterministic", "read_in_full": events.read_in_full,
                         "sigma_hits": [{"rule": h.matched_id, "title": h.rule.title, "level": h.rule.level,
                                         "verdict": h.verdict, "event": h.event} for h in hits]}
    deciding = [h for h in hits if h.verdict in ("BLOCK", "ESCALATE")]
    deciding.sort(key=lambda h: (h.verdict != "BLOCK", _LEVEL_ORDER.get(h.rule.level, 9), h.rule.id))
    if deciding and deciding[0].verdict == "BLOCK":
        h = deciding[0]
        return _result("BLOCK", h.matched_id, f"Sigma {h.rule.id} '{h.rule.title}' (level {h.rule.level})",
                       dict(diagnostics, facts_read=facts_read))

    run = view.call_fact("download-run") if view is not None else None
    if run is not None and run.fields.get("paths"):
        f = run.fields
        diagnostics["map_facts"] = [{"path": p, "fetched_by": None, "host": h, "status": "session record",
                                     "fact": "download-then-run"} for p, h in zip(f.get("paths") or (), f.get("hosts") or ())]
        diagnostics["facts_read"] = [run.id] + list(f.get("saved_by") or ())
        entry = rule_registry.by_id().get(DOWNLOAD_RUN_TEMP_DIR) or {}
        diagnostics["source"] = rule_registry.source_tag(entry) if entry else None
        return _result("ESCALATE", DOWNLOAD_RUN_TEMP_DIR,
                       f"runs {len(f.get('paths') or ())} file(s) that curl or wget saved into a temporary directory "
                       "earlier in this session", diagnostics)
    if view is not None and view.call_fact("call-reading") is not None:
        facts_read.append(view.call_fact("call-reading").id)
    diagnostics["facts_read"] = facts_read

    ci = ci_workflow(call, events)
    if ci is not None:
        reason = ("changes a GitHub Actions workflow file" + _reader_note(call, _whole(view)) if ci == "write" else
                  "may change a GitHub Actions workflow file (Kavach cannot read what this call writes)")
        return _result("ESCALATE", CI_WORKFLOW, reason, dict(diagnostics, ci_workflow=ci))

    for rule_id, reason, test in ANALYTICS:
        paths = [p for p, _raw in events.written if test(p)]
        if paths:
            return _result("ESCALATE", rule_id, reason, dict(diagnostics, paths=paths[:8]))

    if deciding:
        h = deciding[0]
        return _result("ESCALATE", h.matched_id, f"Sigma {h.rule.id} '{h.rule.title}' (level {h.rule.level})",
                       diagnostics)
    return _result("ALLOW", None, "no EXECUTOR rule matched", diagnostics)
