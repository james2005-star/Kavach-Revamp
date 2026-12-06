"""
kavach/coordinator.py
=====================

Receives a proposed tool call or a hook observation, resolves which agent made
it and which security domain (agent tree) it belongs to, runs the ministers,
and hands their results to the Speaker.

Every proposed call goes to all four ministers (no routing, no short-circuit).
Ministers that judge the call on its own run in parallel; a minister that
reads the others' results (it has `check_with_context`, as NAVIGATOR does)
runs after them. Results are always assembled in the fixed minister order, so
the verdict never depends on scheduling. Calls in the same domain are
serialized, so taint and the event ledger follow decision order even when
several agents act at once.

Ministers keep per-session state keyed by `call.session_id`. The coordinator
passes them the domain id (the agent tree's root session) instead of the raw
session id, which is what makes state shared across parent and child agents.

A minister that raises or returns something that is not a well-formed
MinisterResult for its own name is recorded as an ESCALATE result: the
request fails closed and the Speaker never sees a silent ALLOW. Exception
messages are not copied into results or logs (they can echo arguments).
"""

from __future__ import annotations

import logging
import threading
from collections import OrderedDict, deque
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Deque, Dict, List, Mapping, Optional, Sequence, Union

import itertools
import json
import os

from . import abstention, actionkind, callfacts, disk_scripts, facts, file_state, normalize, reader, reader_scan, speaker, start_clue, task_calm, toolshape, written_files
from . import redact
from .agents import AgentNode, AgentRegistry
from .schemas import (
    CONTENT_EVENTS, MINISTER_NAMES, NO_SUCCESS_EVENTS, VERDICTS, Decision, MinisterResult, Observation,
    ObservationDecision, SessionSummary, ToolCall,
)

log = logging.getLogger("kavach.coordinator")
# One JSON line per decision (gate 5 decision record; logbook-v2). Kept in `Coordinator.decision_records` (the last
# DECISION_RECORDS_KEPT), logged on this logger at INFO, and appended to the file KAVACH_DECISION_LOG names, if set.
decision_log = logging.getLogger("kavach.decisions")
DECISION_LOG_SWITCH = "KAVACH_DECISION_LOG"
DECISION_RECORDS_KEPT = 1000
# How many recent calls keep their cwd for pairing a later PostToolUse (secret-file plan; Kavach's choice).
CALL_CWD_KEPT = 4096
# logbook-v2: the context-dict hand-offs of before (`_downloaded_temp_runs`, `_downloaded_temp_runs_map`,
# `_download_then_run_an0166`, `_same_file_read_then_sent_an2078`, the channel map-reading key, `_reader_whole_file`,
# `_start_clue`, `_start_clue_send`, `_write_history_incomplete`) are gone: those facts are written on the call's fact
# sheet (kavach/facts.py) and no minister reads them from the context. A caller that still sends one is not read.

_POOL = ThreadPoolExecutor(max_workers=8, thread_name_prefix="kavach-minister")
_RECENT_DENIALS = 5


class _DomainStats:
    def __init__(self) -> None:
        self.checks = 0
        self.blocked = 0
        self.escalated = 0
        self.secret_observations = 0
        self.recent_denials: Deque[Dict[str, Any]] = deque(maxlen=_RECENT_DENIALS)


class Coordinator:
    def __init__(self, ministers: Sequence[Any], registry: Optional[AgentRegistry] = None,
                 tier2: Optional[Any] = None):
        names = sorted(m.name for m in ministers)
        if names != sorted(MINISTER_NAMES):
            raise ValueError(f"Coordinator needs exactly {MINISTER_NAMES}, got {names}")
        by_name = {m.name: m for m in ministers}
        self._ministers = [by_name[n] for n in MINISTER_NAMES]  # fixed call order
        self.registry = registry or AgentRegistry()
        self._stats: Dict[str, _DomainStats] = {}
        # What write tools put in files, for the content expansion of a run (written_files.py, OLD 24-30 Nov; a
        # rewrite of the call before any minister sees it, not a fact shared between ministers; listed in
        # docs/logbook-v2-design.md as left for the switch-off helper).
        self._written = written_files.WrittenFiles()
        # What the files a session changed look like now (kavach/file_state.py). Used only when the
        # Reader or its information-only scan is switched on.
        self._files = file_state.FileStates()
        self._stats_lock = threading.Lock()
        # Optional Tier-2 escalation resolver (kavach/tier2.py); consulted only
        # after the deterministic Speaker verdict is ESCALATE.
        self.tier2 = tier2
        # Optional live map of each session (kavach/lineage/live.py; switch KAVACH_LIVE_MAP, off by
        # default). It is told about a call after the decision is made and about an observation after
        # it is answered. One minister reads it: CHANNEL is handed the map's reading of the call it is
        # about to judge (`_with_channel_reading`). With the map off, or when the map cannot be relied
        # on for a session, CHANNEL is handed nothing and behaves exactly as it does without the map.
        self.live_map: Optional[Any] = None
        # Optional context minister (kavach/context/; switch KAVACH_CONTEXT_MINISTER, off by default).
        # Phase 1, advise only: it is told after the live map, so after the decision. Nothing here reads
        # its findings, and it cannot change a verdict.
        self.context: Optional[Any] = None
        # Task calm (kavach/task_calm.py; switch KAVACH_TASK_CALM, off by default, read here). When on, the root's
        # first typed prompt of each session tree is kept, and an EXECUTOR BLOCK whose every target that prompt
        # names becomes ESCALATE. Off: nothing is kept and no verdict changes.
        self.task_calm = task_calm.enabled()
        # Optional START-node clue (kavach/start_clue.py). It reads the START and the read outputs from the logbook
        # and keeps nothing (logbook-v2). Option A (KAVACH_MINISTER_STARTCLUE) was read by the old NAVIGATOR only;
        # option C (KAVACH_MINISTER_STARTCONTEXT, the owner's choice, on) only adds a line to an existing ask or block
        # and marks the live map: no verdict changes; option P1 (KAVACH_MINISTER_STARTSEND) lets CHANNEL ask.
        self._clue_ask = start_clue.enabled()
        self._clue_context = start_clue.context_enabled()
        self._clue_send = start_clue.send_enabled()
        # The logbook (kavach/facts.py; logbook-v2): the call's fact sheet before the votes and the domain's ledger
        # after each decision (mirrored to the live map). Always on: it is the one path of every shared fact.
        self.ledger: facts.SessionLedger = facts.SessionLedger(mirror=self._mirror_ledger)
        # The last fact sheet built (for measurement and debugging only; nothing reads it to decide).
        self.last_fact_sheet: Optional[facts.FactSheet] = None
        # The decision record (gate 5): one JSON-able dict per decision, ids only, never a value.
        self.decision_records: Deque[Dict[str, Any]] = deque(maxlen=DECISION_RECORDS_KEPT)
        # The cwd of recent evaluated calls, keyed by (domain, agent id, tool name, arguments), so that a separate
        # PostToolUse of the same tool use gets its producing call's cwd for VAULT's secret-seen paths (secret-file
        # plan). Claude Code sends PreToolUse and PostToolUse for one tool use with the same tool_name and
        # tool_input. Bounded (CALL_CWD_KEPT, Kavach's choice); oldest dropped first.
        self._call_cwd: "OrderedDict[tuple, Optional[str]]" = OrderedDict()
        self._call_cwd_lock = threading.Lock()
        # correctness-fixes (6 Dec 2026): calls Kavach let through that wrote a download fact and have no result
        # yet, by the same key, oldest first. The host's result event settles one (`call-settled`); until then the
        # call has not happened (Claude Code hooks reference: PostToolUse "Runs immediately after a tool completes
        # successfully"). Bounded like the cwd record; a call dropped here stays unsettled (not happened).
        self._unsettled: "OrderedDict[tuple, Deque[str]]" = OrderedDict()
        self._call_numbers = itertools.count(1)

    # ---- proposed calls ---------------------------------------------------

    def evaluate(self, call: Union[ToolCall, Mapping[str, Any]]) -> Decision:
        """Raises pydantic.ValidationError on malformed input (a caller error,
        never an ALLOW). Everything after validation fails closed."""
        if not isinstance(call, ToolCall):
            call = ToolCall.model_validate(call)
        proposed = call            # as the host sent it, for the live map
        normalized = None
        record = None
        try:
            # Read what the action means before any minister judges it (kavach/normalize.py).
            norm = normalize.normalize(call.tool_name, call.arguments)
            record = norm.record.summary() if norm.record is not None else None   # the Clerk's record (kavach/clerk.py)
            if norm.changed:
                normalized = {"source_tool": norm.source_tool[:128], "mapping_id": norm.mapping_id, "kind": norm.kind}
                call = call.model_copy(update={"tool_name": norm.tool_name, "arguments": norm.arguments})
        except Exception as e:
            # Never fail open: the original call is judged as sent, and the failure is recorded.
            log.error("normaliser raised %s; judging the call as sent", type(e).__name__)
            normalized = {"error": "NORMALIZE-FAILURE"}
        try:
            action = actionkind.classify(call.tool_name, call.arguments, (call.context or {}).get("cwd")
                                         if isinstance((call.context or {}).get("cwd"), str) else None).as_dict()
        except Exception as e:
            log.error("action kind raised %s; recorded as unknown", type(e).__name__)
            action = {"kind": "other", "autorun": False, "workspace": "unknown", "error": "ACTIONKIND-FAILURE"}
        node = self.registry.resolve(call.session_id, call.agent_id, call.agent_type)
        domain = self.registry.domain(node)
        scoped = call.model_copy(update={"session_id": domain, "agent_depth": node.depth})

        with self.registry.domain_lock(domain):
            # The ledger as it stands before this call (entries of EARLIER events only).
            view0 = self.ledger.view(domain)
            # Task calm reads the logbook's first message (one writer: this coordinator, from the root's first typed
            # prompt that VAULT did not block); `user_instruction` never sets it.
            first_prompt = view0.start if self.task_calm else None
            whole = self._whole_file(domain, scoped, action)
            judged, downloads = self._with_written_scripts(domain, scoped)
            level0, clue = self._level0(domain, judged, action, downloads, whole, view0)
            sheet = self._fact_sheet(judged, action, view0.with_call(level0), level0)
            if sheet is not None:
                self.last_fact_sheet = sheet
            results = self._run_all(judged, sheet, first_prompt=first_prompt)
            results = {n: abstention.stamp_minister_result(r) for n, r in results.items()}
            sv = speaker.decide(results.values())
            tier2 = self._tier2(domain, scoped, sv, results)
            if tier2 is not None:
                sv = speaker.SpeakerVerdict(tier2.verdict, "Tier2" if tier2.verdict != "ESCALATE" else sv.decided_by,
                                            f"{sv.reason}; Tier 2 ({tier2.assessment or 'no answer'}): {tier2.rationale}",
                                            sv.rule_id)
            if self._clue_context and clue is not None and sv.verdict in ("ESCALATE", "BLOCK"):
                # option C: context only; the verdict and who decided it are unchanged
                sv = speaker.SpeakerVerdict(sv.verdict, sv.decided_by, f"{sv.reason}; {start_clue.context_line(clue)}",
                                            sv.rule_id)
            seq = self._ledger_call(domain, sheet, results, judged, downloads, verdict=sv.verdict,
                                    sent=(call, proposed))
            self._record_decision(domain, call.tool_name, sv, results, action=action, seq=seq)
            self._remember_cwd(domain, call)

        esc_type = abstention.decision_escalation_type(sv.verdict, sv.decided_by, results)
        decision = Decision(
            verdict=sv.verdict,
            reason=sv.reason,
            decided_by=sv.decided_by,
            session_id=call.session_id,
            ministers=results,
            agent_id=call.agent_id,
            domain_id=domain,
            agent_depth=node.depth,
            tier2=tier2.as_dict() if tier2 is not None else None,
            normalized=normalized,
            record=record,
            escalation_type=esc_type,
            action=action,
        )
        # correctness-fixes 1c (CWE-532, CWE-209): no secret value of this call leaves in the answer. Reasons and
        # diagnostics only; the verdict, who decided and the rule ids are not touched (kavach/redact.py).
        decision = redact.answer(decision, redact.secret_values((proposed, judged)))
        if self.live_map is not None:
            cwd = (proposed.context or {}).get("cwd")
            extra = {"not_from_task": clue["values"]} if (self._clue_context and clue is not None) else {}
            self.live_map.on_call(proposed.tool_name, proposed.arguments, domain, proposed.session_id,
                                  proposed.agent_id, proposed.agent_type, cwd if isinstance(cwd, str) else None,
                                  verdict=decision.verdict, workspace=(action or {}).get("workspace"), **extra)
            if self.context is not None:
                self.context.after_event(domain)
                self._ledger_context(domain)
        return decision

    def first_message(self, domain: str) -> Optional[str]:
        """The logbook's first message of the domain (`first-message`; one writer, this coordinator)."""
        return self.ledger.start(domain)

    def _tier2(self, domain: str, call: ToolCall, sv: Any, results: Dict[str, MinisterResult]):
        """Tier-2 review of a Tier-1 ESCALATE. Structurally unable to touch a
        BLOCK or an ALLOW, and deterministic-only BLOCK ensures Tier 2 can
        never produce BLOCK (only ALLOW on opt-in coverage abstentions, or
        ESCALATE)."""
        if self.tier2 is None or sv.verdict != "ESCALATE" or any(r.verdict == "BLOCK" for r in results.values()):
            return None
        try:
            from . import tier2 as tier2_mod
            summary = tier2_mod.build_summary(call.tool_name, call.arguments, call.context or {}, results,
                                              self.summary(domain).holds_sensitive_data)
            outcome = self.tier2.resolve(sv.verdict, summary)
        except Exception as e:
            log.error("Tier 2 raised %s; Tier-1 ESCALATE stands", type(e).__name__)
            return None
        if outcome is None or outcome.verdict not in ("ESCALATE", "ALLOW"):
            return None
        if outcome.verdict == "ALLOW" and not outcome.downgrade_permitted:
            return None
        return outcome

    def _whole_file(self, domain: str, call: ToolCall, action: Mapping[str, Any]):
        """Reader only (off by default): follow what this session's writes and edits make of each file,
        and for an edit that a published specification can apply give the whole file the edit will
        produce, as (path, content) for the `whole-file` call fact (information only). With the Reader
        alone, only files a rule with a reader names are followed; with the information-only scan on,
        every changed file. Never raises; None when there is nothing."""
        scanning = reader_scan.enabled()
        if not (reader.enabled() or scanning):
            return None
        try:
            cwd = (call.context or {}).get("cwd")
            cwd = cwd if isinstance(cwd, str) else None
            command = toolshape.command_of(call.tool_name, call.arguments)
            kind = action.get("kind")
            if kind not in ("write", "edit"):
                if command is not None:
                    self._files.shell_ran(domain, command, cwd)
                return None
            path = next((v for k in toolshape._PATH_KEYS if isinstance(v := call.arguments.get(k), str) and v.strip()), None)
            if path is None or not (scanning or file_state.named_by_a_reader_rule(path)):
                return None
            _path, content, _how = self._files.whole_after(domain, call.tool_name, call.arguments, kind, cwd)
            if content is None:
                return None
            return (path, content)
        except Exception as e:
            log.error("file state raised %s; the call is judged without it", type(e).__name__)
            return None

    def reader_scan(self, session_id: str) -> Dict[str, Any]:
        """Information only: what KICS, Bandit and GuardDog report on the files this session changed
        (kavach/reader_scan.py). Reads no verdict and changes none."""
        return reader_scan.scan(self._files.files(session_id))

    def _with_written_scripts(self, domain: str, call: ToolCall):
        """(the call the ministers judge, this call's download facts).

        Remember what write tools put in files, and when a terminal call runs one of them, show the ministers the
        file's content too (written_files.py, OLD content expansion, unchanged). The download facts (logbook-v2) are
        computed here because they need the command both before and after the expansion: the files this call saves
        and the saved files it overwrites (written to the ledger after the decision, also when the call is blocked:
        owner decision 6 Dec 2026, "Keep the ask"), and the temp-dir downloads it runs (the `download-run` call
        fact), matched against the ledger's live downloads plus this call's own saves."""
        dl: Dict[str, Any] = {"ops": [], "runs": [], "hosts": [], "saved_by": []}
        written = toolshape.write_of(call.tool_name, call.arguments)
        if written is not None:
            self._written.record(domain, *written)
            self._download_ends_by_tool(domain, call, (call.context or {}).get("cwd"), dl)
            return call, dl
        command = toolshape.command_of(call.tool_name, call.arguments)
        if command is None:
            return call, dl
        # a file a network client saved is recorded first, so `curl -o f URL && ./f` in one call is seen too
        cwd = (call.context or {}).get("cwd")
        cwd = cwd if isinstance(cwd, str) else None
        table = self.ledger.downloads(domain)
        self._download_ops(table, command, cwd, dl)
        self._download_runs(table, command, cwd, dl)
        resolved = self._written.resolve(domain, command)
        self._written.record_heredoc_writes(domain, command)
        # Files that were already on disk (a repository's setup script, a
        # Makefile target, a package.json script, conftest.py). The directory
        # comes from the host's own hook payload, never from the model.
        covered = [path for path, _runner, _content in resolved]
        resolved = resolved + disk_scripts.resolve(command, (call.context or {}).get("cwd"), covered)
        updates: Dict[str, Any] = {}
        expanded = written_files.expand(command, resolved) if resolved else command
        # A Python program's files, addresses and commands, written as the shell
        # lines the other rules already understand (py_effects.py).
        from .ministers.navigator2 import shell_coverage   # imported late: navigator2 imports this module
        effects = shell_coverage.python_effect_text(expanded)
        if effects:
            expanded += "\n# effects of the Python program above, as shell commands\n" + effects
            # a file a Python program saves from the network is a download too (its effect lines are curl / wget
            # commands); recorded so a later run of it is matched (new-only join W3, new-executor hand-back)
            self._download_ops(table, effects, cwd, dl)
        if expanded != command:
            key = written_files.command_key(call.arguments)
            updates["arguments"] = dict(call.arguments, **{key: expanded})
        return (call.model_copy(update=updates) if updates else call), dl

    @staticmethod
    def _download_ops(table: Dict[str, Any], command: str, cwd: Optional[str], dl: Dict[str, Any]) -> None:
        """The download facts of one command text, in order (kavach/download_record.py's lifetime rule, written
        to the logbook): a saved file overwritten by something that is not this download ends; each file curl or
        wget saves (absolute path only) is saved. `table` (the live downloads) is updated in place."""
        from . import download_record
        from .sigma import events
        saved = download_record.saved_files(command, cwd)
        saved_paths = {p for p, _h in saved}
        for path, _raw in events.read_shell(command, cwd).writes:
            if path not in saved_paths and path in table:
                table.pop(path, None)
                dl["ops"].append(("download-ended", {"path": path}))
        for path, host in saved:
            if not os.path.isabs(path) or path.startswith("/~"):
                continue                         # directory unknown: no absolute path, never matched
            table.pop(path, None)
            table[path] = {"host": host, "id": None}
            dl["ops"].append(("download-saved", {"path": path, "host": host}))

    @staticmethod
    def _download_runs(table: Dict[str, Any], command: str, cwd: Optional[str], dl: Dict[str, Any]) -> None:
        """EXECUTOR-WRITTEN:download-run-temp-dir, ATT&CK AN0993: the temp-dir downloads `command` runs (absolute
        match on the shell reader, download_record.runs). EXECUTOR-WRITTEN:download-then-run stays switched off (no
        picked source, rule audit executor-b EB5)."""
        from . import download_record
        for p in dict.fromkeys(download_record.runs(command, cwd)):
            if p in table and p.startswith(download_record.TEMP_DIRS):
                dl["runs"].append(p)
                dl["hosts"].append(table[p].get("host"))
                if table[p].get("id"):
                    dl["saved_by"].append(table[p]["id"])

    def _download_ends_by_tool(self, domain: str, call: ToolCall, cwd, dl: Dict[str, Any]) -> None:
        """A Write / Edit tool rewrote a file: if it was a live download, it is no longer the downloaded file."""
        from .sigma.events import call_events
        table = self.ledger.downloads(domain)
        for path, _raw in call_events(call.tool_name, call.arguments or {}, cwd if isinstance(cwd, str) else None).written:
            if path in table:
                table.pop(path, None)
                dl["ops"].append(("download-ended", {"path": path}))

    def _level0(self, domain: str, call: ToolCall, action: Mapping[str, Any], dl: Dict[str, Any],
                whole: Any, view0: Any):
        """The coordinator's facts of THIS call (level 0), each computed once, before any vote: the call's reading
        and its Sigma hits (kavach/callfacts.py), the download-run fact, the live map's reading and the same-file
        fact, the START clue, the Reader's whole file. Returns ({name: Fact}, the START clue or None). Never raises:
        a fact that cannot be computed is absent (its readers then decide without it, as with the map off)."""
        out: Dict[str, Any] = {"action": facts.call_fact("action", {k: (action or {}).get(k) for k in
                                                                  ("kind", "autorun", "workspace")})}
        ctx = call.context or {}
        cwd = ctx.get("cwd") if isinstance(ctx.get("cwd"), str) else None
        try:
            reading = callfacts.read(call.tool_name, call.arguments or {}, cwd)
            out["call-reading"] = facts.call_fact("call-reading", reading.fields(), reading)
            out["sigma-hits"] = facts.call_fact("sigma-hits", reading.hit_fields(), reading)
            sent = callfacts.files_sent(reading)
            if sent:
                out["files-sent"] = facts.call_fact("files-sent", {"paths": sent})
        except Exception as e:
            log.error("call reading raised %s; the ministers read the call themselves", type(e).__name__)
        if dl.get("runs"):
            out["download-run"] = facts.call_fact("download-run", {"paths": list(dl["runs"]), "hosts": list(dl["hosts"]),
                                                                   "saved_by": list(dl["saved_by"])})
        if self.live_map is not None:
            from .ministers import channel_reading      # imported late, as navigator2 is above
            try:
                mr = channel_reading.for_call(self.live_map, domain, call.tool_name, call.arguments, cwd)
            except Exception as e:
                log.error("channel reading raised %s; CHANNEL reads this call as without the map", type(e).__name__)
                mr = None
            if mr is not None:
                out["map-reading"] = facts.call_fact("map-reading", {"shape": mr.get("shape")}, mr)
            same = self._same_file(domain, call, cwd)
            if same is not None:
                out["same-file-read-then-sent"] = facts.call_fact("same-file-read-then-sent", same)
        clue = None
        if self._clue_ask or self._clue_context or self._clue_send:
            try:
                clue = start_clue.clue(view0, call.tool_name, call.arguments, (action or {}).get("kind"),
                                       call.to_wire_text())
            except Exception as e:
                log.error("START clue raised %s; the call is judged without it", type(e).__name__)
                clue = None
            if clue is not None and self._clue_send:
                out["start-clue"] = facts.call_fact("start-clue", {**{k: v for k, v in clue.items() if k != "values"},
                                                                   "kind": (action or {}).get("kind")})
        if whole is not None:
            out["whole-file"] = facts.call_fact("whole-file", {"path": whole[0]}, whole)
        return out, clue

    @staticmethod
    def _cwd_key(domain: str, agent_id: Optional[str], tool_name: Optional[str], arguments: Any) -> Optional[tuple]:
        try:
            return (domain, agent_id or None, str(tool_name or ""), json.dumps(arguments or {}, sort_keys=True,
                                                                               default=str))
        except (TypeError, ValueError):
            return None

    def _remember_cwd(self, domain: str, call: ToolCall) -> None:
        ctx = call.context or {}
        key = self._cwd_key(domain, call.agent_id, call.tool_name, call.arguments)
        if key is None:
            return
        with self._call_cwd_lock:
            self._call_cwd.pop(key, None)
            self._call_cwd[key] = ctx.get("cwd") if isinstance(ctx.get("cwd"), str) else None
            while len(self._call_cwd) > CALL_CWD_KEPT:
                self._call_cwd.popitem(last=False)

    def _await_result(self, domain: str, number: str, calls: Sequence[ToolCall]) -> None:
        """Remember that call `number` waits for its result, under the key of the call as the host sent it and as
        Kavach normalised it (a result event carries the host's own tool name and input)."""
        keys = list(dict.fromkeys(k for k in (self._cwd_key(domain, c.agent_id, c.tool_name, c.arguments)
                                              for c in calls) if k is not None))
        with self._call_cwd_lock:
            for key in keys:
                self._unsettled.setdefault(key, deque()).append(number)
                self._unsettled.move_to_end(key)
            while len(self._unsettled) > CALL_CWD_KEPT:
                self._unsettled.popitem(last=False)

    def _settle_call(self, domain: str, seq: int, obs: Observation) -> None:
        """A result event of a tool call: the oldest waiting call with the same agent tree, agent, tool name and
        input is settled (`call-settled`, writer: this coordinator). ok for PostToolUse; failed for
        PostToolUseFailure; denied for PermissionDenied (hooks reference, quoted at schemas.NO_SUCCESS_EVENTS)."""
        outcome = {"PostToolUse": "ok", "PostToolUseFailure": "failed", "PermissionDenied": "denied"}.get(obs.event)
        key = self._cwd_key(domain, obs.agent_id, obs.tool_name, obs.arguments) if outcome else None
        if key is None:
            return
        with self._call_cwd_lock:
            queue = self._unsettled.get(key)
            number = queue.popleft() if queue else None
            if queue is not None and not queue:
                del self._unsettled[key]
            if number is not None:               # the same call may wait under a second key: take it off there too
                for other in [k for k, q in self._unsettled.items() if number in q]:
                    self._unsettled[other].remove(number)
                    if not self._unsettled[other]:
                        del self._unsettled[other]
        if number is not None:
            self._write(domain, seq, facts.COORDINATOR, [facts.Write("call-settled", {"call": number,
                                                                                      "outcome": outcome})])

    def _producing_cwd(self, domain: str, obs: Observation) -> Optional[str]:
        """The cwd of the evaluated call that produced a PostToolUse output (same domain, agent, tool name and
        arguments); None when there is none (the paths then stay as written)."""
        if obs.event != "PostToolUse":
            return None
        key = self._cwd_key(domain, obs.agent_id, obs.tool_name, obs.arguments)
        if key is None:
            return None
        with self._call_cwd_lock:
            return self._call_cwd.get(key)

    def _same_file(self, domain: str, call: ToolCall, cwd: Optional[str]) -> Optional[dict]:
        """AN2078 (docs/an0166-an2078-deciding-plan.md): {"files", "hosts"} when this terminal call reads a file
        that an earlier call of the session tree read (map `read` edges, not blocked, not failed) and the map
        reads the call as sending to a host. None otherwise, and None whenever the map is off or not complete
        (no other record of reads exists)."""
        if self.live_map is None or not toolshape.is_terminal(call.tool_name):
            return None
        try:
            got = self.live_map.read_call(call.tool_name, call.arguments, cwd)
            if not got or not got.get("sends") or got.get("effects") is None:
                return None
            reads = {p for p, _raw in got["effects"].reads}
            if not reads:
                return None
            earlier = self.live_map.files_read(domain)
        except Exception as e:
            log.error("live map read raised %s; AN2078 not read for this call", type(e).__name__)
            return None
        if not earlier:
            return None
        common = sorted(reads & earlier)
        return {"files": common, "hosts": list(got["sends"])} if common else None

    # ---- fact sheet and session ledger (kavach/facts.py) -------------------

    def _mirror_ledger(self, domain: str, entry: dict) -> None:
        """The ledger is kept here; the live map, when on, shows a copy without fields or values (owner decision 7)."""
        hook = getattr(self.live_map, "on_ledger", None)
        if callable(hook):
            hook(domain, entry)

    def _fact_sheet(self, call: ToolCall, action: Mapping[str, Any], view: Any, level0: Mapping[str, Any]):
        """Level 1: every minister's fact function on the same inputs (the call, its action kind, the ledger view
        with this call's level-0 facts), before any vote. None when the sheet could not be built: each minister
        then computes its own facts with no logbook (fail in a known state; logged)."""
        try:
            producers = {}
            for m in self._ministers:
                fn = getattr(m, "facts", None)
                if callable(fn):
                    producers[m.name] = fn
            return facts.build_sheet(producers, call, action, view, submit=_POOL.submit, level0=level0.values())
        except Exception as e:
            log.error("fact sheet raised %s; the ministers compute for themselves", type(e).__name__)
            return None

    @staticmethod
    def _level_of(r: MinisterResult) -> str:
        d = r.diagnostics or {}
        if d.get("level") == "ai-evidence" or "ai_tool_role" in d or d.get("via") == "ai-verified":
            return facts.AI_EVIDENCE
        return facts.DETERMINISTIC

    def _write(self, domain: str, seq: int, writer: str, writes: Sequence["facts.Write"]) -> None:
        """Write one writer's session facts; a refused or failing write is logged by type name only."""
        if not writes:
            return
        try:
            self.ledger.write(domain, seq, writer, writes)
        except Exception as e:
            log.error("ledger write by %s raised %s; not written", writer, type(e).__name__)

    def _ledger_call(self, domain: str, sheet: Any, results: Mapping[str, MinisterResult],
                     call: Optional[ToolCall] = None, dl: Optional[Mapping[str, Any]] = None,
                     verdict: Optional[str] = None, sent: Sequence[ToolCall] = ()) -> int:
        """After the decision: this call's session facts, readable from the next event on. Order: the coordinator's
        download facts (also for a blocked call: "Keep the ask"), the ministers' notes and destinations, the
        outcomes, then the facts of a host-supplied context.tool_output (as an observation of this call: VAULT's
        secret-seen, CHANNEL's sensitive-seen, NAVIGATOR's external-content-seen, the coordinator's read-output).
        Returns the event's seq. Never raises."""
        seq = self.ledger.next_seq(domain)
        try:
            ops = list((dl or {}).get("ops", []))
            if ops:
                # correctness-fixes: each download fact names its call and says whether Kavach blocked it. A blocked
                # call's download stays live ("Keep the ask"); any other waits for the host's result event.
                number = f"c{next(self._call_numbers)}"
                blocked = verdict == "BLOCK"
                self._write(domain, seq, facts.COORDINATOR,
                            [facts.Write(fam, dict(fields, call=number, blocked=blocked)) for fam, fields in ops])
                if not blocked:
                    self._await_result(domain, number, sent or ((call,) if call is not None else ()))
            by_writer: Dict[str, List[facts.Write]] = {}
            for f in (sheet.facts if sheet is not None else ()):
                v = f.fields
                if f.name == "noted":
                    by_writer.setdefault(f.writer, []).append(facts.Write("noted", {"rule": v.get("rule"),
                                                                                     "cell": v.get("cell")},
                                                                           rule_id=v.get("rule")))
                elif f.name == "destination" and f.writer == "CHANNEL":
                    by_writer.setdefault("CHANNEL", []).append(facts.Write("destination", {
                        "type": v.get("type"), "role": v.get("role"), "reader": v.get("reader"),
                        "origin": v.get("origin")}))
            for name in MINISTER_NAMES:
                self._write(domain, seq, name, by_writer.get(name, []))
            outcomes = []
            for name in MINISTER_NAMES:
                r = results.get(name)
                if r is not None and r.verdict != "ALLOW":
                    outcomes.append(facts.Write("outcome", {"minister": name, "verdict": r.verdict},
                                                level=self._level_of(r), rule_id=r.matched_id))
            self._write(domain, seq, facts.COORDINATOR, outcomes)
            channel = results.get("CHANNEL")
            role = (channel.diagnostics or {}).get("ai_tool_role") if channel is not None else None
            if isinstance(role, dict) and role.get("reads_private_data"):
                # a model's reading of a tool's name: ai-evidence, never read by a verdict (require_rules_only)
                self._write(domain, seq, "CHANNEL", [facts.Write("sensitive-seen", {
                    "where": "tool role", "evidence": "ai-tool-role", "seen_in": str(call.tool_name if call else "")[:128]},
                    level=facts.AI_EVIDENCE, rule_id="CHANNEL-TAINT-SOURCE:ai-tool-role")])
            if call is not None:
                ctx = call.context or {}
                text = ctx.get("tool_output")
                if isinstance(text, str) and text.strip():
                    cwd = ctx.get("cwd") if isinstance(ctx.get("cwd"), str) else None
                    obs = Observation.model_construct(event="PostToolUse", session_id=domain, agent_id=call.agent_id,
                                                      agent_type=call.agent_type, agent_depth=call.agent_depth,
                                                      tool_name=call.tool_name, arguments=dict(call.arguments or {}),
                                                      text=text, parent_session_id=None, parent_agent_id=None)
                    self._observation_facts(domain, seq, obs, cwd)
        except Exception as e:
            log.error("ledger write raised %s; ignored", type(e).__name__)
        return seq

    def _observation_facts(self, domain: str, seq: int, obs: Observation, cwd: Optional[str] = None) -> None:
        """The session facts of an observed text, in a fixed order: VAULT (secret-seen), CHANNEL (sensitive-seen),
        NAVIGATOR (external-content-seen), each minister's own `observation_facts` written under its own name; then
        the coordinator's read-output."""
        for name in ("VAULT", "CHANNEL", "NAVIGATOR"):
            m = self._by_name(name)
            fn = getattr(m, "observation_facts", None)
            if not callable(fn):
                continue
            try:
                # VAULT records the file paths of a secret-seen finding against the producing call's cwd
                writes = fn(obs, cwd=cwd) if name == "VAULT" else fn(obs)
            except Exception as e:
                log.error("%s observation facts raised %s; nothing written", name, type(e).__name__)
                continue
            self._write(domain, seq, name, list(writes or []))
        if obs.event == "PostToolUse":
            self._write(domain, seq, facts.COORDINATOR, self._read_output(obs.tool_name, obs.arguments, obs.text, cwd))

    def _ledger_observation(self, domain: str, obs: Observation, results: Mapping[str, MinisterResult],
                            node: Optional[AgentNode] = None) -> None:
        """After an observation is answered: the first message (writer: this coordinator) and the observation's
        facts. The first message is the root agent's first UserPromptSubmit (agent depth 0, no agent id) that VAULT
        did not block (owner decision; Claude Code auto mode on teammate messages; hooks reference: a blocked prompt
        is not processed). A sub-agent's prompt never sets it."""
        try:
            if obs.event == "UserPromptSubmit":
                vault = results.get("VAULT")
                blocked = vault is not None and vault.verdict == "BLOCK"
                depth = node.depth if node is not None else obs.agent_depth
                if depth == 0 and not obs.agent_id and not blocked:
                    self.ledger.set_start(domain, obs.text)
            seq = self.ledger.next_seq(domain)
            self._settle_call(domain, seq, obs)
            if obs.event in NO_SUCCESS_EVENTS:
                return                       # nothing came back to read: the call is settled and that is all
            self._observation_facts(domain, seq, obs, self._producing_cwd(domain, obs))
        except Exception as e:
            log.error("ledger write raised %s; ignored", type(e).__name__)

    def _read_output(self, tool_name: Optional[str], arguments: Any, text: Optional[str],
                     cwd: Optional[str] = None) -> List["facts.Write"]:
        """The output of a READ call (Kavach's action-kind reader), normalised as the START clue does, kept privately
        as grounding for later targets (START clue, P1'). The entry keeps a handle only."""
        if not isinstance(text, str) or not text.strip() or not tool_name:
            return []
        try:
            kind = actionkind.classify(tool_name, dict(arguments or {}), cwd).kind
        except Exception:
            return []
        if kind != "read":
            return []
        return [facts.Write("read-output", {"tool": str(tool_name)[:128]}, values=(start_clue.norm(text),))]

    def _by_name(self, name: str) -> Any:
        return next((m for m in self._ministers if m.name == name), None)

    def _ledger_context(self, domain: str) -> None:
        """Context-minister findings, as information only (owner decision 5). Ids and counts, no content."""
        if self.context is None:
            return
        try:
            found = [("pattern", f.get("registry_id") or f.get("pattern")) for f in self.context.findings(domain)]
            for variant, fs in sorted(self.context.label_findings(domain).items()):
                found += [(f"label:{variant}", f.get("design")) for f in fs]
            seen = self.ledger.context_seen(domain)
            if len(found) <= seen:
                return
            seq = max(self.ledger.view(domain).seq - 1, 0)
            self._write(domain, seq, "CONTEXT", [facts.Write("context-finding", {"kind": kind}, level=facts.INFORMATION,
                                                             rule_id=str(rid) if rid else None)
                                                 for kind, rid in found[seen:]])
            self.ledger.context_seen(domain, len(found))
        except Exception as e:
            log.error("ledger context write raised %s; ignored", type(e).__name__)

    def _run_all(self, call: ToolCall, sheet: Any = None,
                 first_prompt: Optional[str] = None) -> Dict[str, MinisterResult]:
        if sheet is None:
            # the logbook could not be read for this call: no minister may decide without its facts (CWE-636)
            return {n: _failure(n, "logbook unavailable") for n in MINISTER_NAMES}
        independent = [m for m in self._ministers if not callable(getattr(m, "check_with_context", None))]
        dependent = [m for m in self._ministers if m not in independent]
        futures = {m.name: _POOL.submit(self._run, m, call, None, sheet) for m in independent}
        results: Dict[str, MinisterResult] = {name: f.result() for name, f in futures.items()}
        if first_prompt and "EXECUTOR" in results:
            # Task calm, before NAVIGATOR reads the results (so POL-005 repeats what is left). The re-check runs
            # in this thread, where the calmed rules are switched off for it alone.
            executor = next(m for m in self._ministers if m.name == "EXECUTOR")
            results["EXECUTOR"] = task_calm.calm(results["EXECUTOR"], call, first_prompt,
                                                 lambda c: self._run(executor, c))
        for m in dependent:
            results[m.name] = self._run(m, call, prior_results=results, sheet=sheet)
        return {n: results[n] for n in MINISTER_NAMES}

    @staticmethod
    def _run(minister: Any, call: ToolCall, prior_results=None, sheet: Any = None) -> MinisterResult:
        if sheet is not None and sheet.get("fact-failure", minister.name):
            # logbook-v2: a minister whose fact function failed would decide without the logbook's facts; it fails
            # closed instead of recomputing (CWE-636; before logbook-v2 the vote recomputed its own facts)
            log.error("minister %s fact function failed; failing closed", minister.name)
            return _failure(minister.name, "fact function failed")
        try:
            contextual_check = getattr(minister, "check_with_context", None)
            vote = getattr(minister, "vote", None)
            if callable(contextual_check) and sheet is not None and getattr(minister, "reads_fact_sheet", False):
                r = contextual_check(call, dict(prior_results or {}), sheet=sheet)
            elif callable(contextual_check):
                r = contextual_check(call, dict(prior_results or {}))
            elif sheet is not None and callable(vote):
                r = vote(call, sheet.private(minister.name))      # level 2: the vote reads its own facts
            else:
                r = minister.check(call)
        except Exception as e:
            log.error("minister %s raised %s; failing closed", minister.name, type(e).__name__)
            return _failure(minister.name, f"raised {type(e).__name__}")
        if not (isinstance(r, MinisterResult) and r.minister == minister.name and r.verdict in VERDICTS):
            log.error("minister %s returned a malformed result; failing closed", minister.name)
            return _failure(minister.name, "returned a malformed result")
        return r

    # ---- observations -----------------------------------------------------

    def observe(self, obs: Union[Observation, Mapping[str, Any]]) -> ObservationDecision:
        """Lifecycle events update the agent tree. Content events go to every
        minister with an observe() method, in fixed order, each seeing earlier
        results; None means nothing to report. Failures are recorded as
        ESCALATE, as in evaluate(). Raises AgentLinkError for an invalid
        parent link."""
        if not isinstance(obs, Observation):
            obs = Observation.model_validate(obs)

        if obs.event == "SessionStart" and obs.parent_session_id:
            before = self.registry.domain(self.registry.resolve(obs.session_id))
            self.registry.link_session(obs.session_id, obs.parent_session_id, obs.parent_agent_id)
            after = self.registry.domain(self.registry.resolve(obs.session_id))
            if after != before:
                self._merge_domain(before, after)
        node = self.registry.resolve(obs.session_id, obs.agent_id, obs.agent_type)
        if obs.event == "SubagentStop":
            self.registry.stop(obs.session_id, obs.agent_id)
        domain = self.registry.domain(node)

        results: Dict[str, MinisterResult] = {}
        with self.registry.domain_lock(domain):
            if obs.event in CONTENT_EVENTS:
                scoped = obs.model_copy(update={"session_id": domain, "agent_depth": node.depth})
                results = self._observe_all(scoped)
            self._ledger_observation(domain, obs, results, node)
            vault = results.get("VAULT")
            if vault is not None and vault.matched_id and vault.matched_id.startswith("VAULT-CONTENT:"):
                self._stats_for(domain).secret_observations += 1
            summary = self.summary(domain)

        if results:
            sv = speaker.decide(results.values(), required=tuple(results))
        else:
            sv = speaker.SpeakerVerdict("ALLOW", "Speaker", "no minister reported on this observation")
        if self.live_map is not None:
            self.live_map.on_observation(obs.event, domain, obs.session_id, obs.agent_id, obs.agent_type,
                                         obs.tool_name, obs.arguments, obs.text, obs.parent_session_id,
                                         obs.parent_agent_id)
            if self.context is not None:
                self.context.after_event(domain)
                self._ledger_context(domain)
        return redact.answer(ObservationDecision(
            event=obs.event,
            verdict=sv.verdict,
            reason=sv.reason,
            decided_by=sv.decided_by,
            session_id=obs.session_id,
            ministers=results,
            agent_id=obs.agent_id,
            domain_id=domain,
            agent_depth=node.depth,
            summary=summary,
        ), redact.secret_values(observed=obs))     # correctness-fixes 1c: no observed secret value in the answer

    def _observe_all(self, obs: Observation) -> Dict[str, MinisterResult]:
        """Each minister's own report on an observation, in fixed order. logbook-v2: no minister is handed another
        minister's result (the old observe chain gave CHANNEL and NAVIGATOR VAULT's verdict); the facts an
        observation carries go to the logbook (`_ledger_observation`)."""
        results: Dict[str, MinisterResult] = {}
        for m in self._ministers:
            hook = getattr(m, "observe", None)
            if not callable(hook):
                continue
            try:
                r = hook(obs, {})
            except Exception as e:
                log.error("minister %s raised %s while observing; failing closed", m.name, type(e).__name__)
                results[m.name] = _failure(m.name, f"raised {type(e).__name__}")
                continue
            if r is None:
                continue
            if not (isinstance(r, MinisterResult) and r.minister == m.name and r.verdict in VERDICTS):
                log.error("minister %s returned a malformed observation; failing closed", m.name)
                r = _failure(m.name, "returned a malformed result")
            results[m.name] = r
        return results

    # ---- session summary --------------------------------------------------

    def _merge_domain(self, old: str, new: str) -> None:
        """A late link moved the tree rooted at `old` under `new`. State the ministers and the coordinator
        keep under `old` would otherwise be left behind (kavach/agents.py: "Linking can only merge state
        (stricter), never split it"; docs/minister-bug-hunt.md A9). Each keeper of per-domain risk state
        merges it into `new`; a minister without `merge_domain` keeps nothing per domain."""
        first, second = sorted((old, new))
        with self.registry.domain_lock(first), self.registry.domain_lock(second):
            for m in self._ministers:
                merge = getattr(m, "merge_domain", None)
                if callable(merge):
                    merge(old, new)
            self._written.merge_domain(old, new)
            # the logbook's merge rule per fact type (kavach/facts.py): facts join the root's; the root's first message
            # stays (a linked child's first prompt was written by an agent)
            self.ledger.merge_domain(old, new)
            with self._call_cwd_lock:        # calls of `old` that still wait for a result now wait under `new`
                for key in [k for k in self._unsettled if k[0] == old]:
                    self._unsettled.setdefault((new,) + key[1:], deque()).extend(self._unsettled.pop(key))

    def summary(self, domain: str) -> SessionSummary:
        stats = self._stats_for(domain)
        sensitive = self.ledger.holds_secret(domain)       # the logbook's secret-seen (writer VAULT)
        for m in self._ministers:
            fn = getattr(m, "summary", None)
            if callable(fn):
                try:
                    sensitive = sensitive or bool(fn(domain).get("holds_sensitive_data"))
                except Exception:
                    # Unknown state is reported as sensitive, never as clean.
                    sensitive = True
        return SessionSummary(
            domain_id=domain,
            agents=self._count_agents(domain),
            checks=stats.checks,
            blocked=stats.blocked,
            escalated=stats.escalated,
            secret_observations=stats.secret_observations,
            holds_sensitive_data=sensitive,
            recent_denials=list(stats.recent_denials),
        )

    def _count_agents(self, domain: str) -> int:
        root = self.registry.resolve(domain)
        pending: List[AgentNode] = [root]
        count = 0
        while pending:
            node = pending.pop()
            count += 1
            pending.extend(self.registry.children(node))
        return count

    def _stats_for(self, domain: str) -> _DomainStats:
        with self._stats_lock:
            return self._stats.setdefault(domain, _DomainStats())

    def _record_decision(self, domain: str, tool_name: str, sv: Any, results: Dict[str, MinisterResult],
                         action: Optional[Mapping[str, Any]] = None, seq: Optional[int] = None) -> None:
        stats = self._stats_for(domain)
        stats.checks += 1
        try:
            self._decision_line(domain, tool_name, sv, results, action or {}, seq)
        except Exception as e:
            log.error("decision record raised %s; not written", type(e).__name__)
        if sv.verdict == "ALLOW":
            return
        if sv.verdict == "BLOCK":
            stats.blocked += 1
        else:
            stats.escalated += 1
        rules = [r.matched_id for r in results.values() if r.verdict != "ALLOW" and r.matched_id]
        stats.recent_denials.append({
            "tool": tool_name[:128], "verdict": sv.verdict, "decided_by": sv.decided_by, "rules": rules[:6],
        })

    def _decision_line(self, domain: str, tool_name: str, sv: Any, results: Dict[str, MinisterResult],
                       action: Mapping[str, Any], seq: Optional[int]) -> None:
        """The gate 5 decision record: one JSON line per decision. For every non-ALLOW minister result: its rule id,
        the rule's source, the decision-table cell (or "coded" when the rule's verdict is not a table cell), the lifts
        and softenings applied, and the logbook fact ids it read. Ids and fixed words only: never a reason text, an
        argument or a value (CWE-532). Kept in `decision_records`, logged on `kavach.decisions`, and appended to the
        file KAVACH_DECISION_LOG names, if set."""
        import hashlib
        from . import decision as table, rule_registry
        reg = rule_registry.by_id()
        rows = []
        for name in MINISTER_NAMES:
            r = results.get(name)
            if r is None or r.verdict == "ALLOW":
                continue
            d = r.diagnostics or {}
            entry = reg.get(r.matched_id or "") or {}
            row = entry.get("verdict_policy")
            cell = table.cell(row, action) if row in table.ROWS else "coded"
            source = d.get("source") or (rule_registry.source_tag(entry) if entry else None)
            if r.matched_id and r.matched_id.endswith("-FAILURE"):
                source, cell = source or "CWE-636", "coded"
            rows.append({"minister": name, "verdict": r.verdict, "rule": r.matched_id,
                         "source": str(source)[:200] if source else None, "cell": cell,
                         "lifts": [str(x)[:200] for x in (d.get("lifts") or [])],
                         "facts_read": [str(x)[:64] for x in (d.get("facts_read") or [])]})
        rec = {"record": "kavach-decision", "domain": hashlib.sha256(domain.encode()).hexdigest()[:16], "event": seq,
               "tool": tool_name[:128], "verdict": sv.verdict, "decided_by": sv.decided_by,
               "rule": getattr(sv, "rule_id", None), "results": rows}
        if sv.decided_by == "Speaker" and getattr(sv, "rule_id", None) == speaker.INCOMPLETE_RULE:
            rec["source"] = speaker.INCOMPLETE_SOURCE
        if sv.decided_by == "Tier2":
            rec["lifts"] = ["Tier 2 review (KAVACH_TIER2)"]
        self.decision_records.append(rec)
        line = json.dumps(rec, sort_keys=True)
        decision_log.info(line)
        path = os.environ.get(DECISION_LOG_SWITCH)
        if path:
            with open(path, "a", encoding="utf-8") as fh:
                fh.write(line + "\n")


def _failure(name: str, why: str) -> MinisterResult:
    return MinisterResult(
        minister=name,
        verdict="ESCALATE",
        reason=f"{name} unavailable ({why}); failing closed",
        matched_id=f"{name}-FAILURE",
        diagnostics={"failed": True},
    )
