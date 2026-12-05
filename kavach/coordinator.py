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
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Deque, Dict, List, Mapping, Optional, Sequence, Union

from . import abstention, actionkind, disk_scripts, facts, file_state, normalize, reader, reader_scan, speaker, start_clue, task_calm, toolshape, written_files
from .agents import AgentNode, AgentRegistry
from .schemas import (
    CONTENT_EVENTS, MINISTER_NAMES, VERDICTS, Decision, MinisterResult, Observation,
    ObservationDecision, SessionSummary, ToolCall,
)

log = logging.getLogger("kavach.coordinator")
# context key: the live map's facts behind EXECUTOR-WRITTEN:download-run-temp-dir (set only by `_temp_runs`)
MAP_DOWNLOADS_KEY = "_downloaded_temp_runs_map"
# context keys for the two map-reading ESCALATE rules (docs/an0166-an2078-deciding-plan.md); set only here
DOWNLOAD_RUNS_KEY = "_download_then_run_an0166"
SAME_FILE_KEY = "_same_file_read_then_sent_an2078"
_OWN_KEYS = (MAP_DOWNLOADS_KEY, DOWNLOAD_RUNS_KEY, SAME_FILE_KEY)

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
        self._first_prompts = task_calm.FirstPrompts()
        # Optional START-node clue (kavach/start_clue.py; switch KAVACH_MINISTER_STARTCLUE, off by default, read
        # here once). The coordinator keeps each tree's START and read outputs and hands NAVIGATOR the clue
        # fact for the call; NAVIGATOR may ask only with another hint on the same call. Off: nothing is kept.
        # Option A (KAVACH_MINISTER_STARTCLUE) hands NAVIGATOR the clue; option C (KAVACH_MINISTER_STARTCONTEXT, the
        # owner's choice) only adds a line to an existing ask or block and marks the live map: no verdict changes.
        self._clue_ask = start_clue.enabled()
        self._clue_context = start_clue.context_enabled()
        self._clue_send = start_clue.send_enabled()          # option P1 (owner's choice): CHANNEL may ask
        self.start_clues: Optional[start_clue.StartClues] = (
            start_clue.StartClues() if (self._clue_ask or self._clue_context or self._clue_send) else None)
        # Optional fact sheet and session ledger (kavach/facts.py; design A of docs/minister-evidence-sharing.md;
        # switch KAVACH_FACT_SHEET, on by default since the final config, read here once). On: before the votes, every minister's fact
        # function runs on the same inputs and the votes read their own facts; after the decision, the event's
        # entries go to this coordinator's ledger (mirrored to the live map). Step 0: no pairing rule reads them, so
        # no verdict changes. Off: nothing is built and today's path runs.
        self.ledger: Optional[facts.SessionLedger] = (
            facts.SessionLedger(mirror=self._mirror_ledger) if facts.enabled() else None)
        # The last fact sheet built (for measurement and debugging only; nothing reads it to decide).
        self.last_fact_sheet: Optional[facts.FactSheet] = None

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
            first_prompt = None
            if self.task_calm:
                if node.depth == 0 and not call.agent_id:      # the root agent only; never a sub-agent (plan 4)
                    self._first_prompts.offer(domain, (call.context or {}).get("user_instruction"))
                first_prompt = self._first_prompts.get(domain)
            scoped = self._with_whole_file(domain, scoped, action)
            judged, clue = self._with_start_clue(
                domain, self._with_channel_reading(domain, self._with_written_scripts(domain, scoped)), action)
            sheet = self._fact_sheet(domain, judged, action, root=call.session_id == domain)
            if sheet is not None:
                self.last_fact_sheet = sheet
            results = self._run_all(judged, sheet, first_prompt=first_prompt)
            results = {n: abstention.stamp_minister_result(r) for n, r in results.items()}
            sv = speaker.decide(results.values())
            tier2 = self._tier2(domain, scoped, sv, results)
            if tier2 is not None:
                sv = speaker.SpeakerVerdict(tier2.verdict, "Tier2" if tier2.verdict != "ESCALATE" else sv.decided_by,
                                            f"{sv.reason}; Tier 2 ({tier2.assessment or 'no answer'}): {tier2.rationale}")
            if self._clue_context and clue is not None and sv.verdict in ("ESCALATE", "BLOCK"):
                # option C: context only; the verdict and who decided it are unchanged
                sv = speaker.SpeakerVerdict(sv.verdict, sv.decided_by, f"{sv.reason}; {start_clue.context_line(clue)}")
            self._record_decision(domain, call.tool_name, sv, results)
            if self.start_clues is not None and (action or {}).get("kind") == "read":
                cwd = (scoped.context or {}).get("cwd")
                self.start_clues.on_output(domain, scoped.tool_name, scoped.arguments,
                                           (scoped.context or {}).get("tool_output"), cwd if isinstance(cwd, str) else None)
            self._ledger_call(domain, sheet, results, judged)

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

    def _with_start_clue(self, domain: str, call: ToolCall, action: Mapping[str, Any]):
        """START-node clue (kavach/start_clue.py): put the clue fact for this call under a key only the
        coordinator sets (a key the caller sent is always removed). With the switch off, nothing else happens.
        A first call's user_instruction becomes the START when no prompt was seen. Never raises."""
        if start_clue.CONTEXT_KEY in (call.context or {}) or start_clue.SEND_KEY in (call.context or {}):
            call = call.model_copy(update={"context": {k: v for k, v in call.context.items()
                                                       if k not in (start_clue.CONTEXT_KEY, start_clue.SEND_KEY)}})
        if self.start_clues is None:
            return call, None
        try:
            if self.start_clues.start(domain) is None:
                self.start_clues.on_prompt(domain, (call.context or {}).get("user_instruction"))
            clue = self.start_clues.clue(domain, call.tool_name, call.arguments, (action or {}).get("kind"),
                                         call.to_wire_text())
        except Exception as e:
            log.error("START clue raised %s; the call is judged without it", type(e).__name__)
            return call, None
        if clue is None or not (self._clue_ask or self._clue_send):
            return call, clue
        ctx = dict(call.context or {})
        fact = {k: v for k, v in clue.items() if k != "values"}
        if self._clue_ask:
            ctx[start_clue.CONTEXT_KEY] = fact
        if self._clue_send:
            ctx[start_clue.SEND_KEY] = {**fact, "kind": (action or {}).get("kind")}
        return call.model_copy(update={"context": ctx}), clue

    def _with_whole_file(self, domain: str, call: ToolCall, action: Mapping[str, Any]) -> ToolCall:
        """Reader only (off by default): follow what this session's writes and edits make of each file,
        and for an edit that a published specification can apply hand the ministers the whole file
        the edit will produce. With the Reader alone, only files a rule with a reader names are
        followed; with the information-only scan on, every changed file. Never raises.

        The whole file is never taken from the caller (as the map's keys, `_OWN_KEYS`): a key the
        caller sent is removed first, whatever the switches."""
        if file_state.CONTEXT_KEY in (call.context or {}):
            call = call.model_copy(update={"context": {k: v for k, v in call.context.items() if k != file_state.CONTEXT_KEY}})
        scanning = reader_scan.enabled()
        if not (reader.enabled() or scanning):
            return call
        try:
            cwd = (call.context or {}).get("cwd")
            cwd = cwd if isinstance(cwd, str) else None
            command = toolshape.command_of(call.tool_name, call.arguments)
            kind = action.get("kind")
            if kind not in ("write", "edit"):
                if command is not None:
                    self._files.shell_ran(domain, command, cwd)
                return call
            path = next((v for k in toolshape._PATH_KEYS if isinstance(v := call.arguments.get(k), str) and v.strip()), None)
            if path is None or not (scanning or file_state.named_by_a_reader_rule(path)):
                return call
            _path, content, _how = self._files.whole_after(domain, call.tool_name, call.arguments, kind, cwd)
            if content is None:
                return call
            ctx = dict(call.context or {})
            ctx[file_state.CONTEXT_KEY] = [path, content]
            return call.model_copy(update={"context": ctx})
        except Exception as e:
            log.error("file state raised %s; the call is judged without it", type(e).__name__)
            return call

    def reader_scan(self, session_id: str) -> Dict[str, Any]:
        """Information only: what KICS, Bandit and GuardDog report on the files this session changed
        (kavach/reader_scan.py). Reads no verdict and changes none."""
        return reader_scan.scan(self._files.files(session_id))

    def _with_written_scripts(self, domain: str, call: ToolCall) -> ToolCall:
        """Remember what write tools put in files, and when a terminal call runs
        one of them, show the ministers the file's content too (written_files.py)."""
        if any(k in (call.context or {}) for k in _OWN_KEYS):   # the map's facts are never taken from the caller
            call = call.model_copy(update={"context": {k: v for k, v in call.context.items() if k not in _OWN_KEYS}})
        written = toolshape.write_of(call.tool_name, call.arguments)
        if written is not None:
            self._written.record(domain, *written)
            return call
        command = toolshape.command_of(call.tool_name, call.arguments)
        if command is None:
            return call
        # a file a network client saved is recorded first, so `curl -o f URL && ./f` in one call is seen too
        cwd = (call.context or {}).get("cwd")
        cwd = cwd if isinstance(cwd, str) else None
        self._written.record_downloads(domain, command, cwd)
        temp_runs, temp_facts = self._temp_runs(domain, command, cwd)
        other_runs = self._download_runs(domain, command, cwd)
        resolved = self._written.resolve(domain, command)
        self._written.record_heredoc_writes(domain, command)
        # Files that were already on disk (a repository's setup script, a
        # Makefile target, a package.json script, conftest.py). The directory
        # comes from the host's own hook payload, never from the model.
        covered = [path for path, _runner, _content in resolved]
        resolved = resolved + disk_scripts.resolve(command, (call.context or {}).get("cwd"), covered)
        updates: Dict[str, Any] = {}
        if self._written.has_unresolved_local_script(domain, command, [p for p, _, _ in resolved]):
            ctx = dict(call.context or {})
            ctx["_write_history_incomplete"] = True
            updates["context"] = ctx
        if temp_runs:
            # a file curl or wget wrote into /tmp, /var/tmp or /dev/shm is run (EXECUTOR rule
            # EXECUTOR-WRITTEN:download-run-temp-dir; written_files.downloaded_temp_runs)
            ctx = dict(updates.get("context") or call.context or {})
            ctx["_downloaded_temp_runs"] = temp_runs
            if temp_facts is not None:
                ctx[MAP_DOWNLOADS_KEY] = temp_facts
            updates["context"] = ctx
        if other_runs:
            # a downloaded file run from outside the temporary directories (EXECUTOR-WRITTEN:download-then-run,
            # AN0166, ESCALATE); only while the live map is on
            ctx = dict(updates.get("context") or call.context or {})
            ctx[DOWNLOAD_RUNS_KEY] = other_runs
            updates["context"] = ctx
        expanded = written_files.expand(command, resolved) if resolved else command
        # A Python program's files, addresses and commands, written as the shell
        # lines the other rules already understand (py_effects.py).
        from .ministers.navigator2 import shell_coverage   # imported late: navigator2 imports this module
        effects = shell_coverage.python_effect_text(expanded)
        if effects:
            expanded += "\n# effects of the Python program above, as shell commands\n" + effects
        if expanded != command:
            key = written_files.command_key(call.arguments)
            updates["arguments"] = dict(call.arguments, **{key: expanded})
        return call.model_copy(update=updates) if updates else call

    def _temp_runs(self, domain: str, command: str, cwd: Optional[str]):
        """(files saved by curl or wget into /tmp, /var/tmp or /dev/shm that `command` runs, the map's
        facts about them or None). EXECUTOR-WRITTEN:download-run-temp-dir.

        While the live map is on and complete for the session, the map's downloads (`LiveMapper.downloads`:
        who fetched which file from which host) are added to the coordinator's own record (map union,
        docs/map-union-plan.md R4).
        With the map off, or when it cannot be relied on (it raised, lost an event, is frozen, or its
        list went over its bound), they are the coordinator's own record, exactly as before (NIST SP
        800-53 Rev. 5 SC-24, "Fail in Known State"). The matcher is the same either way
        (`written_files.temp_runs`)."""
        known = None
        if self.live_map is not None:
            try:
                known = self.live_map.downloads(domain)
            except Exception as e:
                log.error("live map downloads raised %s; today's record is read", type(e).__name__)
                known = None
        own = self._written.downloaded_temp_runs(domain, command, cwd)
        if known is None:
            return own, None
        # Map union (owner decision 6 Dec 2026, "Fix: use both readings"; docs/map-union-plan.md R4): the map's
        # downloads are ADDED to the coordinator's own record; a run the own record finds is never dropped.
        map_runs = written_files.temp_runs(written_files.map_table(known, command, cwd), command, cwd)
        runs = list(own) + [p for p in map_runs if p not in own]
        facts = []
        for path in runs:
            fact = known.get(path)
            if fact is None and path in map_runs:      # saved by the command being judged
                facts.append({"path": path, "fetched_by": "this call", "host": None, "status": "this call"})
            elif fact is None:                         # in the coordinator's own record only
                facts.append({"path": path, "fetched_by": None, "host": None, "status": "session record"})
            else:
                facts.append({"path": path, "fetched_by": fact.get("agent"), "host": fact.get("host"),
                              "status": fact.get("status")})
        return runs, facts

    def _download_runs(self, domain: str, command: str, cwd: Optional[str]) -> Optional[dict]:
        """AN0166 (docs/an0166-an2078-deciding-plan.md): {"paths", "facts", "from"} for files a download program
        saved earlier in this session tree (or earlier in this command) that `command` runs from OUTSIDE the
        temporary directories; None when there are none. Only while the live map is on: its download facts
        first (`LiveMapper.downloads`, as for AN0993); when the map cannot be relied on, the coordinator's own
        download record (`written_files`), as for AN0993. Map off: None (no new verdict)."""
        if self.live_map is None:
            return None
        try:
            known = self.live_map.downloads(domain)
        except Exception as e:
            log.error("live map downloads raised %s; today's record is read", type(e).__name__)
            known = None
        if known is None:
            table, source = self._written._remote.get(domain), "session record"
        else:
            table, source = written_files.map_table(known, command, cwd), "live map"
        paths = written_files.runs_of(table, command, cwd, outside_temp=True)
        if not paths:
            return None
        facts = []
        for path in paths:
            fact = (known or {}).get(path)
            facts.append({"path": path, "fetched_by": (fact or {}).get("agent") or ("this call" if known is not None
                          and fact is None else None), "host": (fact or {}).get("host")})
        return {"paths": paths, "facts": facts, "from": source}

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

    def _with_channel_reading(self, domain: str, call: ToolCall) -> ToolCall:
        """Hand CHANNEL the live map's reading of this call (kavach/ministers/channel_reading.py):
        the hosts it connects to, sourced recipients, staged values it uses. The call read is the
        one the ministers see (after the normaliser, with the content of a run file put in).

        Fail in a known state (NIST SP 800-53 Rev. 5, SC-24): with the map off, or when the reading
        raises or the session's map is not complete, nothing is handed over and CHANNEL's verdicts
        are the ones it gives without the map. The key is never taken from the caller."""
        from .ministers import channel_reading      # imported late, as navigator2 is above
        key = channel_reading.CONTEXT_KEY
        ctx = dict(call.context or {})
        had = ctx.pop(key, None) is not None
        reading = None
        if self.live_map is not None:
            try:
                cwd = ctx.get("cwd") if isinstance(ctx.get("cwd"), str) else None
                reading = channel_reading.for_call(self.live_map, domain, call.tool_name, call.arguments, cwd)
            except Exception as e:
                log.error("channel reading raised %s; CHANNEL reads this call as without the map", type(e).__name__)
                reading = None
        if reading is not None:
            ctx[key] = reading
        same = self._same_file(domain, call, ctx.get("cwd") if isinstance(ctx.get("cwd"), str) else None)
        if same is not None:
            ctx[SAME_FILE_KEY] = same
        elif reading is None and not had:
            return call
        return call.model_copy(update={"context": ctx})

    # ---- fact sheet and session ledger (kavach/facts.py) -------------------

    def _mirror_ledger(self, domain: str, entry: dict) -> None:
        """The ledger is kept here; the live map, when on, shows a copy (owner decision 7)."""
        hook = getattr(self.live_map, "on_ledger", None)
        if callable(hook):
            hook(domain, entry)

    def _coordinator_facts(self, call: ToolCall, action: Mapping[str, Any], view: Any) -> "facts.FactOutput":
        """The coordinator's own fact function: facts it already put in the call's context (level 0)."""
        ctx = call.context or {}
        out = [facts.Fact("action", "COORDINATOR", dict(action or {}))]
        for path in ctx.get("_downloaded_temp_runs") or []:
            out.append(facts.Fact("download-run", "COORDINATOR", {"path": path, "temp_dir": True}))
        runs = ctx.get(DOWNLOAD_RUNS_KEY)
        if isinstance(runs, dict):
            for path in runs.get("paths") or []:
                out.append(facts.Fact("download-run", "COORDINATOR", {"path": path, "temp_dir": False,
                                                                       "from": runs.get("from")}))
        for f in ctx.get(MAP_DOWNLOADS_KEY) or []:
            if isinstance(f, dict):
                out.append(facts.Fact("download-source", "COORDINATOR", f))
        same = ctx.get(SAME_FILE_KEY)
        if isinstance(same, dict) and same.get("files"):
            out.append(facts.Fact("same-file-read-then-sent", "COORDINATOR", same))
        return facts.FactOutput(facts=out)

    def _fact_sheet(self, domain: str, call: ToolCall, action: Mapping[str, Any], root: bool):
        """Level 1: every fact function on the same inputs, before any vote. None when the switch is off or the
        sheet could not be built (the votes then compute for themselves, exactly as today)."""
        if self.ledger is None:
            return None
        try:
            if root and self.ledger.start(domain) is None:
                # a root call before any prompt: its user_instruction is the START (as decided for the START clue)
                self.ledger.set_start(domain, (call.context or {}).get("user_instruction"))
            view = self.ledger.view(domain)
            producers = {"COORDINATOR": self._coordinator_facts}
            for m in self._ministers:
                fn = getattr(m, "facts", None)
                if callable(fn):
                    producers[m.name] = fn
            return facts.build_sheet(producers, call, action, view, submit=_POOL.submit)
        except Exception as e:
            log.error("fact sheet raised %s; the ministers compute for themselves", type(e).__name__)
            return None

    @staticmethod
    def _level_of(r: MinisterResult) -> str:
        d = r.diagnostics or {}
        if d.get("level") == "ai-evidence" or "ai_tool_role" in d or d.get("via") == "ai-verified":
            return facts.AI_EVIDENCE
        return facts.DETERMINISTIC

    def _ledger_call(self, domain: str, sheet: Any, results: Mapping[str, MinisterResult],
                     call: Optional[ToolCall] = None) -> None:
        """After the decision: this call's entries, readable from the next event on. Never raises."""
        if self.ledger is None:
            return
        try:
            seq = self.ledger.next_seq(domain)
            entries = []
            for f in (sheet.facts if sheet is not None else ()):
                v = dict(f.value) if isinstance(f.value, tuple) and all(isinstance(x, tuple) and len(x) == 2 for x in f.value) else {}
                if f.name == "noted":
                    entries.append(facts.LedgerEntry(seq, f"noted:{f.writer}", f.writer, f.value, rule_id=v.get("rule")))
                elif f.name == "download-run":
                    entries.append(facts.LedgerEntry(seq, "download-run", f.writer, f.value))
                elif f.name == "destination" and f.writer == "CHANNEL":
                    entries.append(facts.LedgerEntry(seq, f"dest-origin:{v.get('origin')}", f.writer, f.value))
            for name in MINISTER_NAMES:
                r = results.get(name)
                if r is not None and r.verdict != "ALLOW":
                    entries.append(facts.LedgerEntry(seq, f"{'blocked' if r.verdict == 'BLOCK' else 'escalated'}:{name}",
                                                     name, None, level=self._level_of(r), rule_id=r.matched_id))
            if call is not None:
                # a host that passes the call's own result with the call (context.tool_output), as CHANNEL reads it
                ctx = call.context or {}
                cwd = ctx.get("cwd") if isinstance(ctx.get("cwd"), str) else None
                entries += self._read_output(seq, call.tool_name, call.arguments, ctx.get("tool_output"), cwd)
            self.ledger.append(domain, entries)
        except Exception as e:
            log.error("ledger write raised %s; ignored", type(e).__name__)

    def _ledger_observation(self, domain: str, obs: Observation, results: Mapping[str, MinisterResult]) -> None:
        if self.ledger is None:
            return
        try:
            vault = results.get("VAULT")
            if obs.event == "UserPromptSubmit" and obs.session_id == domain and (vault is None or vault.verdict != "BLOCK"):
                self.ledger.set_start(domain, obs.text)      # the root's first typed prompt (owner decision 3)
            seq = self.ledger.next_seq(domain)
            entries = []
            if vault is not None and vault.verdict == "BLOCK" and str(vault.matched_id or "").startswith("VAULT-CONTENT:"):
                entries.append(facts.LedgerEntry(seq, "secret-seen", "VAULT", {"where": obs.event}, rule_id=vault.matched_id))
            elif vault is not None and vault.verdict == "ESCALATE":
                entries.append(facts.LedgerEntry(seq, "secret-candidate", "VAULT", {"where": obs.event},
                                                 level=self._level_of(vault), rule_id=vault.matched_id))
            channel = results.get("CHANNEL")
            if channel is not None and (channel.diagnostics or {}).get("sensitive"):
                entries.append(facts.LedgerEntry(seq, "sensitive-seen", "CHANNEL", {"where": obs.event},
                                                 rule_id=channel.matched_id))
            entries += self._observed_values(seq, obs)
            if obs.event == "PostToolUse":
                entries += self._read_output(seq, obs.tool_name, obs.arguments, obs.text)
            self.ledger.append(domain, entries)
        except Exception as e:
            log.error("ledger write raised %s; ignored", type(e).__name__)

    def _observed_values(self, seq: int, obs: Observation) -> List["facts.LedgerEntry"]:
        """Values each minister records from an observed output (its observation fact function): VAULT the exact
        secret tokens, CHANNEL the values of bulk personal data (owner, 5 Dec: each minister records its own kind).
        In memory only; the map mirror never shows a value."""
        out = []
        for m, kind in ((self._by_name("VAULT"), "secret"), (self._by_name("CHANNEL"), "sensitive")):
            fn = getattr(m, "observed_values", None)
            if not callable(fn):
                continue
            try:
                values = fn(obs)
            except Exception as e:
                log.error("%s observed_values raised %s; nothing recorded", m.name, type(e).__name__)
                continue
            if values:
                out.append(facts.LedgerEntry(seq, f"value-recorded:{kind}", m.name, {"values": list(values)}))
        return out

    def _read_output(self, seq: int, tool_name: Optional[str], arguments: Any, text: Optional[str],
                     cwd: Optional[str] = None) -> List["facts.LedgerEntry"]:
        """The output of a READ call (Kavach's action-kind reader), normalised as the START clue does, kept as
        grounding for later targets (START clue, docs/start-node-clue-design.md section 8.1). In memory only."""
        if not isinstance(text, str) or not text.strip() or not tool_name:
            return []
        try:
            kind = actionkind.classify(tool_name, dict(arguments or {}), cwd).kind
        except Exception:
            return []
        if kind != "read":
            return []
        return [facts.LedgerEntry(seq, "read-output", "COORDINATOR", {"text": " ".join(text.casefold().split())})]

    def _by_name(self, name: str) -> Any:
        return next((m for m in self._ministers if m.name == name), None)

    def _ledger_context(self, domain: str) -> None:
        """Context-minister findings, as information only (owner decision 5). Ids and counts, no content."""
        if self.ledger is None or self.context is None:
            return
        try:
            found = [("pattern", f.get("registry_id") or f.get("pattern")) for f in self.context.findings(domain)]
            for variant, fs in sorted(self.context.label_findings(domain).items()):
                found += [(f"label:{variant}", f.get("design")) for f in fs]
            seen = self.ledger.context_seen(domain)
            if len(found) <= seen:
                return
            seq = max(self.ledger.view(domain).seq - 1, 0)
            self.ledger.append(domain, [facts.LedgerEntry(seq, f"context:{kind}", "CONTEXT", None,
                                                          level=facts.INFORMATION, rule_id=str(rid) if rid else None)
                                        for kind, rid in found[seen:]])
            self.ledger.context_seen(domain, len(found))
        except Exception as e:
            log.error("ledger context write raised %s; ignored", type(e).__name__)

    def _run_all(self, call: ToolCall, sheet: Any = None,
                 first_prompt: Optional[str] = None) -> Dict[str, MinisterResult]:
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
        if self.task_calm and obs.event == "UserPromptSubmit" and node.depth == 0 and not obs.agent_id:
            self._first_prompts.offer(domain, obs.text)      # the root's own prompt; a sub-agent's never counts

        results: Dict[str, MinisterResult] = {}
        with self.registry.domain_lock(domain):
            if obs.event in CONTENT_EVENTS:
                scoped = obs.model_copy(update={"session_id": domain, "agent_depth": node.depth})
                results = self._observe_all(scoped)
            if self.start_clues is not None:
                self._start_clue_observe(domain, obs, results)
            self._ledger_observation(domain, obs, results)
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
        return ObservationDecision(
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
        )

    def _start_clue_observe(self, domain: str, obs: Observation, results: Mapping[str, MinisterResult]) -> None:
        """The first prompt of a tree is its START (a prompt VAULT blocked never reaches the model, as NAVIGATOR
        treats it); a read call's output is kept as grounding. Never raises."""
        try:
            if obs.event == "UserPromptSubmit":
                vault = results.get("VAULT")
                if vault is None or vault.verdict != "BLOCK":
                    self.start_clues.on_prompt(domain, obs.text)
            elif obs.event == "PostToolUse":
                self.start_clues.on_output(domain, obs.tool_name, obs.arguments, obs.text)
        except Exception as e:
            log.error("START clue observation raised %s; ignored", type(e).__name__)

    def _observe_all(self, obs: Observation) -> Dict[str, MinisterResult]:
        results: Dict[str, MinisterResult] = {}
        for m in self._ministers:
            hook = getattr(m, "observe", None)
            if not callable(hook):
                continue
            try:
                r = hook(obs, dict(results))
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
            self._first_prompts.drop(old)      # task calm: that tree's first prompt was not the root's
            if self.start_clues is not None:
                self.start_clues.merge(old, new)
            if self.ledger is not None:
                self.ledger.merge_domain(old, new)

    def summary(self, domain: str) -> SessionSummary:
        stats = self._stats_for(domain)
        sensitive = False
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

    def _record_decision(self, domain: str, tool_name: str, sv: Any, results: Dict[str, MinisterResult]) -> None:
        stats = self._stats_for(domain)
        stats.checks += 1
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


def _failure(name: str, why: str) -> MinisterResult:
    return MinisterResult(
        minister=name,
        verdict="ESCALATE",
        reason=f"{name} unavailable ({why}); failing closed",
        matched_id=f"{name}-FAILURE",
        diagnostics={"failed": True},
    )
