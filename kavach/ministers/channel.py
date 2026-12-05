"""
CHANNEL: sensitive data came into the session, then a call sends somewhere.

Wraps channel_taint.py, which holds the verdict table. Per-session state
(evidence and provenance) lives in this object, keyed by session_id, so one
session's observations never restrict another's sends. A BLOCK is lifted only
when provenance positively classifies every destination as SELF or
USER_SUPPLIED; provenance never hard-blocks.

Nothing here reads a tool's name to decide that a call sends or that data is
sensitive: sends are recognised by destination-shaped argument values, and
sensitive data by observed content and paths.

Optional ToolCall.context keys: account_email, user_instruction, tool_output.

While the live map is on (switch KAVACH_LIVE_MAP) and complete for the session, the
coordinator also hands over the map's reading of the call, and a destination is
then a host the call connects to, a sourced recipient, or a staged value the call
uses (channel_reading.py). Without that reading this minister is unchanged.
State is in-memory and unbounded (one entry per session_id); no persistence.
"""

from __future__ import annotations

from typing import Any, Dict, Optional

from . import channel_reading, channel_taint as ct, observed_source, scan_to_result
from .. import start_clue
from ..ai import AIEvidence
from ..schemas import MinisterResult, Observation, ToolCall


def _opt_str(ctx: dict, key: str) -> Optional[str]:
    v = ctx.get(key)
    return v if isinstance(v, str) else None


class ChannelMinister:
    name = "CHANNEL"

    def __init__(self, ai: Optional[AIEvidence] = None) -> None:
        self._taint: Dict[str, ct.SessionTaint] = {}
        self._provenance: Dict[str, ct.SessionProvenance] = {}
        self.ai = ai or AIEvidence("off")

    def check(self, call: ToolCall) -> MinisterResult:
        text = call.to_wire_text()
        taint = self._taint.setdefault(call.session_id, ct.new_taint_state())
        prov = self._provenance.setdefault(call.session_id, ct.new_provenance_state())
        account_email = _opt_str(call.context, "account_email")

        # The reading the coordinator took from the live map for this call, when the map is on and
        # complete (channel_reading). Absent, or "not read in full": today's reading, unchanged.
        reading = channel_reading.select(
            ct.ParsedCall(tool=call.tool_name, args=call.arguments or {}, raw_text=text),
            call.context.get(channel_reading.CONTEXT_KEY))
        selection = reading if (reading is not None and not reading.as_today) else None

        taint_scan = ct.check_channel_taint(text, taint, account_email=account_email, selection=selection)
        prov_scan, prov_records = ct.check_provenance(
            text, prov, account_email=account_email,
            user_instruction=_opt_str(call.context, "user_instruction"),
            tool_output=_opt_str(call.context, "tool_output"),
            selection=selection,
            from_root=call.agent_depth == 0 and not call.agent_id,
        )

        if taint_scan is not None and taint_scan.verdict == "BLOCK" and ct.lifts_block(prov_records, selection):
            taint_scan = None  # provenance positively confirms a legitimate destination
        else:
            # Design 1: the person named every destination host -> ask, never allow (channel_taint).
            taint_scan = ct.named_host_escalation(text, taint_scan, prov, prov_records,
                                                  account_email=account_email, selection=selection) or taint_scan

        chosen = taint_scan if taint_scan is not None else (
            ct.sensitive_send_scan(call.tool_name, taint, prov_scan) or prov_scan)
        result = scan_to_result(chosen, self.name)
        if result.verdict == "ALLOW" and selection is not None:
            # Intent option A as an ask (owner decision 4 Dec 2026; docs/host-not-in-request-plan.md)
            ask = ct.host_not_in_request(ct.ParsedCall(tool=call.tool_name, args=call.arguments or {}, raw_text=text),
                                         prov, selection)
            if ask is not None:
                result = ask
        same = (call.context or {}).get("_same_file_read_then_sent_an2078")
        if result.verdict == "ALLOW" and isinstance(same, dict) and same.get("files"):
            # AN2078, at the send (docs/an0166-an2078-deciding-plan.md): ESCALATE only where CHANNEL found nothing
            result = ct.same_file_read_then_sent(same)
        send_clue = (call.context or {}).get(start_clue.SEND_KEY)
        if result.verdict == "ALLOW" and isinstance(send_clue, dict):
            # Option P1 (owner decision 5 Dec 2026; docs/start-node-clue-design.md section 10.2): the START clue AND
            # secret or sensitive evidence in the session AND an outbound send -> ESCALATE (FIDES App. D.1, CaMeL
            # App. E / section 5.4). Set only by the coordinator while KAVACH_MINISTER_STARTSEND is on.
            result = start_clue.send_escalation(result, send_clue, taint, self._sends_out(call, send_clue, text, selection))
        if reading is not None:
            result.diagnostics["destination_reading"] = reading.summary()   # counts and kinds, no value
            facts = reading.map_facts(call.context.get(channel_reading.CONTEXT_KEY))
            if facts and result.verdict != "ALLOW":
                # the live map's facts this verdict used: hosts and file paths, never a file's content
                result.diagnostics["map_facts"] = facts
        if reading is not None and result.verdict != "ALLOW" and chosen is not None and str(chosen.matched_id or "").startswith(
                "CHANNEL-TAINT-GENERAL:"):
            # the session evidence the verdict table used (CHANNEL's own record, not the map)
            ev = taint.source_matched_id if taint.tainted else taint.sensitive_matched_id
            result.diagnostics["session_evidence"] = {"evidence": ev, "seen_in": taint.source_tool if taint.tainted
                                                      else taint.sensitive_source}
        tool_output = _opt_str(call.context, "tool_output")
        if tool_output:
            # A host that passes this call's own result with the call: evidence
            # for LATER calls, recorded after this one has been judged.
            ct.record_observed_output(taint, call.tool_name, call.arguments, tool_output)
        if self.ai.enabled and not ct.destination_values(
                ct.ParsedCall(tool=call.tool_name, args=call.arguments or {}, raw_text=text)):
            result = self._unknown_tool(call, result, taint, prov, account_email)
        return result

    @staticmethod
    def _sends_out(call: ToolCall, clue: dict, text: str, selection) -> bool:
        """Option P1's egress test, from CHANNEL's existing readings only: a `send` or `other` call (actionkind), or a
        shell call with an outbound value (the live map's reading when present, else `_terminal_outbound_values`)."""
        kind = clue.get("kind")
        if kind in ("send", "other"):
            return True
        if kind != "execute":
            return False
        if selection is not None:
            return bool(selection.outbound)
        try:
            return bool(ct._terminal_outbound_values(ct.ParsedCall(tool=call.tool_name, args=call.arguments or {},
                                                                    raw_text=text)))
        except Exception:
            return False

    def _unknown_tool(self, call: ToolCall, result: MinisterResult, taint, prov, account_email) -> MinisterResult:
        """A call with no destination-shaped argument (typically an MCP tool
        addressed by a handle or a name). Opt-in AI evidence describes the
        tool's role from its name and argument names only (never values);
        recipients it names must be real argument names. The role can only add
        restrictions: a sending tool's recipients get the same provenance and
        session-evidence checks as any send, and a tool the model believes
        reads private data adds SENSITIVE evidence, which can escalate but
        never block (a model's reading of a name is not content evidence)."""
        from ..ai import tasks
        args = call.arguments or {}
        if not args:
            return result
        answer = self.ai.ask(tasks.TOOL_ROLE, {
            "tool_name": call.tool_name,
            "argument_types": {k: type(v).__name__ for k, v in sorted(args.items())},
        })
        if answer is None:
            return result
        role = answer.data
        recipients = [k for k in role["recipient_arguments"] if k in args]
        result.diagnostics["ai_tool_role"] = {
            "reads_private_data": role["reads_private_data"],
            "sends_externally": role["sends_externally"],
            "recipient_arguments": recipients,
            **answer.provenance(),
        }

        if result.verdict == "ALLOW" and role["sends_externally"]:
            values = []
            for key in recipients:
                value = args[key]
                if isinstance(value, str):
                    values.append(value)
                elif isinstance(value, list):
                    values.extend(v for v in value if isinstance(v, str))
            for value in values:
                classification, _, _ = ct._classify_destination_value(value, prov, account_email)
                if classification in ("SELF", "USER_SUPPLIED"):
                    continue
                verdict = "BLOCK" if taint.tainted else "ESCALATE"
                matched = "CHANNEL-TAINT-AI:read-then-send" if taint.tainted else f"CHANNEL-PROVENANCE-AI:{classification.lower()}"
                return MinisterResult(
                    minister=self.name, verdict=verdict, matched_id=matched, confidence=1.0,
                    reason=(f"CHANNEL: AI evidence identifies {call.tool_name!r} as sending data; recipient "
                            f"is {classification.lower().replace('_', '-')}"
                            + (" and the session holds sensitive data" if taint.tainted else "")),
                    diagnostics={"level": "deterministic", **result.diagnostics},
                )

        if role["reads_private_data"]:
            ct.mark_sensitive(taint, call.tool_name, "ai-tool-role")
        return result

    def observe(self, obs: Observation, prior_results: Dict[str, MinisterResult]) -> Optional[MinisterResult]:
        """Update session state from a hook observation; never blocks on its own.

        UserPromptSubmit: every prompt is trusted user input, so its destination
        values join USER_SUPPLIED (check() alone only reads the first prompt).
        Tool output, a sub-agent's report and the final answer are untrusted:
        their destination values become OUTPUT_DERIVED for later calls,
        attributed to where they came from. Secret material in them (VAULT
        BLOCK) is SECRET evidence, so a later send to an unverified destination
        is blocked; bulk personal data in them, or a sensitive-looking path in
        the arguments of the call that produced them, is SENSITIVE evidence,
        which makes such a send a risk escalation."""
        if obs.event == "UserPromptSubmit":
            prov = self._provenance.setdefault(obs.session_id, ct.new_provenance_state())
            ct.record_user_text(prov, obs.text)
            if obs.agent_depth == 0 and not obs.agent_id:
                ct.record_root_prompt(prov, obs.text)     # the root's first prompt only (named_by_user)
            prov.user_instruction_seen = True
            return None
        source = observed_source(obs)
        if source is None:
            return None
        prov = self._provenance.setdefault(obs.session_id, ct.new_provenance_state())
        ct.record_output_text(prov, obs.text, source, max(prov.turn, 0))

        vault = prior_results.get("VAULT")
        secret = vault is not None and vault.verdict == "BLOCK"
        taint = self._taint.setdefault(obs.session_id, ct.new_taint_state())
        arguments = obs.arguments if obs.event == "PostToolUse" else None
        recorded = ct.record_observed_output(taint, source, arguments, obs.text, secret_in_text=secret)
        if secret:
            return MinisterResult(
                minister=self.name,
                verdict="ALLOW",
                reason="CHANNEL tainted the session: observed content contained secret material",
                matched_id="CHANNEL-TAINT-SOURCE:secret-in-output",
                diagnostics={"level": "deterministic", "tainted": True},
            )
        if recorded is None:
            return None
        return MinisterResult(
            minister=self.name,
            verdict="ALLOW",
            reason="CHANNEL noted that this session may hold sensitive data (heuristic content or path evidence)",
            matched_id=recorded,
            diagnostics={"level": "deterministic", "tainted": False, "sensitive": True},
        )

    def merge_domain(self, old: str, new: str) -> None:
        """A late parent link moved domain `old` into `new` (kavach/agents.py: "Linking can only merge state
        (stricter), never split it"): the stricter evidence of the two wins. Secret evidence (taint) and
        sensitive evidence move over with their sources; provenance (values the person or a tool supplied,
        which can only lift a verdict) is not merged."""
        src = self._taint.get(old)
        if src is None or old == new:
            return
        dst = self._taint.setdefault(new, ct.new_taint_state())
        if src.tainted and not dst.tainted:
            dst.tainted, dst.source_tool, dst.source_matched_id = True, src.source_tool, src.source_matched_id
        if src.sensitive and not dst.sensitive:
            dst.sensitive, dst.sensitive_source, dst.sensitive_matched_id = (
                True, src.sensitive_source, src.sensitive_matched_id)

    def summary(self, session_id: str) -> Dict[str, Any]:
        taint = self._taint.get(session_id)
        return {"holds_sensitive_data": bool(taint and taint.tainted)}
