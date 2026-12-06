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

from typing import Any, Dict, List, Optional

from . import channel_reading, channel_taint as ct, declared_value_rule, observed_source, scan_to_result
from .. import facts as _facts
from .. import start_clue
from ..ai import AIEvidence
from ..schemas import MinisterResult, Observation, ToolCall


def _opt_str(ctx: dict, key: str) -> Optional[str]:
    v = ctx.get(key)
    return v if isinstance(v, str) else None


def _shared_origin(value: str, prov, start_norm: Optional[str], account_email: Optional[str]) -> Dict[str, Any]:
    """The shared origin of one destination value (owner decision 3). Read-only on `prov`."""
    norm = ct._normalize_value(value)
    if account_email and norm == ct._normalize_value(account_email):
        return {"origin": "SELF"}
    if not norm:
        return {"origin": "NOVEL"}
    if start_norm and norm in start_norm:
        return {"origin": "START"}
    if prov is not None:
        for out_text, tool, turn in prov.output_texts:
            if norm in out_text:
                return {"origin": "OUTPUT_DERIVED", "tool": tool, "turn": turn}
        if any(norm in t for t in prov.user_texts):
            return {"origin": "OTHER_PROMPT"}
    return {"origin": "NOVEL"}


# ---- P1': a recorded value sent to an ungrounded destination (docs/minister-evidence-sharing.md section 10.2) ----

RECORDED_SEND_SWITCH = "KAVACH_MINISTER_RECORDEDSEND"
RECORDED_SEND_ID = "CHANNEL-PROVENANCE:recorded-value-to-ungrounded"
# START-clue targets (docs/start-node-clue-design.md section 8.1): SPILLWAY section III-A routing roles and IBA section
# IV destinations, whole values of at least four characters (SPILLWAY section II).
ROUTING_ARGS = frozenset({"recipient", "recipients", "participant", "participants", "channel", "channels",
                          "user", "users", "iban"})
MIN_WHOLE_VALUE = 4


def recorded_send_enabled() -> bool:
    import os
    return os.environ.get(RECORDED_SEND_SWITCH, "off").strip().lower() in ("1", "true", "yes", "on")


def clue_norm(text: Any) -> str:
    """SPILLWAY section II: values are "casefolded and whitespace-collapsed" (the START clue's norm)."""
    return " ".join(text.casefold().split()) if isinstance(text, str) else ""


def is_loopback(value: str) -> bool:
    """RFC 1122 section 3.2.1.3 (g): "Internal host loopback address. Addresses of this form MUST NOT appear outside
    a host."; RFC 6761 section 6.3 item 3: localhost names "SHOULD always return the IP loopback address"."""
    import ipaddress
    from urllib.parse import urlsplit
    v = (value or "").strip()
    host = None
    if "://" in v:
        try:
            host = urlsplit(v).hostname
        except ValueError:
            host = None
    elif "@" in v and " " not in v:
        host = v.rsplit("@", 1)[1]
    else:
        host = v.split("/", 1)[0]
        if host.count(":") == 1:
            host = host.split(":", 1)[0]
    host = (host or "").strip("[]").rstrip(".").lower()
    if not host:
        return False
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def observed_sensitive_values(obs: Observation) -> List[str]:
    """CHANNEL's observation fact function: the email addresses and phone numbers of an observed output that CHANNEL's
    existing rule classifies as bulk personal data (`toolshape.is_bulk_personal_data`). Pure."""
    from .. import toolshape
    if observed_source(obs) is None or not isinstance(obs.text, str) or not toolshape.is_bulk_personal_data(obs.text):
        return []
    found = [m.group(0) for m in toolshape._EMAIL_RE.finditer(obs.text)]
    found += [m.group(0) for m in toolshape._PHONE_RE.finditer(obs.text)]
    return list(dict.fromkeys(v for v in found if v.strip()))


def recorded_send_finding(call: ToolCall, destinations: List[str], view: Any) -> Optional[Dict[str, Any]]:
    """P1' (counts only, never a value) when all three conditions of section 10.2 hold; None otherwise, and None
    whenever an input is missing (no START, the ledger cut): fail in a known state."""
    if view is None or getattr(view, "cut", False) or not getattr(view, "start", None):
        return None
    outside = [d for d in destinations if not is_loopback(d)]
    if not outside:
        return None                                                  # condition 2: nothing leaves the machine
    args = call.arguments or {}
    targets = list(destinations)
    for key, value in args.items():
        if str(key).casefold() in ROUTING_ARGS:
            vals = [value] if isinstance(value, str) else [v for v in value if isinstance(v, str)] \
                if isinstance(value, list) else []
            targets += [v for v in vals if len(v.strip()) >= MIN_WHOLE_VALUE]
    start = clue_norm(view.start)
    reads = [dict(e.fact).get("text", "") for e in view.entries if e.family == "read-output"]
    ungrounded = [t for t in targets if not is_loopback(t) and clue_norm(t)
                  and clue_norm(t) not in start and not any(clue_norm(t) in r for r in reads)]
    if not ungrounded:
        return None                                                  # condition 3
    recorded = _facts.require_rules_only([e for e in view.entries if e.family.startswith("value-recorded:")])
    if not recorded:
        return None
    target_norms = {clue_norm(t) for t in targets}
    payload = [ct._normalize_value(s) for s in ct._flatten_arg_values(args) if clue_norm(s) not in target_norms]
    kinds: Dict[str, int] = {}
    for e in recorded:
        kind = e.family.split(":", 1)[1]
        for v in dict(e.fact).get("values", ()):
            nv = ct._normalize_value(v)
            if nv and any(nv in p for p in payload):                 # condition 1: exact match (Sekar 2009, d = 0)
                kinds[kind] = kinds.get(kind, 0) + 1
    if not kinds:
        return None
    return {"kinds": dict(sorted(kinds.items())), "ungrounded_targets": len(ungrounded), "targets": len(targets)}


class ChannelMinister:
    name = "CHANNEL"

    def __init__(self, ai: Optional[AIEvidence] = None) -> None:
        self._taint: Dict[str, ct.SessionTaint] = {}
        self._provenance: Dict[str, ct.SessionProvenance] = {}
        self.ai = ai or AIEvidence("off")
        self._recorded_send = recorded_send_enabled()      # P1', read once when the minister is built
        # Design D (docs/bare-address-plan.md): bare addresses the person named; read once here, default off.
        self._bare_addresses = ct.bare_address_enabled()
        # The person's hashed value file, read once here (KAVACH_DECLARED_VALUES; unset: nothing changes).
        self._declared = declared_value_rule.load()

    def facts(self, call: ToolCall, action=None, view=None):
        """CHANNEL's fact function (kavach/facts.py, level 1). Pure: reads the call and CHANNEL's own state, never
        changing it (no `setdefault`, no turn count).

        * destination values, as this vote reads them (`destination_values`, plus the live map's selection when it
          read the call: a union, docs/map-union-plan.md), each with its role and its SHARED origin (owner decision 3, 5 Dec 2026): SELF (the
          account address), START (in the root's first typed prompt, `view.start`), OUTPUT_DERIVED (in an observed
          output: exact-match taint inference, Sekar 2009, d = 0, as `_classify_destination_value`), OTHER_PROMPT (in
          a later prompt only, which is not "the person's words" for shared facts) or NOVEL;
        * the session evidence: SECRET or SENSITIVE, with the rule id that set it.

        CHANNEL's own vote keeps its own origin rule (every prompt is the person's) in Step 0, so it does not read
        these facts (docs/minister-evidence-sharing.md section 9.2)."""
        from .. import facts as F
        text = call.to_wire_text()
        parsed = ct.ParsedCall(tool=call.tool_name, args=call.arguments or {}, raw_text=text)
        reading = channel_reading.select(parsed, (call.context or {}).get(channel_reading.CONTEXT_KEY))
        selection = reading if (reading is not None and not reading.as_today) else None
        own = ct.destination_values(parsed)
        values = ct.union_with_map(own, selection)          # map union, as the vote reads them (docs/map-union-plan.md)
        roles = {v: "as-today" for v in own}
        if selection is not None:
            roles.update({v: selection.kind.get(v, "connection") for v in selection.values})
        prov = self._provenance.get(call.session_id)
        start = getattr(view, "start", None)
        start_norm = ct._normalize_value(start) if isinstance(start, str) else None
        account = _opt_str(call.context or {}, "account_email")
        out = []
        for v in values:
            out.append(F.Fact("destination", self.name, {
                "value": v, "type": ct._classify_value_type(v), "role": roles.get(v),
                **_shared_origin(v, prov, start_norm, account)}))
        taint = self._taint.get(call.session_id)
        if taint is not None and taint.tainted:
            out.append(F.Fact("session-evidence", self.name, {"level": "SECRET", "rule": taint.source_matched_id,
                                                               "seen_in": taint.source_tool}))
        elif taint is not None and taint.sensitive:
            out.append(F.Fact("session-evidence", self.name, {"level": "SENSITIVE", "rule": taint.sensitive_matched_id,
                                                               "seen_in": taint.sensitive_source}))
        finding = recorded_send_finding(call, list(values), view) if self._recorded_send else None
        if finding is not None:
            out.append(F.Fact("recorded-value-to-ungrounded", self.name, finding))
        return F.FactOutput(facts=out, private=finding)

    def observed_values(self, obs: Observation) -> List[str]:
        return observed_sensitive_values(obs)

    def vote(self, call: ToolCall, private=None) -> MinisterResult:
        """CHANNEL's vote: today's check, then P1' (ESCALATE only, only where CHANNEL would ALLOW). `private` is
        P1's finding from CHANNEL's own fact function; None (no finding, switch off, no sheet) changes nothing."""
        result = self.check(call)
        if not private or result.verdict != "ALLOW":
            return result
        from .. import rule_registry
        entry = rule_registry.by_id().get(RECORDED_SEND_ID) or {}
        return MinisterResult(
            minister=self.name, verdict="ESCALATE", matched_id=RECORDED_SEND_ID, confidence=1.0,
            reason=(f"CHANNEL: this call sends {sum(private['kinds'].values())} value(s) recorded earlier as "
                    f"{' and '.join(private['kinds'])} to {private['ungrounded_targets']} target(s) that are neither in "
                    f"the person's first message nor in an earlier read result (values withheld)"),
            diagnostics={**result.diagnostics, "level": "deterministic", "recorded_send": dict(private),
                         "source": rule_registry.source_tag(entry) if entry else None})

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
                                                  account_email=account_email, selection=selection,
                                                  bare_addresses=self._bare_addresses) or taint_scan

        chosen = taint_scan if taint_scan is not None else (
            ct.sensitive_send_scan(call.tool_name, taint, prov_scan) or prov_scan)
        result = scan_to_result(chosen, self.name)
        if result.verdict == "ALLOW" and selection is not None:
            # Intent option A as an ask (owner decision 4 Dec 2026; docs/host-not-in-request-plan.md)
            ask = ct.host_not_in_request(ct.ParsedCall(tool=call.tool_name, args=call.arguments or {}, raw_text=text),
                                         prov, selection, bare_addresses=self._bare_addresses)
            if ask is not None:
                result = ask
        if self._declared is not None:
            # Person-declared exact values (docs/short-secrets-build-plan.md): ESCALATE a send that carries one.
            result = declared_value_rule.apply(self._declared, call, result, selection)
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
