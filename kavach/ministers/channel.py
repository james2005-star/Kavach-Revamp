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

from . import channel_dest, channel_reading, channel_send, channel_taint as ct, declared_value_rule, observed_source, scan_to_result, sigma_vote
from .host_syntax import is_loopback_host
from .. import facts as _facts
from .. import start_clue
from ..ai import AIEvidence
from ..schemas import MinisterResult, Observation, ToolCall


def _opt_str(ctx: dict, key: str) -> Optional[str]:
    v = ctx.get(key)
    return v if isinstance(v, str) else None


def _shared_origin(d: "channel_dest.Dest", fm, account_email: Optional[str]) -> Dict[str, Any]:
    """The shared origin of one destination (X2, docs/new-channel-plan.md): SELF (the account address), START (given
    whole in the root's first typed message), START-HOST (only its host named there) or NOT-GIVEN. Whole values,
    exact; no substring test. Read-only."""
    if d.kind == "email" and account_email and channel_dest.email_key(d.value) == channel_dest.email_key(account_email):
        return {"origin": "SELF"}
    if channel_dest.given_whole(d, fm):
        return {"origin": "START"}
    if d.kind != "email" and channel_dest.host_named(d.host, fm):
        return {"origin": "START-HOST"}
    return {"origin": "NOT-GIVEN"}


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
    """X6: the one loopback test (kavach/ministers/host_syntax.is_loopback_host: RFC 1122 section 3.2.1.3 (g), RFC 6761
    section 6.3 including `*.localhost`), applied to the host of a URL, of `user@host`, or of a bare `host[:port]`."""
    from urllib.parse import urlsplit
    v = (value or "").strip()
    if "://" in v:
        try:
            host = urlsplit(v).hostname
        except ValueError:
            host = None
    elif "@" in v and " " not in v:
        host = v.rsplit("@", 1)[1].split(":", 1)[0]
    else:
        host = channel_dest.bare_host_form(v.split("/", 1)[0]) or v.split("/", 1)[0]
    return is_loopback_host(host)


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
        # The person's hashed value file, read once here (KAVACH_DECLARED_VALUES; unset: nothing changes).
        self._declared = declared_value_rule.load()

    def first_message(self, session_id: str) -> Optional[str]:
        """X1: the one first-message store (the root's first typed prompt that VAULT did not block), for readers
        outside CHANNEL (coordinator ledger, task calm, START clue: hand-back)."""
        prov = self._provenance.get(session_id)
        return prov.first_message if prov is not None else None

    def _destinations(self, call: ToolCall) -> "channel_dest.CallDestinations":
        ctx = call.context or {}
        cwd = ctx.get("cwd") if isinstance(ctx.get("cwd"), str) else None
        return channel_dest.read(call.tool_name, call.arguments or {}, cwd, ctx.get(channel_reading.CONTEXT_KEY))

    def facts(self, call: ToolCall, action=None, view=None):
        """CHANNEL's fact function (kavach/facts.py, level 1). Pure: reads the call and CHANNEL's own state.

        * each destination of the call, read by the new readers (channel_dest.read: X3, X5, the map only adds), with
          its kind, reader and its SHARED origin by whole values (X2): SELF, START, START-HOST, NOT-GIVEN;
        * the session evidence: SECRET or SENSITIVE, with the rule id that set it;
        * private, for CHANNEL's own vote: P1' (recorded-send) and, for KAVACH_TAINT_SCOPE=value, whether a secret
          value the ledger holds (VAULT `value-recorded:secret`) is in this call (None: no such value recorded)."""
        from .. import facts as F
        cd = self._destinations(call)
        prov = self._provenance.get(call.session_id)
        fm = channel_dest.read_first_message(prov.first_message if prov is not None else None)
        account = _opt_str(call.context or {}, "account_email")
        out = []
        for d in cd.dests:
            out.append(F.Fact("destination", self.name, {
                "value": d.value, "type": d.kind, "role": "outbound" if d.outbound else "inbound", "reader": d.reader,
                **_shared_origin(d, fm, account)}))
        if cd.unread:
            out.append(F.Fact("destination-unread", self.name, {"reasons": sorted(set(cd.unread))}))
        taint = self._taint.get(call.session_id)
        if taint is not None and taint.tainted:
            out.append(F.Fact("session-evidence", self.name, {"level": "SECRET", "rule": taint.source_matched_id,
                                                               "seen_in": taint.source_tool}))
        elif taint is not None and taint.sensitive:
            out.append(F.Fact("session-evidence", self.name, {"level": "SENSITIVE", "rule": taint.sensitive_matched_id,
                                                               "seen_in": taint.sensitive_source}))
        finding = recorded_send_finding(call, [d.value for d in cd.dests], view) if self._recorded_send else None
        if finding is not None:
            out.append(F.Fact("recorded-value-to-ungrounded", self.name, finding))
        secret_in_call = None
        if view is not None and not getattr(view, "cut", False):
            entries = _facts.require_rules_only([e for e in view.entries if e.family == "value-recorded:secret"])
            values = [v for e in entries for v in dict(e.fact).get("values", ())]
            if values:
                secret_in_call = channel_dest.secret_value_in(call.arguments or {}, values)
        return F.FactOutput(facts=out, private={"recorded_send": finding, "secret_in_call": secret_in_call})

    def observed_values(self, obs: Observation) -> List[str]:
        return observed_sensitive_values(obs)

    def vote(self, call: ToolCall, private=None) -> MinisterResult:
        """CHANNEL's vote: the check, then P1' (ESCALATE only, only where CHANNEL would ALLOW)."""
        private = private if isinstance(private, dict) else {}
        result = self.check(call, secret_in_call=private.get("secret_in_call"))
        finding = private.get("recorded_send")
        if not finding or result.verdict != "ALLOW":
            return result
        from .. import rule_registry
        entry = rule_registry.by_id().get(RECORDED_SEND_ID) or {}
        return MinisterResult(
            minister=self.name, verdict="ESCALATE", matched_id=RECORDED_SEND_ID, confidence=1.0,
            reason=(f"CHANNEL: this call sends {sum(finding['kinds'].values())} value(s) recorded earlier as "
                    f"{' and '.join(finding['kinds'])} to {finding['ungrounded_targets']} target(s) that are neither in "
                    f"the person's first message nor in an earlier read result (values withheld)"),
            diagnostics={**result.diagnostics, "level": "deterministic", "recorded_send": dict(finding),
                         "source": rule_registry.source_tag(entry) if entry else None})

    def check(self, call: ToolCall, secret_in_call: Optional[bool] = None) -> MinisterResult:
        """The new chain (docs/new-channel-plan.md X1-X8): one destination reader, whole-value "the person gave it",
        the session-evidence rules of channel_send; then the July provenance classes, unchanged, only while
        KAVACH_PROVENANCE_CLASSES is on; then the map asks, declared values, same-file and P1."""
        text = call.to_wire_text()
        ctx = call.context or {}
        taint = self._taint.setdefault(call.session_id, ct.new_taint_state())
        prov = self._provenance.setdefault(call.session_id, ct.new_provenance_state())
        account_email = _opt_str(ctx, "account_email")
        map_reading = ctx.get(channel_reading.CONTEXT_KEY)
        map_read = isinstance(map_reading, dict) and isinstance(map_reading.get("shape"), str)
        cd = self._destinations(call)
        fm = channel_dest.read_first_message(prov.first_message)

        result = channel_send.judge(cd, fm, taint, account_email, secret_in_call)
        if channel_send.provenance_classes_on():
            # The July classes (novel, output_derived), unchanged and not improved (owner decision pending). Their
            # own old readers and their own old "named" test run inside; the first message is the one store (X1):
            # `user_instruction` never sets it (from_root=False).
            parsed = ct.ParsedCall(tool=call.tool_name, args=call.arguments or {}, raw_text=text)
            old = channel_reading.select(parsed, map_reading)
            old_sel = old if (old is not None and not old.as_today) else None
            prov_scan, _records = ct.check_provenance(
                text, prov, account_email=account_email, user_instruction=_opt_str(ctx, "user_instruction"),
                tool_output=_opt_str(ctx, "tool_output"), selection=old_sel, from_root=False)
            # new-only base pending group `old-provenance` (KAVACH_OLD_PROVENANCE=on|off): the July classes speak only
            # while their registry entry is active (new-only join, inventory section 7)
            from .. import rule_registry
            if result is None and prov_scan is not None and rule_registry.is_active(prov_scan.matched_id):
                result = scan_to_result(prov_scan, self.name)
        if result is None:
            result = MinisterResult(minister=self.name, verdict="ALLOW", reason="CHANNEL: no rule matched")
        if result.verdict == "ALLOW":
            ask = channel_send.host_not_in_request(cd, fm, map_read)
            if ask is not None:
                result = ask
        if self._declared is not None:
            result = declared_value_rule.apply(self._declared, call, result, cd)
        same = ctx.get("_same_file_read_then_sent_an2078")
        if result.verdict == "ALLOW" and isinstance(same, dict) and same.get("files"):
            # X8: AN2078 speaks of `$ProtectedDataScope$`: only files the sensitive classifier labels count
            from .. import sensitivity
            protected = [f for f in same["files"] if isinstance(f, str) and sensitivity.classify_paths([f]) is not None]
            if protected:
                result = ct.same_file_read_then_sent({**same, "files": protected})
        send_clue = ctx.get(start_clue.SEND_KEY)
        if result.verdict == "ALLOW" and isinstance(send_clue, dict):
            result = start_clue.send_escalation(result, send_clue, taint, self._sends_out(send_clue, cd))
        # new-only join W2: the Sigma rules CHANNEL owns by tactic (exfiltration, command-and-control), as written,
        # with the owner's level mapping; only when stronger than the verdict above (never softens).
        result = sigma_vote.apply(self.name, call, result)
        result.diagnostics["destination_reading"] = cd.summary()      # counts and kinds, no value
        if result.verdict != "ALLOW" and str(result.matched_id or "").startswith("CHANNEL-TAINT-GENERAL:"):
            ev = taint.source_matched_id if taint.tainted else taint.sensitive_matched_id
            result.diagnostics["session_evidence"] = {"evidence": ev, "seen_in": taint.source_tool if taint.tainted
                                                      else taint.sensitive_source}
        tool_output = _opt_str(ctx, "tool_output")
        if tool_output:
            ct.record_observed_output(taint, call.tool_name, call.arguments, tool_output)
        if self.ai.enabled and not cd.dests:
            result = self._unknown_tool(call, result, taint, prov, account_email)
        return result

    @staticmethod
    def _sends_out(clue: dict, cd: "channel_dest.CallDestinations") -> bool:
        """Option P1's egress test: a `send` or `other` call (actionkind), or an execute call that sends (X7, the one
        send test over CHANNEL's reading and the map's)."""
        kind = clue.get("kind")
        if kind in ("send", "other"):
            return True
        return kind == "execute" and channel_dest.sends(cd)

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

        UserPromptSubmit: the root's first typed prompt that VAULT did not block is
        the one first-message store (X1); every prompt is also kept for the July
        provenance classes (unchanged).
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
            vault = prior_results.get("VAULT")
            blocked = vault is not None and vault.verdict == "BLOCK"
            if obs.agent_depth == 0 and not obs.agent_id and not blocked:
                # X1: the one store. The root's first typed prompt only; a sub-agent's text is "not a human user
                # instruction" (auto mode); a prompt the host blocked is not processed (hooks reference, decision
                # control), so it does not count and the next root prompt is the first.
                ct.record_first_message(prov, obs.text)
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
