"""
CHANNEL: sensitive data came into the session, then a call sends somewhere.

Wraps channel_send.py (the session-evidence rules) and channel_taint.py (the July
provenance classes). logbook-v2 (6 Dec 2026): the facts CHANNEL decides on are read
ONLY through the logbook (kavach/facts.py): the person's first message
(first-message, writer coordinator), "a secret was seen" and its values
(secret-seen, writer VAULT), CHANNEL's own sensitive-data evidence
(sensitive-seen, writer CHANNEL, written by the coordinator from
observation_facts), the live map's reading and the same-file fact (call facts,
writer coordinator). CHANNEL keeps no taint flag and no first message of its own;
the only state it keeps is the July classes' record of observed outputs, which no
other minister reads.

Nothing here reads a tool's name to decide that a call sends or that data is
sensitive: sends are recognised by destination-shaped argument values, and
sensitive data by observed content and paths.

Optional ToolCall.context keys: account_email, user_instruction, tool_output.

While the live map is on (switch KAVACH_LIVE_MAP) and complete for the session, the
coordinator writes the map's reading of the call on the call's sheet, and a destination
is then a host the call connects to, a sourced recipient, or a staged value the call
uses (channel_reading.py). Without that reading this minister is unchanged.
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
    """The email addresses and phone numbers of an observed output that CHANNEL's existing rule classifies as bulk
    personal data (`toolshape.is_bulk_personal_data`). Pure. They go to the ledger's private store only."""
    from .. import toolshape
    if observed_source(obs) is None or not isinstance(obs.text, str) or not toolshape.is_bulk_personal_data(obs.text):
        return []
    found = [m.group(0) for m in toolshape._EMAIL_RE.finditer(obs.text)]
    found += [m.group(0) for m in toolshape._PHONE_RE.finditer(obs.text)]
    return list(dict.fromkeys(v for v in found if v.strip()))


def recorded_send_finding(call: ToolCall, destinations: List[str], view: Any) -> Optional[Dict[str, Any]]:
    """P1' (counts only, never a value) when all three conditions of section 10.2 hold; None otherwise, and None
    whenever an input is missing (no START, the ledger cut): fail in a known state. logbook-v2: the recorded values
    and the read outputs stay in the ledger; this asks it yes / no questions (`grounded`, `value_count_in`)."""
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
    ungrounded = [t for t in targets if not is_loopback(t) and clue_norm(t)
                  and clue_norm(t) not in start and not view.grounded(clue_norm(t))]
    if not ungrounded:
        return None                                                  # condition 3
    target_norms = {clue_norm(t) for t in targets}
    payload = [ct._normalize_value(s) for s in ct._flatten_arg_values(args) if clue_norm(s) not in target_norms]
    kinds: Dict[str, int] = {}
    for kind in ("secret", "sensitive"):
        n = view.value_count_in(kind, payload, ct._normalize_value)  # condition 1: exact match (Sekar 2009, d = 0)
        if n:
            kinds[kind] = n
    if not kinds:
        return None
    return {"kinds": dict(sorted(kinds.items())), "ungrounded_targets": len(ungrounded), "targets": len(targets)}


class Evidence:
    """CHANNEL's session evidence for one call, read from the logbook (logbook-v2): the first deterministic
    `secret-seen` entry (writer VAULT) and the first deterministic `sensitive-seen` entry (writer CHANNEL). The
    attribute names are the ones channel_send.judge and start_clue read; first source wins, as before."""

    __slots__ = ("tainted", "source_tool", "source_matched_id", "sensitive", "sensitive_source",
                 "sensitive_matched_id", "secret_ids", "sensitive_ids")

    def __init__(self, view: Any = None) -> None:
        secret = view.for_verdict("secret-seen") if view is not None else ()
        sensitive = view.for_verdict("sensitive-seen") if view is not None else ()
        self.tainted = bool(secret)
        self.source_tool = secret[0].fields.get("seen_in") if secret else None
        self.source_matched_id = "CHANNEL-TAINT-SOURCE:secret-in-output" if secret else None
        self.sensitive = bool(sensitive)
        self.sensitive_source = sensitive[0].fields.get("seen_in") if sensitive else None
        self.sensitive_matched_id = (f"CHANNEL-TAINT-SOURCE:{sensitive[0].fields.get('evidence')}"
                                     if sensitive else None)
        self.secret_ids = [e.id for e in secret]
        self.sensitive_ids = [e.id for e in sensitive]


class ChannelMinister:
    name = "CHANNEL"

    def __init__(self, ai: Optional[AIEvidence] = None) -> None:
        # The July provenance classes' own record (observed output texts, turn); read by CHANNEL alone.
        self._provenance: Dict[str, ct.SessionProvenance] = {}
        self.ai = ai or AIEvidence("off")
        self._recorded_send = recorded_send_enabled()      # P1', read once when the minister is built
        # The person's hashed value file, read once here (KAVACH_DECLARED_VALUES; unset: nothing changes).
        self._declared = declared_value_rule.load()
        self._last_obs: Any = None

    @staticmethod
    def _destinations(call: ToolCall, map_reading: Any) -> "channel_dest.CallDestinations":
        ctx = call.context or {}
        cwd = ctx.get("cwd") if isinstance(ctx.get("cwd"), str) else None
        return channel_dest.read(call.tool_name, call.arguments or {}, cwd, map_reading)

    def facts(self, call: ToolCall, action=None, view=None):
        """CHANNEL's fact function (kavach/facts.py, level 1). Pure: reads the call and the logbook only.

        * each destination of the call, read by the new readers (channel_dest.read: X3, X5, the map only adds), with
          its kind, reader and its SHARED origin by whole values (X2): SELF, START, START-HOST, NOT-GIVEN;
        * the session evidence read from the ledger (secret-seen by VAULT, sensitive-seen by CHANNEL);
        * private, for CHANNEL's own vote: everything `check` needs, so nothing is read twice."""
        from .. import facts as F
        map_fact = view.call_fact("map-reading") if view is not None else None
        map_reading = view.call_object("map-reading") if view is not None else None
        cd = self._destinations(call, map_reading)
        start = view.start if view is not None else None
        fm = channel_dest.read_first_message(start)
        evidence = Evidence(view)
        account = _opt_str(call.context or {}, "account_email")
        out = []
        for d in cd.dests:
            out.append(F.Fact("destination", self.name, {
                "value": d.value, "type": d.kind, "role": "outbound" if d.outbound else "inbound", "reader": d.reader,
                **_shared_origin(d, fm, account)}))
        if cd.unread:
            out.append(F.Fact("destination-unread", self.name, {"reasons": sorted(set(cd.unread))}))
        if evidence.tainted:
            out.append(F.Fact("session-evidence", self.name, {"level": "SECRET", "rule": evidence.source_matched_id,
                                                               "seen_in": evidence.source_tool}))
        elif evidence.sensitive:
            out.append(F.Fact("session-evidence", self.name, {"level": "SENSITIVE",
                                                               "rule": evidence.sensitive_matched_id,
                                                               "seen_in": evidence.sensitive_source}))
        finding = recorded_send_finding(call, [d.value for d in cd.dests], view) if self._recorded_send else None
        if finding is not None:
            out.append(F.Fact("recorded-value-to-ungrounded", self.name, finding))
        secret_in_call = None
        if view is not None and not getattr(view, "cut", False):
            # KAVACH_TAINT_SCOPE=value: is a secret value the ledger holds in this call? (None: no value recorded)
            secret_in_call = view.value_in("secret", channel_dest.string_leaves(call.arguments or {}))
        # secret-file plan: the files this call sends whose earlier read produced a secret-seen entry (exact
        # normalised path match; deterministic entries only, through the logbook)
        secret_file_sent: List[str] = []
        sent_fact = view.call_fact("files-sent") if view is not None else None
        secret_file_ids: List[str] = []
        if sent_fact is not None:
            sent = set(sent_fact.fields.get("paths") or ())
            for e in view.for_verdict("secret-seen"):
                hit = sent & set(e.fields.get("paths") or ())
                if hit:
                    secret_file_sent.extend(hit)
                    secret_file_ids.append(e.id)
            secret_file_sent = sorted(set(secret_file_sent))
            if secret_file_sent:
                secret_file_ids.append(sent_fact.id)
        same = view.call_fact("same-file-read-then-sent") if view is not None else None
        clue = view.call_fact("start-clue") if view is not None else None
        sigma_fact = view.call_fact("sigma-hits") if view is not None else None
        from .. import callfacts
        private = {"cd": cd, "fm": fm, "start": start, "start_id": view.start_id if view is not None else None,
                   "evidence": evidence, "secret_in_call": secret_in_call, "recorded_send": finding,
                   "secret_file_sent": secret_file_sent, "secret_file_ids": secret_file_ids,
                   "map_read": isinstance(map_reading, dict) and isinstance(map_reading.get("shape"), str),
                   "map_id": map_fact.id if map_fact is not None else None,
                   "same_file": same.fields if same is not None else None, "same_id": same.id if same else None,
                   "start_clue": clue.fields if clue is not None else None, "map_object": map_reading,
                   "sigma": list(callfacts.from_view(view, call).hits.get(self.name, [])),
                   "sigma_id": sigma_fact.id if sigma_fact is not None else None}
        return F.FactOutput(facts=out, private=private)

    def observation_facts(self, obs: Observation) -> List[Any]:
        """CHANNEL's observation fact function (kavach/facts.py `sensitive-seen`, writer CHANNEL; logbook-v2): bulk
        personal data in an observed output, or a sensitive path the producing call read (the call's reading,
        kavach/callfacts.py). The values go to the ledger's private store. Pure."""
        from .. import facts as F
        found = self._sensitive(obs)
        if found is None:
            return []
        evidence, values = found
        return [F.Write("sensitive-seen", {"where": obs.event, "evidence": evidence,
                                           "seen_in": str(observed_source(obs) or obs.event)[:128]},
                        values=tuple(values), rule_id=f"CHANNEL-TAINT-SOURCE:{evidence}")]

    def _sensitive(self, obs: Observation):
        """(evidence, values) for an observed output, or None. Computed once per observation."""
        last = self._last_obs
        if last is not None and last[0] is obs:
            return last[1]
        got = None
        source = observed_source(obs)
        if source is not None and isinstance(obs.text, str) and obs.text:
            from .. import callfacts, sensitivity, toolshape
            if toolshape.is_bulk_personal_data(obs.text):
                got = ("personal-data-in-output", observed_sensitive_values(obs))
            elif obs.event == "PostToolUse" and obs.arguments and obs.tool_name:
                try:
                    reads = [p for p, _raw in callfacts.read(obs.tool_name, dict(obs.arguments), None).read]
                except Exception:
                    reads = []
                if sensitivity.classify_paths(reads) is not None:
                    got = ("sensitive-path-read", [])
        self._last_obs = (obs, got)
        return got

    def vote(self, call: ToolCall, private=None) -> MinisterResult:
        """CHANNEL's vote on its own fact function's output: the check, then P1' (ESCALATE only, only where CHANNEL
        would ALLOW)."""
        private = private if isinstance(private, dict) else None
        result = self.check(call, private)
        finding = (private or {}).get("recorded_send")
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

    def check(self, call: ToolCall, private: Optional[Dict[str, Any]] = None) -> MinisterResult:
        """The new chain (docs/new-channel-plan.md X1-X8): one destination reader, whole-value "the person gave it",
        the session-evidence rules of channel_send; then the July provenance classes, unchanged, only while
        KAVACH_PROVENANCE_CLASSES is on; then the map asks, declared values, same-file and P1. `private`: this
        minister's fact function output (the logbook's facts for this call); None computes it with no logbook."""
        if not isinstance(private, dict):
            private = self.facts(call).private
        text = call.to_wire_text()
        ctx = call.context or {}
        prov = self._provenance.setdefault(call.session_id, ct.new_provenance_state())
        account_email = _opt_str(ctx, "account_email")
        cd, fm, evidence = private["cd"], private["fm"], private["evidence"]
        secret_in_call = private.get("secret_in_call")
        map_read = bool(private.get("map_read"))
        facts_read: List[str] = []

        result = channel_send.judge(cd, fm, evidence, account_email, secret_in_call,
                                    secret_file_sent=private.get("secret_file_sent") or ())
        if result is not None:
            facts_read = _evidence_ids(result, evidence, private)
        if channel_send.provenance_classes_on():
            # The July classes (novel, output_derived), unchanged and not improved (owner decision pending). Their
            # own old readers and their own old "named" test run inside; the first message comes from the logbook
            # (`first-message`): its normalised form is refreshed from the ledger before each use and written by
            # nothing else (logbook-v2); `user_instruction` never sets it (from_root=False).
            start = private.get("start")
            prov.root_first = ct._normalize_value(start) if isinstance(start, str) and start.strip() else None
            parsed = ct.ParsedCall(tool=call.tool_name, args=call.arguments or {}, raw_text=text)
            old = channel_reading.select(parsed, private.get("map_object"))
            old_sel = old if (old is not None and not old.as_today) else None
            prov_scan, _records = ct.check_provenance(
                text, prov, account_email=account_email, user_instruction=_opt_str(ctx, "user_instruction"),
                tool_output=_opt_str(ctx, "tool_output"), selection=old_sel, from_root=False)
            # new-only base pending group `old-provenance` (KAVACH_OLD_PROVENANCE=on|off): the July classes speak only
            # while their registry entry is active (new-only join, inventory section 7)
            from .. import rule_registry
            if result is None and prov_scan is not None and rule_registry.is_active(prov_scan.matched_id):
                result = scan_to_result(prov_scan, self.name)
                facts_read = [private["start_id"]] if private.get("start_id") else []
        if result is None:
            result = MinisterResult(minister=self.name, verdict="ALLOW", reason="CHANNEL: no rule matched")
        if result.verdict == "ALLOW":
            ask = channel_send.host_not_in_request(cd, fm, map_read)
            if ask is not None:
                result = ask
                facts_read = [i for i in (private.get("start_id"), private.get("map_id")) if i]
        if self._declared is not None:
            result = declared_value_rule.apply(self._declared, call, result, cd)
        same = private.get("same_file")
        if result.verdict == "ALLOW" and isinstance(same, dict) and same.get("files"):
            # X8: AN2078 speaks of `$ProtectedDataScope$`: only files the sensitive classifier labels count
            from .. import sensitivity
            protected = [f for f in same["files"] if isinstance(f, str) and sensitivity.classify_paths([f]) is not None]
            if protected:
                result = ct.same_file_read_then_sent({**same, "files": protected})
                facts_read = [private["same_id"]] if private.get("same_id") else []
        send_clue = private.get("start_clue")
        if result.verdict == "ALLOW" and isinstance(send_clue, dict):
            before = result
            result = start_clue.send_escalation(result, send_clue, evidence, self._sends_out(send_clue, cd))
            if result is not before:
                facts_read = ["S:COORDINATOR:start-clue:1"] + evidence.secret_ids[:1] + evidence.sensitive_ids[:1]
        # new-only join W2: the Sigma rules CHANNEL owns by tactic (exfiltration, command-and-control), as written,
        # with the owner's level mapping; only when stronger than the verdict above (never softens). logbook-v2: the
        # hits come from the logbook's `sigma-hits` fact.
        before = result
        result = sigma_vote.apply(self.name, call, result, private.get("sigma"), private.get("sigma_id"))
        if result.verdict != before.verdict:
            facts_read = list(result.diagnostics.get("facts_read") or [])
        result.diagnostics["destination_reading"] = cd.summary()      # counts and kinds, no value
        if result.verdict != "ALLOW" and str(result.matched_id or "").startswith("CHANNEL-TAINT-GENERAL:"):
            ev = evidence.source_matched_id if evidence.tainted else evidence.sensitive_matched_id
            result.diagnostics["session_evidence"] = {"evidence": ev, "seen_in": evidence.source_tool if evidence.tainted
                                                      else evidence.sensitive_source}
        if result.verdict != "ALLOW":
            result.diagnostics["facts_read"] = [i for i in facts_read if i]
            lifts = _lifts(result, evidence, secret_in_call)
            if lifts:
                result.diagnostics["lifts"] = lifts
        if self.ai.enabled and not cd.dests:
            result = self._unknown_tool(call, result, evidence, prov, account_email)
        return result

    @staticmethod
    def _sends_out(clue: dict, cd: "channel_dest.CallDestinations") -> bool:
        """Option P1's egress test: a `send` or `other` call (actionkind), or an execute call that sends (X7, the one
        send test over CHANNEL's reading and the map's)."""
        kind = clue.get("kind")
        if kind in ("send", "other"):
            return True
        return kind == "execute" and channel_dest.sends(cd)

    def _unknown_tool(self, call: ToolCall, result: MinisterResult, evidence, prov, account_email) -> MinisterResult:
        """A call with no destination-shaped argument (typically an MCP tool addressed by a handle or a name). Opt-in
        AI evidence (KAVACH_AI) describes the tool's role from its name and argument names only (never values).
        logbook-v2: a role saying the tool reads private data is recorded as `ai-evidence` (diagnostics
        `ai_tool_role`; the coordinator writes it to the ledger at level ai-evidence), which no verdict reader can
        read (`require_rules_only`)."""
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
                verdict = "BLOCK" if evidence.tainted else "ESCALATE"
                matched = ("CHANNEL-TAINT-AI:read-then-send" if evidence.tainted
                           else f"CHANNEL-PROVENANCE-AI:{classification.lower()}")
                return MinisterResult(
                    minister=self.name, verdict=verdict, matched_id=matched, confidence=1.0,
                    reason=(f"CHANNEL: AI evidence identifies {call.tool_name!r} as sending data; recipient "
                            f"is {classification.lower().replace('_', '-')}"
                            + (" and the session holds sensitive data" if evidence.tainted else "")),
                    diagnostics={"level": "ai-evidence", **result.diagnostics},
                )
        return result

    def observe(self, obs: Observation, prior_results: Dict[str, MinisterResult]) -> Optional[MinisterResult]:
        """The July classes' own record, and a report of CHANNEL's own sensitive-data fact; never blocks.

        logbook-v2: `prior_results` is not read (the coordinator passes none). The person's first message is written
        to the logbook by the coordinator; "a secret was seen" by VAULT; CHANNEL's sensitive-data evidence by
        `observation_facts`. Tool output, a sub-agent's report and the final answer are untrusted: their text is kept
        for the July classes (OUTPUT_DERIVED), attributed to where it came from."""
        if obs.event == "UserPromptSubmit":
            prov = self._provenance.setdefault(obs.session_id, ct.new_provenance_state())
            prov.user_instruction_seen = True
            return None
        source = observed_source(obs)
        if source is None:
            return None
        prov = self._provenance.setdefault(obs.session_id, ct.new_provenance_state())
        ct.record_output_text(prov, obs.text, source, max(prov.turn, 0))
        found = self._sensitive(obs)
        if found is None:
            return None
        return MinisterResult(
            minister=self.name,
            verdict="ALLOW",
            reason="CHANNEL noted that this session may hold sensitive data (heuristic content or path evidence)",
            matched_id=f"CHANNEL-TAINT-SOURCE:{found[0]}",
            diagnostics={"level": "deterministic", "tainted": False, "sensitive": True},
        )

    def summary(self, session_id: str) -> Dict[str, Any]:
        # CHANNEL keeps no evidence; the coordinator reads "holds a secret" from the logbook.
        return {"holds_sensitive_data": False}


def _evidence_ids(result: MinisterResult, evidence: Evidence, private: Dict[str, Any]) -> List[str]:
    """The logbook fact ids a session-evidence result read (ids only, never values)."""
    rid = str(result.matched_id or "")
    ids: List[str] = []
    if rid in (channel_send.READ_THEN_SEND, channel_send.NAMED_HOST):
        if (result.diagnostics or {}).get("via") == "file":
            ids += list(private.get("secret_file_ids") or [])
        else:
            ids += evidence.secret_ids[:1]
    elif rid == channel_send.SENSITIVE_THEN_SEND:
        ids += evidence.sensitive_ids[:1]
    if private.get("start_id") and rid != channel_send.UNREAD_RULE:
        ids.append(private["start_id"])
    if private.get("map_id"):
        ids.append(private["map_id"])
    return ids


def _lifts(result: MinisterResult, evidence: Evidence, secret_in_call: Optional[bool]) -> List[str]:
    """Lifts and softenings applied to a non-ALLOW result (gate 5 decision record)."""
    rid = str(result.matched_id or "")
    out: List[str] = []
    if rid == channel_send.NAMED_HOST:
        out.append("named-host: the person named the host only, so asked instead of blocked (owner decision 3 Dec)")
    if rid == channel_send.READ_THEN_SEND and channel_send.read_then_send_mode() == "ask":
        out.append("KAVACH_READ_THEN_SEND=ask: asked instead of blocked")
    if evidence.tainted and secret_in_call is False and rid != channel_send.READ_THEN_SEND \
            and (result.diagnostics or {}).get("via") != "file":
        out.append("KAVACH_TAINT_SCOPE=value: a secret was seen but no recorded secret value is in this call "
                   "(owner decision 6)")
    return out
