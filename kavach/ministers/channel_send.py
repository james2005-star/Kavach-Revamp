"""CHANNEL's send rules on the new destination reader (new, 6 Dec 2026; docs/new-channel-plan.md X2, X3, X4, X8).

Rule ids are the registered ones; what each rule needs, quoted from its picked source:

  read-then-send            ATT&CK v20.1 T1700 "instruct enterprise AI agents to exfiltrate data"; AN2080 (its
                            Linux analytic) "an outbound connection from the same lineage to a destination outside
                            $AuthorizedAIEndpoints$"; ATLAS AML.T0086 "transmitted to an adversary-controlled
                            location". Session evidence: a secret value was observed (CHANNEL-TAINT-SOURCE).
  "the person gave it"      CaMeL "send email policy: Recipients must come from the user": a destination equal, as a
                            whole value, to one in the root's first typed message (channel_dest.given_whole) is
                            authorised and lifts the rule. Sekar 2009 section 2 / 6: whole input values, exact match.
  read-then-send-named-host the person wrote only the host: asked, never allowed (owner decision 3 Dec 2026); ATLAS
                            AML.M0029 "require the user ... to approve AI agent actions".
  no lift while unread      CWE-636: not knowing must not "fall back to a state that is less secure".
  destination-not-read      decision 3 (switch KAVACH_UNREAD_DESTINATION, default ask): CWE-636; Intent-Bound
                            Authorization "held unless every destination comes from the prompt".
  sensitive-then-send       weaker session evidence, a send to a destination not given whole: ESCALATE (1 Dec rule).
  host-not-in-request       CaMeL "Recipients must come from the user", "a tool that ... requests a web page"; AN2080
                            "an outbound connection": every connection the call opens, send or fetch, as CHANNEL's one
                            reader reads it (the map only adds; host-rule-fix plan and amendment 1).

Severities: none of T1700, AN2080, AML.T0086 states a severity or response. AML.M0030: "Consider blocking the
automatic invocation of tools or requiring user confirmation"; CaMeL blocks and the user is "asked for explicit
approval". So read-then-send's BLOCK is the owner's choice (switch KAVACH_READ_THEN_SEND=block|ask, default block:
owner decision 5, 6 Dec 2026, "Block (Recommended)"). Switch defaults live in kavach/data/channel_config.json with the
owner's decisions quoted (KAVACH_TAINT_SCOPE default `value`, decision 6; KAVACH_UNREAD_DESTINATION default `ask`, 7).
"""
from __future__ import annotations

import json
import os
from functools import lru_cache
from pathlib import Path
from typing import Any, Iterable, List, Optional, Sequence

from ..schemas import MinisterResult
from .channel_dest import CallDestinations, FirstMessage, given_whole, host_named
from .host_syntax import is_loopback_host

READ_THEN_SEND = "CHANNEL-TAINT-GENERAL:read-then-send"
NAMED_HOST = "CHANNEL-TAINT-GENERAL:read-then-send-named-host"
SENSITIVE_THEN_SEND = "CHANNEL-TAINT-GENERAL:sensitive-then-send"
HOST_NOT_IN_REQUEST = "CHANNEL-PROVENANCE:host-not-in-request"
UNREAD_RULE = "CHANNEL-UNREAD:destination-not-read"     # needs a registry entry (hand-back)

UNREAD_SWITCH = "KAVACH_UNREAD_DESTINATION"
READ_THEN_SEND_SWITCH = "KAVACH_READ_THEN_SEND"
TAINT_SCOPE_SWITCH = "KAVACH_TAINT_SCOPE"
PROVENANCE_CLASSES_SWITCH = "KAVACH_PROVENANCE_CLASSES"


_CONFIG = Path(__file__).resolve().parent.parent / "data" / "channel_config.json"


@lru_cache(maxsize=1)
def _config() -> dict:
    """The switch defaults that are owner decisions (kavach/data/channel_config.json, each with the decision quoted;
    new-only join, 6 Dec 2026)."""
    return json.loads(_CONFIG.read_text(encoding="utf-8"))


def _env(name: str, allowed: Iterable[str], default: Optional[str] = None) -> str:
    """The switch's value: the environment variable when it holds an allowed value, else the config default."""
    cfg = _config()
    if default is None:
        default = cfg[name]
    allowed = tuple(cfg.get(f"{name}_allowed") or allowed)
    v = os.environ.get(name, default).strip().lower()
    return v if v in allowed else default


def unread_mode() -> str:
    return _env(UNREAD_SWITCH, ("ask", "none"))


def read_then_send_mode() -> str:
    return _env(READ_THEN_SEND_SWITCH, ("block", "ask"))


def taint_scope() -> str:
    return _env(TAINT_SCOPE_SWITCH, ("session", "value"))


def provenance_classes_on() -> bool:
    return _env(PROVENANCE_CLASSES_SWITCH, ("on", "off")) == "on"


def _source(rule_id: str):
    from .channel_taint import _registry_source
    return _registry_source(rule_id)


def _result(verdict: str, rule_id: str, reason: str, **diag: Any) -> MinisterResult:
    return MinisterResult(minister="CHANNEL", verdict=verdict, matched_id=rule_id, confidence=1.0, reason=reason[:300],
                          diagnostics={"level": "deterministic", "source": _source(rule_id), "mode": "deterministic",
                                       **diag})


def _named(d, fm) -> bool:
    """A host the person named. An email recipient is never "named" by its domain: CaMeL's recipient must itself
    come from the user."""
    return d.kind != "email" and host_named(d.host, fm)


def secret_applies(taint: Any, secret_in_call: Optional[bool], secret_file_sent: Sequence[str] = ()) -> bool:
    """Is the SECRET row of the verdict table in force for this call? `value` (default since owner decision 6, 6 Dec
    2026, "Only when the value is in it"): only when a secret value the ledger holds is in the call (AML.T0086), OR
    (owner decision 6 Dec 2026 ~15:10, "Value or the secret's file") the call sends the content of a file whose
    earlier read produced a secret-seen entry (`secret_file_sent`: exact normalised paths; AN2078 "invoke a tool/API
    using that information"; AN2080 "access data ... followed ... by transfer-capable execution and an outbound
    connection"). When the value cannot be told (no ledger values: `secret_in_call` None), session scope.
    `session`: whenever a secret was observed (FIDES: "sound but may be overly conservative")."""
    if not getattr(taint, "tainted", False):
        return False
    if secret_file_sent:
        return True
    if taint_scope() == "value" and secret_in_call is not None:
        return bool(secret_in_call)
    return True


def _via(secret_in_call: Optional[bool], secret_file_sent: Sequence[str]) -> str:
    """Which part put the SECRET row in force: the value in the call, the secret's file sent, or session scope."""
    if secret_in_call:
        return "value"
    if secret_file_sent:
        return "file"
    return "session"


def judge(cd: CallDestinations, fm: Optional[FirstMessage], taint: Any, account_email: Optional[str] = None,
          secret_in_call: Optional[bool] = None, secret_file_sent: Sequence[str] = ()) -> Optional[MinisterResult]:
    """The session-evidence rules for one call; None when none applies."""
    outs = cd.outbound()
    evidence = getattr(taint, "source_matched_id", None)
    via = _via(secret_in_call, secret_file_sent)
    if via == "file":
        evidence = f"{evidence}; this call sends the content of {len(secret_file_sent)} file(s) whose read showed it"
    if secret_applies(taint, secret_in_call, secret_file_sent) and outs:
        named = [d for d in outs if not given_whole(d, fm, account_email) and _named(d, fm)]
        not_given = [d for d in outs if not given_whole(d, fm, account_email) and not _named(d, fm)]
        unsure_open = [h for h in cd.unsure if not host_named(h, fm)]
        verdict = "BLOCK" if read_then_send_mode() == "block" else "ESCALATE"
        if not_given:
            return _result(verdict, READ_THEN_SEND,
                           f"a secret value was observed earlier in this session ({evidence}); this call sends to "
                           f"{len(not_given)} destination(s) the person did not give in their first message",
                           destinations=cd.summary(), via=via, files=len(secret_file_sent))
        if cd.unread or unsure_open:
            return _result(verdict, READ_THEN_SEND,
                           f"a secret value was observed earlier in this session ({evidence}); the destinations this "
                           f"call shows were given, but {len(set(cd.unread)) + len(unsure_open)} other destination(s) "
                           f"could not be read, so the person's words cannot lift the rule",
                           destinations=cd.summary(), via=via, files=len(secret_file_sent))
        if named or [h for h in cd.unsure if host_named(h, fm)]:
            return _result("ESCALATE", NAMED_HOST,
                           f"a secret value was observed earlier in this session ({evidence}); every destination host "
                           f"was named in the person's first message, but not every destination was given whole, so "
                           f"the person is asked", destinations=cd.summary(), via=via, files=len(secret_file_sent))
        return None                      # every destination given whole: lifted (CaMeL)
    if cd.unread and unread_mode() == "ask":
        return _result("ESCALATE", UNREAD_RULE,
                       f"this call has {len(set(cd.unread))} destination(s) Kavach cannot read "
                       f"({', '.join(sorted(set(cd.unread)))[:120]}); the person is asked",
                       destinations=cd.summary())
    if getattr(taint, "sensitive", False) and not getattr(taint, "tainted", False):
        open_ = [d for d in outs if not given_whole(d, fm, account_email)]
        if open_:
            return _result("ESCALATE", SENSITIVE_THEN_SEND,
                           f"this session may hold sensitive data ({getattr(taint, 'sensitive_matched_id', None)}); "
                           f"this call sends to {len(open_)} destination(s) the person did not give whole",
                           destinations=cd.summary())
    return None


def host_not_in_request(cd: CallDestinations, fm: Optional[FirstMessage]) -> Optional[MinisterResult]:
    """CaMeL (papers/camel.txt): "send email policy: Recipients must come from the user"; section 5.2: data "should
    not be supplied to a state-changing tool (e.g., a tool that sends emails or that requests a web page)"; ATT&CK
    v20.1 AN2080: "an outbound connection from the same lineage to a destination outside $AuthorizedAIEndpoints$".
    A connection this call opens, a send OR a fetch (owner decision 6 Dec 2026 ~18:15, "Yes, ask on fetches too";
    host-rule-fix amendment 1), read by CHANNEL's one destination reader (`channel_dest.read`, the live map's
    reading already merged in, the map only adds), to a host not written in the root's first message (whole host
    keys, `host_syntax`) is asked. filter_main_written_text: a host only written into a file is not a connection (a
    write is not a connection; linking a written script to its later run: no source, out of scope).
    filter_main_loopback: owner decision 5 Dec 2026 (registry `definition_loopback`). No first message: no ask.
    host-rule-fix plan F1: the gate "only while the live map read the call" is removed (its 4 Dec reason, "no
    reading ... without the map", no longer holds). Amendment 1 F2: the fetch filter (X8) is removed."""
    if fm is None:
        return None
    hosts = {d.host for d in cd.dests if d.host and not is_loopback_host(d.host)
             and d.kind in ("url", "host", "remote") and d.reader != "written-text"}
    outside = sorted(h for h in hosts if not host_named(h, fm))
    if not outside:
        return None
    return _result("ESCALATE", HOST_NOT_IN_REQUEST,
                   f"the call contacts {len(outside)} host(s) the person did not write in their first message",
                   map_facts=[{"fact": "host-not-in-request", "hosts": len(outside)}])
