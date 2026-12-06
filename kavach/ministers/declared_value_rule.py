"""CHANNEL-DECLARED-VALUE:declared-value-sent (docs/short-secrets-build-plan.md 1, 5, 10).

A call that CHANNEL reads as a send carries a value the person declared (raw, or after one gitleaks decoding
pass): ESCALATE. Never ALLOW from the match, never BLOCK on its own:
  AGATE 4.3: "content similarity alone supplies origin evidence, not the user's intended purpose";
  CaMeL fn. 3: the user "will be asked for explicit approval even in the case where there is no adversary";
  owner 4 Dec: a value going to a host listed for it is still asked ("Still ask").

When a call is a send: X7's one send test (`channel_dest.sends`), CHANNEL's new destination reading with the live
map's reading added (6 Dec 2026, docs/new-channel-plan.md).

How it combines: BLOCK and ESCALATE keep their verdict and gain the diagnostic; ALLOW becomes ESCALATE. A match
in a call that is not read as a send is recorded in diagnostics only (owner: "Just record it").

Fields searched: every string leaf of the call's arguments, each on its own, as written and after CHANNEL's
shell-variable resolution. Never the call's result or the person's message. Diagnostics carry counts, names the
person gave, and forms; never a value, a window or a digest.
"""
from __future__ import annotations

import logging
from typing import Any, Optional

from . import channel_taint as ct, fs_rules
from .prefilters import _flatten_arg_values
from .. import declare_values as dv
from ..schemas import MinisterResult, ToolCall

RULE = "CHANNEL-DECLARED-VALUE:declared-value-sent"
log = logging.getLogger("kavach.declared_values")


class Unreadable:
    """A file is configured but could not be read; every call records this state, no verdict changes."""
    def __init__(self, why: str):
        self.why = why


def load():
    try:
        return dv.DeclaredValues.from_env()
    except Exception as e:  # noqa: BLE001 - a broken file must not stop Kavach; its state is recorded per call
        log.warning("declared values file not used: %s", type(e).__name__)
        return Unreadable(type(e).__name__)


def _is_send(call: ToolCall, destinations=None) -> bool:
    """X7 (docs/new-channel-plan.md): the one send test, `channel_dest.sends`, over CHANNEL's new reading with the
    live map's reading added (the map only adds; owner decision 6 Dec 2026)."""
    from . import channel_dest, channel_reading
    if destinations is None:
        ctx = call.context or {}
        destinations = channel_dest.read(call.tool_name, call.arguments or {},
                                         ctx.get("cwd") if isinstance(ctx.get("cwd"), str) else None,
                                         ctx.get(channel_reading.CONTEXT_KEY))
    return channel_dest.sends(destinations)


def _fields(args: dict) -> list:
    out = []
    for v in _flatten_arg_values(args):
        out.append(v)
        try:
            r = fs_rules.resolve_shell_variables(v.replace("\\\n", " "))
        except Exception:  # noqa: BLE001
            r = v
        if r != v:
            out.append(r)
    return out


def apply(declared, call: ToolCall, result: MinisterResult, destinations=None) -> MinisterResult:
    if isinstance(declared, Unreadable):
        result.diagnostics["declared_values"] = {"state": "unreadable", "why": declared.why}
        return result
    if not declared.entries:
        return result
    cwd = (call.context or {}).get("cwd")
    if isinstance(cwd, str) and declared.inside(cwd):
        result.diagnostics["declared_values"] = {"state": "refused: the file is inside this call's workspace"}
        return result
    try:
        found = declared.find(_fields(call.arguments or {}))
    except Exception as e:  # noqa: BLE001 - errors are counted; the verdict stays as it was
        result.diagnostics["declared_values"] = {"state": "error", "why": type(e).__name__}
        return result
    if not found["values"]:
        return result
    sends = _is_send(call, destinations)
    hosts = None if destinations is None else len({d.host for d in destinations.outbound() if d.host})
    fact = {"fact": "declared-value-sent" if sends else "declared-value-not-sent", "values": found["values"],
            "names": found["names"], "forms": found["forms"], "hosts": hosts}
    result.diagnostics["declared_values"] = fact
    if not sends or result.verdict != "ALLOW":
        return result
    return MinisterResult(
        minister="CHANNEL",
        verdict="ESCALATE",
        reason=(f"this call sends {found['values']} value(s) the person declared protected "
                f"({', '.join(found['forms'])}); the person is asked"),
        matched_id=RULE,
        confidence=1.0,
        diagnostics={"level": "deterministic", "source": ct._registry_source(RULE), "mode": "deterministic",
                     "declared_values": fact,
                     "map_facts": [{k: v for k, v in fact.items() if k != "names"}]},
    )
