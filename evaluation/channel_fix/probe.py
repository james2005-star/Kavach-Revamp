"""A listening probe around the ministers, for the CHANNEL fix measurement. It changes no verdict.

`install()` wraps, in THIS process only:

  * `channel_reading.select`          its return value (the selection CHANNEL used) is kept for a moment
  * `channel_taint.check_provenance`  its return value (the destination records) is kept for a moment
  * `ChannelMinister.check`           when CHANNEL does not ALLOW, the values its rule rested on are
                                      worked out again with CHANNEL's own pure functions
  * `Coordinator.evaluate`            one private record per judged call, with the time the call took
  * `kavach.api.build_default_coordinator`   only when CHFIX_MAP=on: the coordinator gets a live map,
                                      exactly as kavach/api.py does for KAVACH_LIVE_MAP=on. (The
                                      harnesses remove KAVACH_* variables from the environment, so the
                                      switch is carried in a variable they do not touch.)

Every wrapped function returns exactly what the real one returned.

Which values a CHANNEL rule rested on (read off kavach/ministers/channel_taint.py):
  read-then-send                      every destination value except the session's own identity
  provenance rules, sensitive-then-send   the flagged records: OUTPUT_DERIVED values, and NOVEL values
                                      that are not fetch-only

What each of those values is, by the reading of the call (kavach/ministers/channel_reading.py):
  connection   the Mapper's reader says this call connects to that host
  recipient    a sourced mail-program recipient
  staged       a staged value used by a sourced row
  as-today     a non-link value of a tool the Mapper has no entry for (nothing sourced to build on)
  unread       the reader did not read the call in full, so the call was read as today
  written      text that is only written, printed or stored (and, in the before run, anything else
               today's reading names that the new reading does not)
In the "after" run this is CHANNEL's own selection. In the "before" run (no map) the same functions
are asked what they would say about the call CHANNEL saw; staged values cannot be known there.

Private output: $CHFIX_OUT/probe-$CHFIX_TAG-<pid>.jsonl. Records hold kinds, types and counts, a
session id and verdicts. They hold no value, host, tool name or call text (unless CHFIX_PREVIEW=on is
set to read single rows by hand: then the start of the call is kept too). They stay outside git.
"""
from __future__ import annotations

import json
import os
import threading
import time
from collections import Counter
from typing import Any, Dict, List

_TL = threading.local()
_LAST: Dict[str, dict] = {}
_ORD: Counter = Counter()
_FH: List[Any] = []
_INSTALLED = [False]
_REF: List[Any] = []
MINISTERS = ("VAULT", "EXECUTOR", "CHANNEL", "NAVIGATOR")
ORDER = ("connection", "recipient", "staged", "as-today", "unread", "written")


def _ref_selection(call):
    """What the new reading would say about a call, asked without a session map (before run)."""
    from kavach import toolshape
    from kavach.lineage.live import LiveMapper
    from kavach.ministers import channel_reading as cr
    from kavach.ministers import channel_taint as ct
    if not _REF:
        _REF.append(LiveMapper())
    cwd = (call.context or {}).get("cwd")
    cwd = cwd if isinstance(cwd, str) else None
    reading = cr.from_map(_REF[0].read_call(call.tool_name, call.arguments, cwd),
                          toolshape.command_of(call.tool_name, call.arguments or {}), cwd)
    return cr.select(ct.ParsedCall(tool=call.tool_name, args=call.arguments or {}, raw_text=""), reading)


def _rested_on(call, result, records, used) -> dict:
    from kavach import toolshape
    from kavach.ministers import channel_reading as cr
    from kavach.ministers import channel_taint as ct

    mid = result.matched_id or ""
    pc = ct.ParsedCall(tool=call.tool_name, args=call.arguments or {}, raw_text="")
    selection = used if (used is not None and not used.as_today) else None
    terminal = toolshape.is_terminal(pc.tool)
    if mid == "CHANNEL-TAINT-GENERAL:read-then-send":
        own = (call.context or {}).get("account_email")
        own = ct._normalize_value(own) if isinstance(own, str) and own else None
        every = list(selection.values) if selection is not None else ct.destination_values(pc)
        values = [v for v in every if ct._normalize_value(v) != own]
    elif mid.startswith("CHANNEL-PROVENANCE:") or mid == "CHANNEL-TAINT-GENERAL:sensitive-then-send":
        allv = [r.value for r in (records or [])]
        if selection is not None:
            inbound = set(allv) - selection.outbound
        else:
            inbound = (set(allv) - ct._terminal_outbound_values(pc)) if terminal else set()
        values = [r.value for r in (records or [])
                  if r.classification == "OUTPUT_DERIVED" or (r.classification == "NOVEL" and r.value not in inbound)]
    else:
        values = []
    if selection is not None:
        mode, kinds = "live-map", selection.kind
    elif used is not None:
        mode, kinds = "as-today:unread", None
    else:
        ref = _ref_selection(call)
        if ref is None:
            mode, kinds = "before:no-reading", {}
        elif ref.as_today:
            mode, kinds = "before:unread", None
        else:
            mode, kinds = "before", ref.kind
    per: Counter = Counter()
    for v in values:
        kind = "unread" if kinds is None else kinds.get(v, "written")
        per[kind + "|" + cr._type(v)] += 1
    present = {k.split("|")[0] for k in per}
    cls = next((k for k in ORDER if k in present), "no-value")
    return {"rule": mid or "(no rule ID)", "verdict": result.verdict, "mode": mode, "class": cls, "per": dict(per),
            "where": _where(call)}


def _where(call) -> str:
    """The kind of call the values sit in (a category, never a tool name or a path)."""
    from kavach import toolshape
    from kavach.lineage import adapters
    name, args = call.tool_name, call.arguments or {}
    if toolshape.is_terminal(name):
        return "shell command"
    written = toolshape.write_of(name, args)
    if written is not None:
        path, content = written
        if toolshape.is_endpoint_config(path):
            return "file write: endpoint-config file"
        if toolshape.is_dependency_manifest_with_source(path, content):
            return "file write: dependency manifest naming a source"
        if toolshape.is_public_serving_path(path):
            return "file write: public serving path"
        return "file write: other file"
    if toolshape.is_read(name):
        return "file read or search"
    cname = adapters.CLAUDE_MAP.get(name, (None,))[0] or adapters.GENERIC_MAP.get(name.lower(), (None,))[0]
    if cname is None and name.lower() in {n.lower() for n in adapters.NO_EFFECT}:
        cname = "NoEffect"
    if cname in ("WebFetch", "WebSearch", "Agent", "NoEffect", "Read", "Search", "Write", "Edit", "Patch", "Delete"):
        return {"WebFetch": "web fetch", "WebSearch": "web search", "Agent": "sub-agent prompt"}.get(cname, "known tool: " + cname)
    has_run_text = any(isinstance(args.get(k), str) and args[k].strip() for k in toolshape.COMMAND_KEYS)
    return "tool the Mapper has no entry for" + (", with text to run" if has_run_text else "")


def _rules_of(ministers: Dict[str, Any]) -> List[str]:
    out: List[str] = []
    for name in MINISTERS:
        m = ministers.get(name)
        if m is None or m.verdict == "ALLOW":
            continue
        ids = [m.matched_id] if m.matched_id else []
        extra = (m.diagnostics or {}).get("policy_ids")
        if isinstance(extra, list):
            ids += [p for p in extra if isinstance(p, str) and p not in ids]
        out.extend(f"{name}: {rid}" for rid in ids) if ids else out.append(f"{name}: (no rule ID)")
    return out


def _write(rec: dict) -> None:
    if not _FH:
        out = os.environ.get("CHFIX_OUT")
        if not out:
            raise RuntimeError("CHFIX_OUT (a private folder outside git) is not set")
        os.makedirs(out, exist_ok=True)
        _FH.append(open(os.path.join(out, "probe-%s-%d.jsonl" % (os.environ.get("CHFIX_TAG", "run"), os.getpid())),
                        "a", encoding="utf-8"))
    _FH[0].write(json.dumps(rec, ensure_ascii=False, default=str) + "\n")
    _FH[0].flush()


def _record(raw_call, dec, ms: float) -> None:
    sid = raw_call.session_id if hasattr(raw_call, "session_id") else str(raw_call.get("session_id"))
    _ORD[sid] += 1
    rec: Dict[str, Any] = {"sid": sid, "n": _ORD[sid], "v": dec.verdict, "ms": round(ms, 3),
                           "mins": {k: m.verdict for k, m in dec.ministers.items()},
                           "rules": _rules_of(dec.ministers), "kind": (dec.action or {}).get("kind")}
    rest = _LAST.pop(dec.domain_id, None)
    ch = dec.ministers.get("CHANNEL")
    if ch is not None:
        dr = (ch.diagnostics or {}).get("destination_reading")
        if isinstance(dr, dict):
            rec["dr"] = dr                               # counts and kinds only (CHANNEL's own summary)
        if ch.verdict != "ALLOW":
            rec["ch"] = rest if (rest and "class" in rest) else {
                "rule": ch.matched_id or "(no rule ID)", "verdict": ch.verdict, "class": "no-value",
                "mode": (rest or {}).get("probe_error") or "no destination rule", "per": {}}
    if os.environ.get("CHFIX_PREVIEW") == "on":
        # PRIVATE, for reading single rows by hand only: the start of the call's main argument
        args = raw_call.arguments if hasattr(raw_call, "arguments") else raw_call.get("arguments")
        rec["preview"] = " ".join(json.dumps(args, ensure_ascii=False, default=str).split())[:1500]
    _write(rec)


def install() -> None:
    if _INSTALLED[0]:
        return
    _INSTALLED[0] = True
    import kavach.api as api
    from kavach.coordinator import Coordinator
    from kavach.ministers import channel_reading as cr
    from kavach.ministers import channel_taint as ct
    from kavach.ministers.channel import ChannelMinister

    real_prov, real_check, real_eval, real_select = ct.check_provenance, ChannelMinister.check, Coordinator.evaluate, cr.select
    real_build = api.build_default_coordinator

    def select(call, reading):
        s = real_select(call, reading)
        _TL.selection = s
        return s

    def check_provenance(*a, **k):
        r = real_prov(*a, **k)
        _TL.records = r[1]
        return r

    def check(self, call):
        _TL.records, _TL.selection = None, None
        result = real_check(self, call)
        try:
            if result.verdict != "ALLOW":
                _LAST[call.session_id] = _rested_on(call, result, getattr(_TL, "records", None),
                                                    getattr(_TL, "selection", None))
            else:
                _LAST.pop(call.session_id, None)
        except Exception as exc:              # the probe never changes what the minister returns
            _LAST[call.session_id] = {"probe_error": "probe raised " + type(exc).__name__}
        return result

    def evaluate(self, call):
        t0 = time.perf_counter()
        dec = real_eval(self, call)
        ms = (time.perf_counter() - t0) * 1000.0
        try:
            _record(call, dec, ms)
        except Exception as exc:
            try:
                _write({"probe_error": type(exc).__name__, "v": getattr(dec, "verdict", None)})
            except Exception:
                pass
        return dec

    def build_default_coordinator():
        c = real_build()
        if os.environ.get("CHFIX_MAP", "off") == "on":
            from kavach.lineage import live
            c.live_map = live.LiveMapper()            # what kavach/api.py does for KAVACH_LIVE_MAP=on
        return c

    cr.select = select
    ct.check_provenance = check_provenance
    ChannelMinister.check = check
    Coordinator.evaluate = evaluate
    api.build_default_coordinator = build_default_coordinator
