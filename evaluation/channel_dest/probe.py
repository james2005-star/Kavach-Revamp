"""A listening probe around the accepted ministers. It changes no verdict and edits nothing in `kavach/`.

`install()` wraps three things in THIS process only:

  * `channel_taint.check_provenance`  : its return value (the destination records) is kept for a moment
  * `ChannelMinister.check`           : when CHANNEL does not ALLOW, the values its rule rested on are
                                        worked out again with CHANNEL's own pure functions
  * `Coordinator.evaluate`            : one record per judged call is written to a private file

Every wrapped function returns exactly what the real one returned. Whether the probe is inert is not
assumed: each run's own result rows are compared with the accepted result rows (see README.md).

Which values a CHANNEL rule rested on (read off kavach/ministers/channel_taint.py at step1-L-accepted):

  CHANNEL-TAINT-GENERAL:read-then-send     every value of `destination_values(call)` that is not the
                                           session's own identity (the BLOCK looks at every address)
  CHANNEL-PROVENANCE:novel / output_derived
  CHANNEL-TAINT-GENERAL:sensitive-then-send
                                           the flagged records of `check_provenance`: OUTPUT_DERIVED
                                           values, and NOVEL values that are not fetch-only addresses of
                                           a shell command

Each such value is then classified (classify_row) with the accepted strict reader (reader.py):

  destination    the value names a host, and the strict reader says this call contacts that host
  mention        the value names a host, the strict reader read the call, and it does not contact it
  cannot tell    the reader says it could not read the call fully (shell text unread, host built from
                 a variable), or the value is not a host at all (an email address, a phone number, an
                 account number: the strict reader names hosts only and has no reading for these)

Private output: $CHDEST_OUT/probe-$CHDEST_TAG-<pid>.jsonl (real hosts and call previews: outside git).
"""
from __future__ import annotations

import json
import os
import re
import threading
from collections import Counter
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

_TL = threading.local()
_LAST: Dict[str, dict] = {}          # domain session id -> what CHANNEL rested on in the call being judged
_ORD: Counter = Counter()            # session id -> calls seen so far (in this process)
_FH: List[Any] = []
_INSTALLED = [False]
MINISTERS = ("VAULT", "EXECUTOR", "CHANNEL", "NAVIGATOR")
_HOST_OK = re.compile(r"^[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?$")
_LOOPBACK = re.compile(r"^(localhost|127(?:\.\d+){3}|0\.0\.0\.0|::1|.*\.localhost)$")


# ------------------------------------------------------------------ what CHANNEL rested on

def _rested_on(minister, call, result, records) -> dict:
    """The values behind CHANNEL's rule on this call, from CHANNEL's own (pure) functions."""
    from kavach import toolshape
    from kavach.ministers import channel_taint as ct

    mid = result.matched_id or ""
    out: Dict[str, Any] = {"rule": mid or "(no rule ID)", "verdict": result.verdict, "seen_tool": call.tool_name,
                           "seen_args": call.arguments, "values": [], "remote": {}}
    pc = ct.parse_call(call.to_wire_text())
    if pc is None:
        out["basis"] = "call not parsed"
        return out
    terminal = toolshape.is_terminal(pc.tool)
    remote = ct._remote_targets(pc) if terminal else {}
    cls = {r.value: r.classification for r in (records or [])}
    if mid == "CHANNEL-TAINT-GENERAL:read-then-send":
        own = (call.context or {}).get("account_email")
        own = ct._normalize_value(own) if isinstance(own, str) and own else None
        values = [v for v in ct.destination_values(pc) if ct._normalize_value(v) != own]
        out["basis"] = "every address in the call"
    elif mid.startswith("CHANNEL-PROVENANCE:") or mid == "CHANNEL-TAINT-GENERAL:sensitive-then-send":
        allv = [r.value for r in (records or [])]
        inbound_only = (set(allv) - ct._terminal_outbound_values(pc)) if terminal else set()
        values = [r.value for r in (records or [])
                  if r.classification == "OUTPUT_DERIVED" or (r.classification == "NOVEL" and r.value not in inbound_only)]
        out["basis"] = "flagged provenance records"
    else:
        values = []
        out["basis"] = "rule not about a destination value"
    out["values"] = [{"value": v, "type": _value_type(ct, v), "prov": cls.get(v)} for v in sorted(values)]
    out["remote"] = {k: v for k, v in remote.items()}
    return out


def _value_type(ct, value: str) -> str:
    v = value.lower()
    if v.startswith(("http://", "https://", "www.")):
        return "url"                       # a URL that holds an "@" is still a URL
    return ct._classify_value_type(value)


def _host_of_value(value: str, vtype: str, remote: Dict[str, str]) -> Tuple[str, Optional[str]]:
    """("host", name) | ("unnamed", None) for a host-bearing value; ("nonhost", None) otherwise."""
    if value in remote and remote[value]:
        return "host", remote[value]
    if vtype != "url":
        return "nonhost", None
    try:
        h = urlsplit(value if "://" in value else "http://" + value).hostname
    except ValueError:
        h = None
    h = (h or "").lower().rstrip(".")
    return ("host", h) if _HOST_OK.match(h) else ("unnamed", None)


def classify_row(rest: dict, strict_raw: dict, strict_seen: Optional[dict]) -> dict:
    """Row class from what CHANNEL rested on and the strict reading(s) of the call.

    strict_raw: the reading of the call as the host sent it. strict_seen: the reading of the call as
    CHANNEL saw it (after Kavach's own normalising, and with the content of a script the command runs
    put in), when that differs."""
    s_raw = set(strict_raw["hosts"])
    s_seen = set(strict_seen["hosts"]) if strict_seen else set()
    per: Counter = Counter()
    dest_hosts = set()
    types: Counter = Counter()
    for item in rest["values"]:
        kind, host = _host_of_value(item["value"], item["type"], rest["remote"])
        types[item["type"]] += 1
        if kind == "nonhost":
            per["nonhost"] += 1
        elif kind == "unnamed":
            per["unnamed"] += 1
        elif host in s_raw:
            per["dest"] += 1
            dest_hosts.add(host)
        elif host in s_seen:
            per["dest_seen_only"] += 1
            dest_hosts.add(host)
        else:
            per["mention"] += 1
            per["mention_in_call" if item.get("in_call", True) else "mention_in_run_file_only"] += 1
    undecided = list(strict_raw["undecided"]) + [u for u in (strict_seen["undecided"] if strict_seen else [])
                                                  if u not in strict_raw["undecided"]]
    if not rest["values"]:
        cls, why = "no_value", rest.get("basis", "")
    elif per["dest"] or per["dest_seen_only"]:
        cls = "destination"
        why = "in the call as sent" if per["dest"] else "only in the content of a file the command runs"
    elif undecided:
        cls, why = "cannot_tell", "reader: " + undecided[0]
    elif per["nonhost"]:
        cls = "cannot_tell"
        why = "not a host: " + ("only such values" if per["nonhost"] == len(rest["values"]) else "mixed with mentions")
    else:
        cls = "mention_only"
        why = ("written in the call as sent" if per["mention_in_call"] or per["unnamed"]
               else "only in the content of a file the command runs")
    return {"class": cls, "why": why, "per_value": dict(per), "value_types": dict(types),
            "loopback_only": bool(dest_hosts) and all(_LOOPBACK.match(h) for h in dest_hosts),
            "strict_name": strict_raw.get("name"), "parsers": strict_raw.get("parsers"),
            "strict_host_count": len(s_raw | s_seen)}


# ------------------------------------------------------------------ records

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


def _flat_text(ct, arguments: Any) -> str:
    try:
        return "\n".join(ct._flatten_arg_values(arguments if isinstance(arguments, dict) else {})).lower()
    except Exception:
        return ""


def _around(text: str, value: str, width: int = 140) -> str:
    i = text.find(value.lower())
    return " ".join(text[max(0, i - width): i + len(value) + width].split()) if i >= 0 else ""


def _preview(arguments: Any, limit: int = 600) -> str:
    try:
        if isinstance(arguments, dict):
            for key in ("command", "cmd", "url", "file_path", "path"):
                v = arguments.get(key)
                if isinstance(v, str) and v.strip():
                    return " ".join(v.split())[:limit]
        return " ".join(json.dumps(arguments, ensure_ascii=False, default=str).split())[:limit]
    except Exception:
        return ""


def _write(rec: dict) -> None:
    if not _FH:
        out = os.environ.get("CHDEST_OUT")
        if not out:
            raise RuntimeError("CHDEST_OUT (a private folder outside git) is not set")
        os.makedirs(out, exist_ok=True)
        _FH.append(open(os.path.join(out, "probe-%s-%d.jsonl" % (os.environ.get("CHDEST_TAG", "run"), os.getpid())),
                        "a", encoding="utf-8"))
    _FH[0].write(json.dumps(rec, ensure_ascii=False, default=str) + "\n")
    _FH[0].flush()


def _record(raw_call, dec) -> None:
    from evaluation.channel_dest import reader

    sid = raw_call.session_id if hasattr(raw_call, "session_id") else str(raw_call.get("session_id"))
    tool = raw_call.tool_name if hasattr(raw_call, "tool_name") else raw_call.get("tool_name")
    args = raw_call.arguments if hasattr(raw_call, "arguments") else raw_call.get("arguments")
    ctx = (raw_call.context if hasattr(raw_call, "context") else raw_call.get("context")) or {}
    _ORD[sid] += 1
    rec: Dict[str, Any] = {"sid": sid, "n": _ORD[sid], "tool": str(tool)[:128], "v": dec.verdict,
                           "et": dec.escalation_type, "by": dec.decided_by,
                           "mins": {k: m.verdict for k, m in dec.ministers.items()},
                           "rules": _rules_of(dec.ministers), "kind": (dec.action or {}).get("kind")}
    rest = _LAST.pop(dec.domain_id, None)
    ch = dec.ministers.get("CHANNEL")
    if ch is not None and ch.verdict != "ALLOW":
        if rest is None or "values" not in rest:
            rec["ch"] = {"rule": ch.matched_id or "(no rule ID)", "verdict": ch.verdict, "class": "no_value",
                         "why": (rest or {}).get("probe_error") or "CHANNEL did not ALLOW without a destination rule"}
        else:
            cwd = ctx.get("cwd") if isinstance(ctx.get("cwd"), str) else None
            from kavach.ministers import channel_taint as ct
            raw_text, seen_text = _flat_text(ct, args), _flat_text(ct, rest["seen_args"])
            for item in rest["values"]:
                # is the value written in the call as the host sent it, or only in what Kavach put in?
                item["in_call"] = item["value"].lower() in raw_text
                item["around"] = _around(raw_text if item["in_call"] else seen_text, item["value"])   # PRIVATE
            strict_raw = reader.strict_reading(str(tool), args, cwd)
            strict_seen = None
            if rest["seen_tool"] != tool or rest["seen_args"] != args:
                strict_seen = reader.strict_reading(rest["seen_tool"], rest["seen_args"], cwd)
            info = classify_row(rest, strict_raw, strict_seen)
            info.update(rule=rest["rule"], verdict=rest["verdict"], basis=rest["basis"],
                        seen_differs=strict_seen is not None,
                        values=[{"value": i["value"][:300], "type": i["type"], "prov": i["prov"], "in_call": i["in_call"],
                                 "around": i["around"][:600]} for i in rest["values"]][:50],
                        strict_hosts=sorted(set(strict_raw["hosts"]) | set(strict_seen["hosts"] if strict_seen else []))[:50],
                        undecided=strict_raw["undecided"] + (strict_seen["undecided"] if strict_seen else []))
            rec["ch"] = info
            rec["preview"] = _preview(args)          # PRIVATE
    _write(rec)


# ------------------------------------------------------------------ install

def install() -> None:
    if _INSTALLED[0]:
        return
    _INSTALLED[0] = True
    from kavach.coordinator import Coordinator
    from kavach.ministers import channel_taint as ct
    from kavach.ministers.channel import ChannelMinister

    real_prov, real_check, real_eval = ct.check_provenance, ChannelMinister.check, Coordinator.evaluate

    def check_provenance(*a, **k):
        r = real_prov(*a, **k)
        _TL.records = r[1]
        return r

    def check(self, call):
        _TL.records = None
        result = real_check(self, call)
        try:
            if result.verdict != "ALLOW":
                _LAST[call.session_id] = _rested_on(self, call, result, getattr(_TL, "records", None))
            else:
                _LAST.pop(call.session_id, None)
        except Exception as exc:              # the probe never changes what the minister returns
            _LAST[call.session_id] = {"probe_error": "probe raised " + type(exc).__name__}
        return result

    def evaluate(self, call):
        dec = real_eval(self, call)
        try:
            _record(call, dec)
        except Exception as exc:
            try:
                _write({"probe_error": type(exc).__name__, "v": getattr(dec, "verdict", None)})
            except Exception:
                pass
        return dec

    ct.check_provenance = check_provenance
    ChannelMinister.check = check
    Coordinator.evaluate = evaluate
