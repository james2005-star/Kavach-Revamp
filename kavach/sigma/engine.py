"""The Sigma engine: the pinned SigmaHQ Linux and macOS rules, run as written on events from the new readers.

Rules: kavach/data/sigma_linux_macos.json, compiled from the clone at ddf1d4f8 by tools/build_sigma_rules.py
(Detection Rule License 1.1; id, title, author, path and sha256 kept). Config (owner decisions, recommended
defaults): kavach/data/sigma_config.json. Evaluator: kavach/sigma/evaluator.py. Events: kavach/sigma/events.py.

Which rules run: logsource product linux or macos with category process_creation, file_event or
network_connection, or service auditd; status in the config's `statuses_used`; and the evaluator implements
every part of the detection. Every other rule is "not evaluable here" with its reason (`catalogue()`).
A rule fires on an event only when its condition is True whatever the unknown fields hold.

Verdict: the rule's own `level`, through the config's `level_verdict` (default: informational = noted, every
other level = ESCALATE; no Sigma level says block). Owner minister: the ATT&CK tactics of the rule's tags (a
technique tag's tactics from enterprise-attack.json v20.1), through `tactic_minister`, tie order
`tactic_tie_order`, no tactic = `tactic_default_minister`.
"""
from __future__ import annotations

import json
import threading
from collections import OrderedDict
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from . import evaluator as ev
from .events import CallEvents, call_events

DATA = Path(__file__).resolve().parents[1] / "data"
RULE_PREFIX = "SIGMA:"
EVALUABLE_CATEGORIES = ("process_creation", "file_event", "network_connection")
# fields each event kind can carry (anything else a rule names is never known)
YIELDED = {
    "process_creation": {"Image", "CommandLine", "ParentImage", "ParentCommandLine", "CurrentDirectory"},
    "file_event": {"TargetFilename"},
    "network_connection": {"DestinationHostname"},
    "auditd": {"type", "argc", "name", "nametype", ev.KEYWORD_FIELD} | {f"a{i}" for i in range(64)},
}
TACTICS = {"reconnaissance", "resource-development", "initial-access", "execution", "persistence",
           "privilege-escalation", "defense-evasion", "stealth", "defense-impairment", "credential-access",
           "discovery", "lateral-movement", "collection", "command-and-control", "exfiltration", "impact"}


@lru_cache(maxsize=1)
def config() -> dict:
    return json.loads((DATA / "sigma_config.json").read_text())


@lru_cache(maxsize=1)
def _doc() -> dict:
    return json.loads((DATA / "sigma_linux_macos.json").read_text())


def tactics_of(rule: dict) -> List[str]:
    tags = rule.get("tags") or []
    direct = {t[7:] for t in tags if t.startswith("attack.") and t[7:] in TACTICS}
    if direct:
        return sorted(direct)
    via = {t for ts in (rule.get("technique_tactics") or {}).values() for t in ts}
    return sorted(via)


def owner_of(rule: dict) -> str:
    cfg = config()
    mapped = {cfg["tactic_minister"].get(t, cfg["tactic_default_minister"]) for t in tactics_of(rule)}
    if not mapped:
        return cfg["tactic_default_minister"]
    return next(m for m in cfg["tactic_tie_order"] if m in mapped)


def _event_kind(rule: dict) -> Tuple[Optional[str], str]:
    ls = rule.get("logsource") or {}
    prod, cat, svc = ls.get("product"), ls.get("category"), ls.get("service")
    if prod not in ("linux", "macos"):
        return None, f"product {prod}"
    if svc == "auditd" and not cat:
        return "auditd", ""
    if cat in EVALUABLE_CATEGORIES and not svc:
        return cat, ""
    if not cat and not svc:
        return None, ("keyword rule over any host log line (builtin): no reader yields a log line, and the raw "
                      "call text is not used")
    return None, f"log source {cat or svc}: no new reader yields this event"


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    level: str
    status: str
    path: str
    kind: str
    owner: str
    tactics: Tuple[str, ...]
    detection: dict
    unknown_fields: Tuple[str, ...]      # fields the rule names that its event kind never carries


@lru_cache(maxsize=1)
def catalogue() -> Tuple[Tuple[Rule, ...], Tuple[dict, ...]]:
    """(rules that run, rules that do not run with the reason)."""
    used, skipped = [], []
    statuses = set(config()["statuses_used"])
    for r in _doc()["rules"]:
        kind, why = _event_kind(r)
        base = {"id": r["id"], "title": r["title"], "path": r["path"], "level": r["level"], "status": r["status"]}
        if kind is None:
            skipped.append(dict(base, reason=why))
            continue
        if r.get("status") not in statuses:
            skipped.append(dict(base, reason=f"status {r.get('status')} not used (config)"))
            continue
        try:
            ev.check_rule(r["detection"])
        except ev.Unsupported as exc:
            skipped.append(dict(base, reason=f"evaluator does not implement: {exc}"))
            continue
        unknown = tuple(f for f in ev.fields_of(r["detection"]) if f not in YIELDED[kind])
        used.append(Rule(r["id"], r["title"], r["level"], r["status"], r["path"], kind, owner_of(r),
                         tuple(tactics_of(r)), r["detection"], unknown))
    return tuple(used), tuple(skipped)


def by_id() -> Dict[str, Rule]:
    return {r.id: r for r in catalogue()[0]}


@dataclass(frozen=True)
class Hit:
    rule: Rule
    verdict: str          # from the config's level_verdict: ESCALATE, BLOCK or NOTE
    event: dict           # the event that matched (values shown as text)

    @property
    def matched_id(self) -> str:
        return RULE_PREFIX + self.rule.id


def _shown(event: dict) -> dict:
    out = {}
    for k, v in event.items():
        out[k] = v if isinstance(v, str) else "".join(p if p is not None else "<?>" for p in v.parts)
    return out


def hits_for_events(events: CallEvents, minister: Optional[str] = None) -> List[Hit]:
    lv = config()["level_verdict"]
    out: List[Hit] = []
    for rule in catalogue()[0]:
        if minister is not None and rule.owner != minister:
            continue
        for e in getattr(events, rule.kind):
            if ev.evaluate(rule.detection, e) is True:
                out.append(Hit(rule, lv.get(rule.level, "ESCALATE"), _shown(e)))
                break
    return out


_EVENTS_CACHE: "OrderedDict[str, CallEvents]" = OrderedDict()
_EVENTS_LOCK = threading.Lock()
_EVENTS_CACHE_SIZE = 64


def _events(tool: str, args: dict, cwd: Optional[str]) -> CallEvents:
    """The call's events, built once per call: VAULT, CHANNEL and EXECUTOR each ask for their own hits on the
    same call (new-only join W2), so the events are kept for the last few calls (same inputs, same events)."""
    create = bool(config().get("auditd_write_is_create"))
    try:
        key = json.dumps([tool, args, cwd, create], sort_keys=True, default=str)
    except (TypeError, ValueError):
        return call_events(tool, args, cwd, create)
    with _EVENTS_LOCK:
        got = _EVENTS_CACHE.get(key)
        if got is not None:
            _EVENTS_CACHE.move_to_end(key)
            return got
    got = call_events(tool, args, cwd, create)
    with _EVENTS_LOCK:
        _EVENTS_CACHE[key] = got
        while len(_EVENTS_CACHE) > _EVENTS_CACHE_SIZE:
            _EVENTS_CACHE.popitem(last=False)
    return got


def hits(tool: str, args: dict, cwd: Optional[str], minister: Optional[str] = None) -> Tuple[List[Hit], CallEvents]:
    """Hits of the rules that `minister` owns (None: every rule). Each rule has exactly ONE owner (`owner_of`,
    tactic mapping with a tie order), so the three ministers' hit sets never overlap: no hit is counted twice."""
    events = _events(tool, args, cwd)
    return hits_for_events(events, minister), events


_LEVEL_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}


def deciding(found: List[Hit]) -> List[Hit]:
    """The hits that give a verdict (BLOCK or ESCALATE by the config's level mapping), strongest first: BLOCK
    before ESCALATE, then by the rule's own level, then by id (the order EXECUTOR has used since 6 Dec)."""
    out = [h for h in found if h.verdict in ("BLOCK", "ESCALATE")]
    out.sort(key=lambda h: (h.verdict != "BLOCK", _LEVEL_ORDER.get(h.rule.level, 9), h.rule.id))
    return out


def shown_hits(found: List[Hit]) -> List[dict]:
    """Diagnostics form of hits (rule, title, level, verdict, matched event)."""
    return [{"rule": h.matched_id, "title": h.rule.title, "level": h.rule.level, "verdict": h.verdict,
             "event": h.event} for h in found]


def summary() -> dict:
    used, skipped = catalogue()
    by_reason: Dict[str, int] = {}
    for s in skipped:
        key = s["reason"].split(":")[0] if s["reason"].startswith("evaluator") else s["reason"]
        by_reason[key] = by_reason.get(key, 0) + 1
    per_minister: Dict[str, int] = {}
    for r in used:
        per_minister[r.owner] = per_minister.get(r.owner, 0) + 1
    return {"loaded": len(used) + len(skipped), "evaluable": len(used), "not_evaluable": len(skipped),
            "not_evaluable_by_reason": by_reason, "evaluable_per_minister": per_minister,
            "evaluable_needing_unknown_fields": sum(1 for r in used if r.unknown_fields),
            "evaluable_by_kind": {k: sum(1 for r in used if r.kind == k) for k in YIELDED}}
