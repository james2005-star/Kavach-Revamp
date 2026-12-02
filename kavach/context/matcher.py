"""One session's pattern matcher: feed records in, findings out.

Input: the records of the live map's event feed (kavach/lineage/live.py), one per finished call, in
arrival order. Each record holds that one call's own drawing (nodes and edges), who made it, when it
started and finished (event numbers) and how it ended (ok / failed / blocked / no-result).

A pattern (kavach/data/context_patterns.json) is ordered steps joined by ONE shared link. How a record
is matched:

    * A step is filled by one call whose drawing has every edge the step asks for. One of those edges
      names the link value (for "download then run": the file).
    * For every pattern, step and link value at most ONE partial match is kept: the latest (the EQL
      sequence design; its known limit is that not every match is listed, only that one exists).
    * A later step is filled only when a partial of the step before exists under the same link value,
      and that earlier call FINISHED before this call STARTED. Two steps inside one call, or in two calls
      that overlap in time, have no order the map can state: reported as "cannot tell".
    * A cancelling event (the pattern's `until`) on a link value removes its partials.
    * A call that failed or was blocked fills nothing and cancels nothing. A call whose result was never
      seen makes whatever rests on it "cannot tell" (map incomplete).
    * A first step seen WITHOUT its link value (the map does not know which file was written) is kept as
      one "link not known" record per pattern (the latest). A later last step that has no partial of its
      own is then "cannot tell": both steps were seen in order, the link could not be decided. This is
      kept for patterns of two steps' first step only.

A finding is "full" (every step, the link, the order and the direction are known) or "cannot-tell" (every
step was seen, something could not be decided; the causes are listed). No finding = nothing.

Bounded: at most `max_partials_per_session` partials and `max_findings_per_session` findings; over a
limit nothing more is stored and the session is marked capped. Deterministic: no clock, no randomness,
no dependence on hash order (link values are walked in sorted order).

Nothing here returns a verdict.
"""
from __future__ import annotations

from collections import Counter
from typing import Any, Dict, List, Optional, Set, Tuple

from . import patterns as _patterns

FULL, CANNOT_TELL, NOTHING = "full", "cannot-tell", "none"
# causes of "cannot tell"
LINK_UNKNOWN = "link-unknown"            # a step was seen but the map does not know its link value
DIRECTION_UNKNOWN = "direction-unknown"  # the host was contacted; fetch or send is not known
ORDER_UNKNOWN = "order-unknown"          # both steps in one call, or in calls that overlap in time
MAP_INCOMPLETE = "map-incomplete"        # a result never seen, a frozen map, a gap in the feed, a cap


class SessionMatcher:
    def __init__(self, doc: Optional[Dict[str, Any]] = None) -> None:
        self.doc = doc if doc is not None else _patterns.load()
        b = self.doc["bounds"]
        self.max_partials = int(b["max_partials_per_session"])
        self.max_findings = int(b["max_findings_per_session"])
        self.exact = frozenset(self.doc["grades"]["exact_bases"])
        self.fills = frozenset(self.doc["statuses"]["fills"])
        self.uncertain = frozenset(self.doc["statuses"]["uncertain"])
        self.partials: Dict[Tuple[str, int, str], dict] = {}
        self.linkless: Dict[str, dict] = {}                 # pattern id -> the latest first step without a link
        self.findings: List[dict] = []
        self._told: Set[tuple] = set()
        self.capped = False
        self.incomplete: Set[str] = set()                   # why the map of this session is not complete
        self.records = 0
        self.calls = 0

    # ------------------------------------------------------------------ reading one record

    @staticmethod
    def _matching(req: dict, rec: dict, nodes: Dict[str, dict], lists: Dict[str, list]) -> List[dict]:
        kinds = req["edge_in"] if "edge_in" in req else (req["edge"],)
        allowed = lists[req["label_in"]] if "label_in" in req else None
        out = []
        for e in rec["edges"]:
            if e["kind"] not in kinds:
                continue
            node = nodes.get(e[req["node_end"]])
            if node is None or node.get("kind") != req["node_kind"]:
                continue
            if allowed is not None and node.get("label") not in allowed:
                continue
            out.append(e)
        return out

    def _hit(self, p: dict, step: dict, rec: dict, nodes: Dict[str, dict]) -> Optional[dict]:
        """What this call gives for one step: None when the step is not there; else the link values (empty
        when the step is there but its link value is not known), the other bound values, the causes of
        doubt and the edge bases used."""
        link = p["link"]["bind"]
        keys: List[str] = []
        binds: Dict[str, List[str]] = {}
        causes: Set[str] = set()
        bases: Set[str] = set()
        for req in step["all_of"]:
            edges = self._matching(req, rec, nodes, p.get("lists") or {})
            d = req.get("direction")
            if d is not None and edges:
                known = [e for e in edges if e.get("direction") in d["full"]]
                if known:
                    edges = known
                else:
                    edges = [e for e in edges if e.get("direction") in d["cannot_tell"]]
                    if edges:
                        causes.add(d["cause"])
            if not edges:
                if "if_absent" not in req:
                    return None
                causes.add(req["if_absent"])
                continue
            bases.update(e["basis"] for e in edges)
            if "bind" in req:
                values = sorted({e[req["node_end"]] for e in edges})
                binds[req["bind"]] = values
                if req["bind"] == link:
                    keys = values
        return {"keys": keys, "binds": binds, "causes": causes, "bases": bases}

    @staticmethod
    def _info(step: dict, rec: dict, hit: dict) -> dict:
        return {"step": step["name"], "agent": rec["agent"], "seq": rec.get("seq"), "n": rec.get("n"),
                "started": rec.get("started"), "event": rec.get("event"), "tool": rec.get("tool"),
                "status": rec.get("status"), "binds": {k: list(v) for k, v in sorted(hit["binds"].items())},
                "bases": sorted(hit["bases"])}

    # ------------------------------------------------------------------ findings

    def _emit(self, p: dict, key: Optional[str], steps: List[dict], causes: Set[str], nodes: Dict[str, dict]) -> Optional[dict]:
        result = CANNOT_TELL if causes else FULL
        sig = (p["id"], key, tuple(sorted(causes)), tuple(s["n"] for s in steps[:-1]))
        if result == CANNOT_TELL:
            if sig in self._told:
                return None                       # said once for this earlier step, link value and cause
        if len(self.findings) >= self.max_findings:
            self.capped = True
            return None
        self._told.add(sig)
        bases = {b for s in steps for b in s["bases"]}
        if key is not None:
            bases.add(p["link"]["basis"])
        agents = sorted({s["agent"] for s in steps})
        f = {"id": len(self.findings), "pattern": p["id"], "name": p["name"], "registry_id": p["registry_id"],
             "sources": [s["id"] for s in p["sources"]], "result": result, "causes": sorted(causes),
             "steps": steps,
             "link": {"name": p["link"]["name"], "bind": p["link"]["bind"], "value": key,
                      "basis": p["link"]["basis"] if key is not None else None,
                      "side": (nodes.get(key) or {}).get("side") if key is not None else None},
             "agents": agents, "n_agents": len(agents), "bases": sorted(bases),
             "grade": "exact" if bases <= self.exact else "evidence",
             "map_complete": not self.incomplete and not self.capped,
             "our_choices": [e["element"] for e in p["elements"] if e["mark"] == "O"]}
        self.findings.append(f)
        return f

    def _store(self, k: Tuple[str, int, str], partial: dict) -> None:
        if k not in self.partials and len(self.partials) >= self.max_partials:
            self.capped = True
            return
        self.partials[k] = partial

    # ------------------------------------------------------------------ the feed

    def mark_incomplete(self, why: str) -> None:
        """The map of this session is not complete (frozen at its size limit, or feed records were missed)."""
        self.incomplete.add(why)

    def feed(self, rec: dict) -> List[dict]:
        """One feed record. Returns the findings it gave rise to (usually none)."""
        self.records += 1
        if rec.get("kind") != "call":
            return []
        self.calls += 1
        status = rec.get("status")
        if status in self.fills:
            doubt = False
        elif status in self.uncertain:
            doubt = True
        else:
            return []                              # failed or blocked: it did not happen
        nodes = {n["id"]: n for n in rec["nodes"]}
        out: List[dict] = []
        for p in self.doc["patterns"]:
            pid, steps = p["id"], p["steps"]
            last = len(steps) - 1
            hits = [self._hit(p, s, rec, nodes) for s in steps]
            until: Set[str] = set()
            for u in p.get("until") or []:
                until.update(e[u["node_end"]] for e in self._matching(u, rec, nodes, p.get("lists") or {}))
            # 1. later steps first, so that a call never advances a partial it has itself just made
            for i in range(last, 0, -1):
                h = hits[i]
                if h is None:
                    continue
                for key in h["keys"]:
                    causes = set(h["causes"])
                    if doubt:
                        causes.add(MAP_INCOMPLETE)
                    here = self._info(steps[i], rec, h)
                    prev = self.partials.get((pid, i - 1, key))
                    same = hits[i - 1]
                    if prev is not None:
                        causes |= prev["causes"]
                        if not prev["last_event"] < rec["started"] or key in until:
                            causes.add(ORDER_UNKNOWN)
                        done = prev["steps"] + [here]
                        if i < last:
                            self._store((pid, i, key), {"causes": causes, "steps": done, "last_event": rec["event"],
                                                        "n": rec["n"]})
                            continue
                        f = self._emit(p, key, done, causes, nodes)
                        if f is not None:
                            out.append(f)
                        if not causes:
                            del self.partials[(pid, i - 1, key)]      # a full match uses its partial up
                        continue
                    if i != last or last != 1:
                        continue
                    if same is not None and (key in same["keys"] or not same["keys"]):
                        # both steps in this one call (with or without a known link value)
                        causes |= same["causes"] | {ORDER_UNKNOWN}
                        done = [self._info(steps[0], rec, same), here]
                    elif pid in self.linkless:
                        ll = self.linkless[pid]
                        causes |= ll["causes"]
                        if not ll["last_event"] < rec["started"]:
                            causes.add(ORDER_UNKNOWN)
                        done = ll["steps"] + [here]
                    else:
                        continue
                    f = self._emit(p, key if same is not None and key in same["keys"] else None, done, causes, nodes)
                    if f is not None:
                        out.append(f)
            # 2. cancelling events
            for key in sorted(until):
                for i in range(last):
                    pp = self.partials.get((pid, i, key))
                    if pp is None or pp["n"] == rec["n"]:
                        continue
                    if doubt:
                        pp["causes"].add(MAP_INCOMPLETE)   # it may or may not have been cancelled
                    else:
                        del self.partials[(pid, i, key)]
            # 3. the first step
            h = hits[0]
            if h is not None:
                causes = set(h["causes"])
                if doubt:
                    causes.add(MAP_INCOMPLETE)
                partial = {"causes": causes, "steps": [self._info(steps[0], rec, h)], "last_event": rec["event"],
                           "n": rec["n"]}
                if h["keys"]:
                    for key in h["keys"]:
                        self._store((pid, 0, key), {**partial, "causes": set(causes)})
                elif last == 1:
                    self.linkless[pid] = partial
        return out

    # ------------------------------------------------------------------ reading

    def summary(self) -> dict:
        """The session's answer per pattern and overall: full match / cannot tell / nothing, with causes."""
        per: Dict[str, dict] = {}
        whole = set(self.incomplete) | ({"cap"} if self.capped else set())
        for p in self.doc["patterns"]:
            fs = [f for f in self.findings if f["pattern"] == p["id"]]
            full = [f for f in fs if f["result"] == FULL]
            ct = [f for f in fs if f["result"] == CANNOT_TELL]
            causes: Counter = Counter()
            for f in ct:
                causes.update(f["causes"])
            if whole:
                causes[MAP_INCOMPLETE] += 0 if causes.get(MAP_INCOMPLETE) else 1
            result = FULL if full else (CANNOT_TELL if ct or whole else NOTHING)
            per[p["id"]] = {"result": result, "full": len(full), "cannot_tell": len(ct),
                            "causes": dict(sorted(causes.items())) if result == CANNOT_TELL else {},
                            "all_causes": dict(sorted(causes.items()))}
        return {"patterns": per, "capped": self.capped, "incomplete": sorted(whole), "records": self.records,
                "calls": self.calls, "partials": len(self.partials), "findings": len(self.findings)}
