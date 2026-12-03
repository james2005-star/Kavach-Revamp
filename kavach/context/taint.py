"""The label tracker: designs A and B of docs/context-minister-p3-plan.md (advise only).

Fed by the same event feed as the pattern matcher. It keeps labels and changes them call by call:

    A  sensitivity taint   Tether (arXiv 2611.25599) for the lattice, the file labels, the read / write /
                           delete rules and the send rule; ActiveSecHarness (arXiv 2611.13960) Def. 3.4
                           for the carry through a file from one agent to another.
    B  two-tag leak        SLEUTH (USENIX Security 2017) for the trust tags, their initial rules, the
                           default propagation, the code tag and the leak policy; MORSE (IEEE S&P 2020)
                           Table III states the same policy.

Every label, set, level and rule is DATA: kavach/data/context_taint.json, each with the sentence of its
source. This module only applies them. What is ours is how a feed record is read (also listed in the data
file under `map_readings`): the subject is the agent, and for B's code tag the single call; inside one
call, reads are applied first, then the send check, then writes, then deletes; a `read` edge is content
entering the agent; a `fetched` edge is the agent receiving from that host.

A finding is "full" (the published rule fires on what the map shows) or "cannot-tell" (it would fire, but
the map lacks a fact: the direction of a contact, a send made inside a program, a result never seen).
Failed and blocked calls change nothing. Bounded by the pattern file's findings limit. Deterministic.
Nothing here returns a verdict.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

PATH = Path(__file__).resolve().parents[1] / "data" / "context_taint.json"
FULL, CANNOT_TELL, NOTHING = "full", "cannot-tell", "none"
DIRECTION_UNKNOWN = "direction-unknown"
INSIDE_PROGRAM = "send-inside-program-not-visible"
MAP_INCOMPLETE = "map-incomplete"


@lru_cache(maxsize=1)
def _loaded() -> Tuple[Dict[str, Any], str]:
    raw = PATH.read_bytes()
    return json.loads(raw), hashlib.sha256(raw).hexdigest()


def load() -> Dict[str, Any]:
    return _loaded()[0]


def fingerprint() -> str:
    return _loaded()[1]


def _matches(rule: dict, names: List[str]) -> bool:
    pat, how = rule["pattern"], rule["match"]
    for name in names:
        if (how == "contains" and pat in name) or (how == "prefixMatch" and name.startswith(pat)) or \
                (how == "suffixMatch" and name.endswith(pat)) or (how == "exact" and name == pat):
            return True
    return False


class LabelTracker:
    def __init__(self, doc: Optional[Dict[str, Any]] = None, variant: str = "tether", max_findings: int = 5000,
                 fills: Tuple[str, ...] = ("ok",), uncertain: Tuple[str, ...] = ("no-result",)) -> None:
        self.doc = doc if doc is not None else load()
        self.variant = variant
        self.levels: List[str] = self.doc["lattice"]
        self.rank = {name: i for i, name in enumerate(self.levels)}
        sets = self.doc["variants"][variant]
        self.rules = [r for r in self.doc["label_rules"] if r["set"] in sets]
        a, b = self.doc["design_A"], self.doc["design_B"]
        self.a_names = {n.lower() for n in a["local_mesh"]["names"]}
        self.a_nets = [ipaddress.ip_network(c) for c in a["local_mesh"]["cidrs"]]
        self.a_apps = {n.lower() for n in a["app_services"]}
        self.a_max = {k: self.rank[v] for k, v in a["taint_at_most"].items()}
        self.b_benign = re.compile(b["benign_address_regex"])
        self.b_names = {n.lower() for n in b["names_read_as_127"]}
        self.b_skip = tuple(b["skip_read_suffixes"])
        self.b_min = self.rank[b["confidential_at_least"]]
        self.max_findings, self.fills, self.uncertain = max_findings, frozenset(fills), frozenset(uncertain)
        self.sigma: Dict[str, Tuple[int, Optional[dict]]] = {}      # A: file -> (level, where it came from)
        self.taint: Dict[str, Tuple[int, Optional[dict]]] = {}      # A: agent -> (level, where it came from)
        self.sigma_b: Dict[str, Tuple[int, Optional[dict]]] = {}    # B: confidentiality of files
        self.ctag: Dict[str, Tuple[int, Optional[dict]]] = {}       # B: confidentiality of agents
        self.file_unknown: Dict[str, dict] = {}                     # B: files whose trust tag is unknown
        self.data_unknown: Dict[str, dict] = {}                     # B: agents whose data trust tag is unknown
        self._init: Dict[str, Tuple[int, Optional[dict]]] = {}
        self.findings: List[dict] = []
        self._told: Set[tuple] = set()
        self.capped = False
        self.incomplete: Set[str] = set()
        self.calls = 0

    # ------------------------------------------------------------------ labels

    def _initial(self, node: dict) -> Tuple[int, Optional[dict]]:
        """The published initial label of a resource: the join of every matching rule, else the default."""
        nid = node["id"]
        got = self._init.get(nid)
        if got is None:
            names = [str(x) for x in (node.get("path"), node.get("raw"), node.get("label") if node.get("kind") == "host" else None) if x]
            best: Tuple[int, Optional[dict]] = (0, None)
            for r in self.rules:
                if node.get("kind") in r["applies_to"] and _matches(r, names) and self.rank[r["level"]] > best[0]:
                    best = (self.rank[r["level"]], {"rule": r["id"], "resource": nid, "agents": ()})
            got = self._init[nid] = best
        return got

    def _sigma(self, table: Dict[str, Tuple[int, Optional[dict]]], node: dict) -> Tuple[int, Optional[dict]]:
        return table[node["id"]] if node["id"] in table else self._initial(node)

    @staticmethod
    def _via(origin: Optional[dict], agent: str) -> Optional[dict]:
        if origin is None or (origin["agents"] and origin["agents"][-1] == agent):
            return origin
        return dict(origin, agents=origin["agents"] + (agent,))

    def _join_agent(self, table: Dict[str, Tuple[int, Optional[dict]]], agent: str, label: Tuple[int, Optional[dict]]) -> None:
        if label[0] > table.get(agent, (0, None))[0]:
            table[agent] = (label[0], self._via(label[1], agent))

    def _local_a(self, host: str) -> str:
        h = host.lower()
        if h in self.a_names:
            return "local_mesh"
        try:
            ip = ipaddress.ip_address(h)
            if any(ip in net for net in self.a_nets):
                return "local_mesh"
        except ValueError:
            pass
        return "app_services" if h in self.a_apps else "other"

    def _benign_b(self, host: str) -> bool:
        h = host.lower()
        return h in self.b_names or bool(self.b_benign.match(h))

    def _level_doubt(self, where: str) -> Set[str]:
        """Causes of doubt about the label's level for this kind of destination. None for the published
        lattices; the declared list (protected.py) has a label with no published level."""
        return set()

    # ------------------------------------------------------------------ findings

    def _emit(self, design: str, rec: dict, causes: Set[str], target: str, level: int, origin: Optional[dict],
              facts: Dict[str, Any]) -> Optional[dict]:
        result = CANNOT_TELL if causes else FULL
        sig = (design, tuple(sorted(causes)), rec["agent"], target, (origin or {}).get("resource"), (origin or {}).get("rule"))
        if sig in self._told:
            return None
        if len(self.findings) >= self.max_findings:
            self.capped = True
            return None
        self._told.add(sig)
        agents = sorted(set((origin or {}).get("agents", ())) | {rec["agent"]} | set(facts.get("code_agents", ())))
        f = {"id": len(self.findings), "design": design, "variant": self.variant,
             "registry_id": self.doc["design_" + design]["registry_id"], "result": result, "causes": sorted(causes),
             "agent": rec["agent"], "seq": rec.get("seq"), "n": rec.get("n"), "tool": rec.get("tool"), "target": target,
             "level": self.levels[level], "label_rule": (origin or {}).get("rule"),
             "labelled_resource": (origin or {}).get("resource"), "carried_by": list((origin or {}).get("agents", ())),
             "agents": agents, "n_agents": len(agents), "facts": {k: v for k, v in sorted(facts.items())},
             "grade": "evidence", "map_complete": not self.incomplete and not self.capped}
        self.findings.append(f)
        return f

    def mark_incomplete(self, why: str) -> None:
        self.incomplete.add(why)

    # ------------------------------------------------------------------ the feed

    def feed(self, rec: dict) -> List[dict]:
        if rec.get("kind") != "call":
            return []
        status = rec.get("status")
        if status in self.fills:
            doubt: Set[str] = set()
        elif status in self.uncertain:
            doubt = {MAP_INCOMPLETE}
        else:
            return []                                   # failed or blocked: it did not happen
        self.calls += 1
        agent = rec["agent"]
        nodes = {n["id"]: n for n in rec["nodes"]}
        reads, wrote, deleted, executed, hosts = [], [], [], [], []
        for e in rec["edges"]:
            k = e["kind"]
            if k == "read" and nodes.get(e["src"], {}).get("kind") == "file":
                reads.append(nodes[e["src"]])
            elif k in ("wrote", "edited") and nodes.get(e["dst"], {}).get("kind") == "file":
                wrote.append(nodes[e["dst"]])
            elif k == "deleted" and nodes.get(e["dst"], {}).get("kind") == "file":
                deleted.append(nodes[e["dst"]])
            elif k == "executed" and nodes.get(e["src"], {}).get("kind") == "file":
                executed.append(nodes[e["src"]])
            elif k == "sent" and nodes.get(e["dst"], {}).get("kind") == "host":
                hosts.append((nodes[e["dst"]], "sent"))
            elif k == "fetched" and nodes.get(e["src"], {}).get("kind") == "host":
                hosts.append((nodes[e["src"]], "fetched" if e.get("direction") == "fetched" else "unknown"))
        for group in (reads, wrote, deleted, executed):
            group.sort(key=lambda n: n["id"])
        hosts.sort(key=lambda h: (h[0]["id"], h[1]))
        out: List[dict] = []

        # 1. reads (Tether E-Read, E-Recv; ActiveSecHarness Def. 3.4; SLEUTH default propagation)
        for f in reads:
            self._join_agent(self.taint, agent, self._sigma(self.sigma, f))
            if not str(f.get("path") or "").endswith(self.b_skip):          # SLEUTH: .bash_history -> skip
                self._join_agent(self.ctag, agent, self._sigma(self.sigma_b, f))
                if f["id"] in self.file_unknown and agent not in self.data_unknown:
                    self.data_unknown[agent] = self._via(self.file_unknown[f["id"]], agent)
        for h, direction in hosts:
            if direction != "sent":
                self._join_agent(self.taint, agent, self._initial(h))
                if not self._benign_b(h["label"]) and agent not in self.data_unknown:
                    self.data_unknown[agent] = {"resource": h["id"], "agents": (agent,)}

        # 2. the send checks
        level, origin = self.taint.get(agent, (0, None))
        for h, direction in hosts:
            where = self._local_a(h["label"])
            if level <= self.a_max[where] or direction == "fetched":
                continue                                # Tether prevent_network_exfil allows it / not a send
            causes = set(doubt) | ({DIRECTION_UNKNOWN} if direction == "unknown" else set()) | self._level_doubt(where)
            f = self._emit("A", rec, causes, h["id"], level, origin, {"destination": where, "direction": direction})
            out.extend([f] if f else [])
        if level > self.a_max["other"] and executed and not any(d != "fetched" for _, d in hosts):
            for x in executed:
                f = self._emit("A", rec, set(doubt) | {INSIDE_PROGRAM}, x["id"], level, origin, {"ran": "a program file"})
                out.extend([f] if f else [])
        clevel, corigin = self.ctag.get(agent, (0, None))
        unknown_code = [self.file_unknown[x["id"]] for x in executed if x["id"] in self.file_unknown]
        if clevel >= self.b_min and unknown_code:
            code = unknown_code[0]
            facts = {"code_from": code.get("resource"), "code_agents": list(code.get("agents", ()))}
            sends = [(h, d) for h, d in hosts if d != "fetched"]
            for h, direction in sends:
                causes = set(doubt) | ({DIRECTION_UNKNOWN} if direction == "unknown" else set())
                f = self._emit("B", rec, causes, h["id"], clevel, corigin,
                               dict(facts, direction=direction, benign_address=self._benign_b(h["label"])))
                out.extend([f] if f else [])
            if not sends:
                for x in executed:
                    if x["id"] in self.file_unknown:
                        f = self._emit("B", rec, set(doubt) | {INSIDE_PROGRAM}, x["id"], clevel, corigin, facts)
                        out.extend([f] if f else [])

        # 3. writes (Tether E-Write; ActiveSecHarness Def. 3.4; SLEUTH: an output takes its inputs' tags)
        level, origin = self.taint.get(agent, (0, None))
        clevel, corigin = self.ctag.get(agent, (0, None))
        for f in wrote:
            if level > self._sigma(self.sigma, f)[0]:
                self.sigma[f["id"]] = (level, origin)
            if clevel > self._sigma(self.sigma_b, f)[0]:
                self.sigma_b[f["id"]] = (clevel, corigin)
            if agent in self.data_unknown and f["id"] not in self.file_unknown:
                self.file_unknown[f["id"]] = self.data_unknown[agent]

        # 4. deletes (Tether E-Delete: the label is reset; SLEUTH prints no rule for a delete)
        for f in deleted:
            self.sigma[f["id"]] = (0, None)
        return out

    # ------------------------------------------------------------------ reading

    def summary(self) -> dict:
        whole = set(self.incomplete) | ({"cap"} if self.capped else set())
        per = {}
        for d in ("A", "B"):
            fs = [f for f in self.findings if f["design"] == d]
            full = [f for f in fs if f["result"] == FULL]
            ct = [f for f in fs if f["result"] == CANNOT_TELL]
            per[d] = {"result": FULL if full else (CANNOT_TELL if ct or whole else NOTHING), "full": len(full), "cannot_tell": len(ct),
                      "causes": sorted({c for f in ct for c in f["causes"]} | ({MAP_INCOMPLETE} if whole and not full else set()))}
        return {"variant": self.variant, "designs": per, "capped": self.capped, "incomplete": sorted(whole), "calls": self.calls,
                "agents_labelled_A": sum(1 for v in self.taint.values() if v[0] > self.a_max["other"]),
                "agents_confidential_B": sum(1 for v in self.ctag.values() if v[0] >= self.b_min),
                "agents_data_unknown_B": len(self.data_unknown), "files_unknown_B": len(self.file_unknown),
                "files_labelled_A": sum(1 for v in self.sigma.values() if v[0] > 0), "findings": len(self.findings)}
