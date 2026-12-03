"""Read-only queries over the generated knowledge graph file. Information only.

The answers are lists of ids and counts copied from the graph. This module returns no verdict, raises
no alert and reads no environment switch. It imports nothing from ``kavach``.

The core uses the standard library only. ``KG.to_networkx()`` gives the same graph as a NetworkX
``MultiDiGraph`` when NetworkX (3-clause BSD) is installed; it is optional.
"""
from __future__ import annotations

import json
from collections import defaultdict, deque
from pathlib import Path

DEFAULT_GRAPH = Path(__file__).resolve().parent / "data" / "kg_v1.json"
RULE_LINK_TYPES = ("direct", "via-sigma-tag", "via-atomic-test")
WEAKER_LINK_TYPES = ("via-sigma-tag", "via-atomic-test")


def _tech(t: str) -> str:
    return t if t.startswith("technique:") else "technique:" + t


def _rule(r: str) -> str:
    return r if r.startswith("rule:") else "rule:" + r


class KG:
    def __init__(self, data: dict) -> None:
        self.data = data
        self.meta = data["graph"]
        self.nodes = {n["id"]: n for n in data["nodes"]}
        self.edges = data["edges"]
        self._out = defaultdict(lambda: defaultdict(list))
        self._in = defaultdict(lambda: defaultdict(list))
        for e in self.edges:
            self._out[e["type"]][e["source"]].append(e)
            self._in[e["type"]][e["target"]].append(e)
        self._steps = defaultdict(list)
        for n in data["nodes"]:
            if n["kind"] == "step":
                self._steps[n["chain"]].append(n["id"])

    @classmethod
    def load(cls, path: Path | str = DEFAULT_GRAPH) -> "KG":
        with open(path, encoding="utf-8") as fh:
            return cls(json.load(fh))

    # -------------------------------------------------------------------------------- basic walks
    def out(self, node: str, etype: str) -> list[dict]:
        return list(self._out[etype].get(node, ()))

    def into(self, node: str, etype: str) -> list[dict]:
        return list(self._in[etype].get(node, ()))

    def chains(self) -> list[str]:
        return sorted(n for n, d in self.nodes.items() if d["kind"] == "chain")

    def steps_of(self, chain: str) -> list[str]:
        return sorted(self._steps.get(chain, ()))

    def step_technique(self, step: str) -> str | None:
        es = self._out["uses-technique"].get(step)
        return es[0]["target"] if es else None

    def parents(self, technique: str) -> list[str]:
        """Techniques this one is a stated sub-technique of."""
        return sorted(e["target"] for e in self._out["subtechnique-of"].get(_tech(technique), ()))

    def subtechniques(self, technique: str) -> list[str]:
        return sorted(e["source"] for e in self._in["subtechnique-of"].get(_tech(technique), ()))

    def with_subtechniques(self, techniques) -> set[str]:
        out = set()
        for t in techniques:
            out.add(_tech(t))
            out.update(self.subtechniques(t))
        return out

    def reachable(self, step: str) -> set[str]:
        """Steps reachable from ``step`` by one or more stated ``leads-to`` edges."""
        seen: set[str] = set()
        todo = deque(e["target"] for e in self._out["leads-to"].get(step, ()))
        while todo:
            s = todo.popleft()
            if s in seen:
                continue
            seen.add(s)
            todo.extend(e["target"] for e in self._out["leads-to"].get(s, ()))
        return seen

    # ---------------------------------------------------------------------------------- query 1
    def techniques_for_rule(self, rule_id: str, link_types=RULE_LINK_TYPES) -> list[dict]:
        """Which techniques a rule maps to, with the link type and the source of each link."""
        rows = []
        for lt in link_types:
            for e in self._out[lt].get(_rule(rule_id), ()):
                t = self.nodes[e["target"]]
                rows.append({"technique": e["target"][len("technique:"):], "name": t["name"],
                             "link_type": lt, "src": e["src"]})
        return sorted(rows, key=lambda r: (r["technique"], r["link_type"]))

    def rule_link_summary(self) -> dict:
        """How many rules have a direct link, only a weaker link, or none."""
        direct, weaker, none = [], [], []
        for rid in sorted(n for n, d in self.nodes.items() if d["kind"] == "rule"):
            if self._out["direct"].get(rid):
                direct.append(rid)
            elif any(self._out[lt].get(rid) for lt in WEAKER_LINK_TYPES):
                weaker.append(rid)
            else:
                none.append(rid)
        return {"direct": direct, "only_weaker": weaker, "none": none}

    def covered_techniques(self, rule_ids, link_types=("direct",)) -> set[str]:
        out = set()
        for r in rule_ids:
            for lt in link_types:
                out.update(e["target"] for e in self._out[lt].get(_rule(r), ()))
        return out

    # ---------------------------------------------------------------------------------- query 2
    def chains_with_technique(self, technique: str, include_subtechniques: bool = False) -> list[dict]:
        """Which chains contain a step labelled with this technique."""
        wanted = self.with_subtechniques([technique]) if include_subtechniques else {_tech(technique)}
        hits = defaultdict(list)
        for t in wanted:
            for e in self._in["uses-technique"].get(t, ()):
                hits[self.nodes[e["source"]]["chain"]].append(e["source"])
        return [{"chain": c, "name": self.nodes[c]["name"], "steps": sorted(hits[c])} for c in sorted(hits)]

    # ---------------------------------------------------------------------------------- query 3
    def coverage(self, rule_ids, link_types=("direct",), parent_match: bool = True, min_k: int = 0) -> list[dict]:
        """For a set of rules: per chain, k of n technique-labelled steps covered, and their stated order.

        n = steps of the chain that state a technique (``technique_stated``), whether or not the stated
            text is an id found in the official files (those that are not can never be covered).
        k = those whose technique is linked from one of the rules through ``link_types``. With
            ``parent_match`` a step on a stated sub-technique of a linked technique also counts.
        order = pairs (a, b) of covered steps where b is reachable from a by ``leads-to`` edges.
        """
        cov = self.covered_techniques(rule_ids, link_types)
        rows = []
        for c in self.chains():
            labelled, covered = [], []
            for s in self.steps_of(c):
                if not self.nodes[s].get("technique_stated"):
                    continue
                labelled.append(s)
                t = self.step_technique(s)
                if t is None:
                    continue
                if t in cov:
                    covered.append({"step": s, "technique": t[len("technique:"):], "match": "exact"})
                elif parent_match:
                    ps = [p for p in self.parents(t) if p in cov]
                    if ps:
                        covered.append({"step": s, "technique": t[len("technique:"):],
                                        "match": "sub-technique-of:" + ps[0][len("technique:"):]})
            if len(covered) < min_k:
                continue
            ids = [x["step"] for x in covered]
            order = sorted((a, b) for a in ids for b in self.reachable(a) & set(ids) if a != b)
            rows.append({"chain": c, "name": self.nodes[c]["name"], "k": len(covered), "n": len(labelled),
                         "covered": covered, "order": [list(p) for p in order],
                         "distinct_techniques": len({x["technique"] for x in covered})})
        return rows

    def chains_with_path(self, from_techniques, to_techniques, include_subtechniques: bool = True) -> list[dict]:
        """Chains with a stated leads-to path from a step on one technique set to a step on another."""
        src = self.with_subtechniques(from_techniques) if include_subtechniques else {_tech(t) for t in from_techniques}
        dst = self.with_subtechniques(to_techniques) if include_subtechniques else {_tech(t) for t in to_techniques}
        rows = []
        for c in self.chains():
            steps = self.steps_of(c)
            a_steps = [s for s in steps if self.step_technique(s) in src]
            b_steps = {s for s in steps if self.step_technique(s) in dst}
            pairs = sorted((a, b) for a in a_steps for b in self.reachable(a) & b_steps if a != b)
            if pairs:
                rows.append({"chain": c, "name": self.nodes[c]["name"], "paths": [list(p) for p in pairs]})
        return rows

    # ------------------------------------------------------------------------------ optional view
    def to_networkx(self):
        import networkx as nx  # optional; 3-clause BSD

        g = nx.MultiDiGraph(**{k: v for k, v in self.meta.items() if k in ("schema", "about")})
        for n in self.data["nodes"]:
            g.add_node(n["id"], **{k: v for k, v in n.items() if k != "id"})
        for e in self.edges:
            g.add_edge(e["source"], e["target"], key=e["type"],
                       **{k: v for k, v in e.items() if k not in ("source", "target")})
        return g
