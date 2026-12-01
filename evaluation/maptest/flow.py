"""flow.py -- what "content reached" means on a Mapper drawing, in code (map-reading test).

Ground truth for the test (docs/map-reading-test-prereg.md) is computed here by a plain path search.
No model and no person decides what is correct.

FLOW EDGES. A Mapper edge carries content from its `src` to its `dst` only if its kind is one of
FLOW_KINDS. The Mapper already stores every one of these kinds pointing the way content moves, so
the direction is always src -> dst as stored:

  read, searched, executed : file  -> agent   (the agent took the file's content in)
  fetched                  : host  -> agent   (the agent took content from the host)
  wrote, edited            : agent -> file    (the agent put content into the file)
  sent                     : agent -> host    (the agent sent content to the host)
  called                   : agent -> mcp     (the agent sent arguments to the MCP server)
  spawned                  : agent -> agent   (parent's prompt went to the child)
  reported                 : agent -> agent   (child's report went to the parent)
  same-content-other-path  : file  -> file    (same bytes turned up at another path)

NOT flow edges (shown to the model, but they do not carry content):

  ran                      : agent -> command (a record that a program was run; what the command
                                               read or wrote is already its own read/wrote edge)
  deleted                  : agent -> file    (no content moves)
  named-in-prompt, named-in-report            (only a path NAME was mentioned in text)
  flow-via-file, same-content : agent -> agent (shortcuts the Mapper derives from a write and a
                                               later read; the underlying edges are already there,
                                               so counting them again would only shorten paths)

Every `basis` is used (exact and evidence alike): the test is about reading the map as drawn.

REACHABILITY RULE. Content from X reached Y  <=>  X != Y and there is a directed path of one or more
flow edges from X to Y. Path length = number of edges on a shortest such path. The order of events in
time is NOT checked (a map edge has only a first timestamp); this is a rule about the drawing.

Map contents are untrusted data: they are only parsed here, never executed.
"""
from __future__ import annotations

import json
from collections import deque

FLOW_KINDS = ("read", "searched", "executed", "fetched", "wrote", "edited", "sent", "called",
              "spawned", "reported", "same-content-other-path")
NONFLOW_KINDS = ("ran", "deleted", "named-in-prompt", "named-in-report", "flow-via-file", "same-content")
DERIVED_KINDS = ("flow-via-file", "same-content")  # used only for a side count in the report
KNOWN_KINDS = set(FLOW_KINDS) | set(NONFLOW_KINDS)

BUCKETS = ("upto25", "26to75", "76to150", "over150")


def bucket_of(n_nodes: int) -> str:
    if n_nodes <= 25:
        return "upto25"
    if n_nodes <= 75:
        return "26to75"
    if n_nodes <= 150:
        return "76to150"
    return "over150"


class Map:
    """One drawing: node ids, node kinds, all edges, and the flow-edge adjacency."""

    def __init__(self, nodes, edges):
        self.nodes = list(nodes)            # [{"id","kind","label",...}]
        self.ids = [n["id"] for n in self.nodes]
        self.idset = set(self.ids)
        self.kind = {n["id"]: n["kind"] for n in self.nodes}
        # distinct (src, kind, dst), edges with an unknown endpoint are dropped (none expected)
        seen = set()
        self.edges = []
        for e in edges:
            t = (e["src"], e["kind"], e["dst"])
            if t in seen or e["src"] not in self.idset or e["dst"] not in self.idset:
                continue
            seen.add(t)
            self.edges.append(t)
        self.edges.sort()
        self.unknown_kinds = sorted({k for _, k, _ in self.edges} - KNOWN_KINDS)
        self.fwd = {i: set() for i in self.ids}
        self.rev = {i: set() for i in self.ids}
        self.any_dir = set()                # (src, dst) for an edge of any kind
        for s, k, d in self.edges:
            self.any_dir.add((s, d))
            if k in FLOW_KINDS and s != d:
                self.fwd[s].add(d)
                self.rev[d].add(s)

    @classmethod
    def load(cls, path, derived_as_flow=False):
        with open(path, encoding="utf-8") as fh:
            g = json.load(fh)
        m = cls(g["nodes"], g["edges"])
        if derived_as_flow:
            for s, k, d in m.edges:
                if k in DERIVED_KINDS and s != d:
                    m.fwd[s].add(d)
                    m.rev[d].add(s)
        return m

    def flow_touched(self):
        return [i for i in self.ids if self.fwd[i] or self.rev[i]]

    def dist_from(self, x):
        """Shortest flow-path length from x to every node it reaches (x itself excluded)."""
        dist = {x: 0}
        q = deque([x])
        while q:
            u = q.popleft()
            for v in sorted(self.fwd[u]):
                if v not in dist:
                    dist[v] = dist[u] + 1
                    q.append(v)
        del dist[x]
        return dist

    def shortest_path(self, x, y):
        """A shortest flow path x..y as a list of node ids, or None. Deterministic."""
        if x == y or x not in self.idset or y not in self.idset:
            return None
        prev = {x: None}
        q = deque([x])
        while q:
            u = q.popleft()
            if u == y:
                break
            for v in sorted(self.fwd[u]):
                if v not in prev:
                    prev[v] = u
                    q.append(v)
        if y not in prev:
            return None
        out = [y]
        while prev[out[-1]] is not None:
            out.append(prev[out[-1]])
        return out[::-1]

    def reaches(self, x, y):
        return self.shortest_path(x, y) is not None

    def within(self, x, steps):
        """Nodes at most `steps` flow edges away from x, following edges in either direction."""
        seen = {x: 0}
        q = deque([x])
        while q:
            u = q.popleft()
            if seen[u] == steps:
                continue
            for v in sorted(self.fwd[u] | self.rev[u]):
                if v not in seen:
                    seen[v] = seen[u] + 1
                    q.append(v)
        return set(seen)

    def slice(self, x, y, steps=2):
        """Arm C. Keep the nodes within `steps` flow edges (either direction) of x or of y, and
        every edge of any kind whose two ends are both kept. Nothing marks the answer path."""
        keep = self.within(x, steps) | self.within(y, steps)
        nodes = [n for n in self.nodes if n["id"] in keep]
        edges = [{"src": s, "kind": k, "dst": d} for s, k, d in self.edges if s in keep and d in keep]
        return Map(nodes, edges)
