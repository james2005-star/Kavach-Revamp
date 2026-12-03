"""Checks on a graph: every item has a source, and every official id really is in the official files.

Used by the tests (marks K1 and K2). These functions only report; they change nothing.
"""
from __future__ import annotations

KNOWN_SOURCES = ("attack", "atlas", "attack-flow", "registry", "sigma", "atomic")
RULE_LINK_TYPES = ("direct", "via-sigma-tag", "via-atomic-test")
EDGE_TYPES = RULE_LINK_TYPES + ("in-tactic", "subtechnique-of", "uses-technique", "leads-to")
NODE_KINDS = ("rule", "technique", "tactic", "chain", "step")


def unsourced_items(data: dict) -> list[str]:
    """Nodes and edges with no usable ``src`` (file from the known list and a non-empty ref)."""
    bad = []
    for n in data["nodes"]:
        s = n.get("src") or {}
        if s.get("file") not in KNOWN_SOURCES or not s.get("ref") or n.get("kind") not in NODE_KINDS:
            bad.append("node " + str(n.get("id")))
    ids = {n["id"] for n in data["nodes"]}
    for e in data["edges"]:
        s = e.get("src") or {}
        if (s.get("file") not in KNOWN_SOURCES or not s.get("ref") or e.get("type") not in EDGE_TYPES
                or e.get("source") not in ids or e.get("target") not in ids):
            bad.append("edge %s -> %s (%s)" % (e.get("source"), e.get("target"), e.get("type")))
    return bad


def unknown_ids(data: dict, official: dict) -> list[str]:
    """Technique, tactic, case-study and flow ids in the graph that are not in ``official``.

    ``official`` = {"techniques": set, "tactics": set, "case_studies": set, "flows": set}, each built
    by the caller straight from the official files.
    """
    bad = []
    for n in data["nodes"]:
        nid, kind = n["id"], n["kind"]
        if kind == "technique" and nid[len("technique:"):] not in official["techniques"]:
            bad.append(nid)
        elif kind == "tactic" and nid[len("tactic:"):] not in official["tactics"]:
            bad.append(nid)
        elif kind == "chain":
            if nid.startswith("chain:atlas:"):
                if nid[len("chain:atlas:"):] not in official["case_studies"]:
                    bad.append(nid)
            elif nid.startswith("chain:af:"):
                if nid[len("chain:af:"):] not in official["flows"]:
                    bad.append(nid)
            else:
                bad.append(nid)
    return bad


def untyped_rule_links(data: dict) -> list[str]:
    """Edges that start at a rule but are not one of the three allowed link types."""
    return ["%s -> %s (%s)" % (e["source"], e["target"], e.get("type")) for e in data["edges"]
            if e["source"].startswith("rule:") and e.get("type") not in RULE_LINK_TYPES]
