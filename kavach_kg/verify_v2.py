"""Checks on the v2 graph. These functions only report; they change nothing.

Same idea as ``verify.py`` (v1, left unchanged): every item has a source from a known list, and every
official id is in the official files. The caller builds ``official`` straight from those files.
"""
from __future__ import annotations

KNOWN_SOURCES = ("attack", "atlas", "attack-flow", "registry", "sigma", "atomic", "capec", "cwe", "car")
NODE_KINDS = ("rule", "technique", "tactic", "chain", "step", "detection-strategy", "analytic",
              "data-component", "mitigation", "attack-pattern", "weakness", "car-analytic", "sigma-rule",
              "atomic-test")
V1_RULE_LINK_TYPES = ("direct", "via-sigma-tag", "via-atomic-test")
V2_RULE_CITATION_TYPES = ("cites-cwe", "cites-sigma-rule", "cites-atomic-test")
EDGE_TYPES = V1_RULE_LINK_TYPES + V2_RULE_CITATION_TYPES + (
    "in-tactic", "subtechnique-of", "uses-technique", "leads-to",
    "detects", "has-analytic", "log-source", "attack-reference", "mitigates",
    "related-weakness", "related-attack-pattern", "attack-taxonomy-mapping", "car-coverage",
    "sigma-tag", "atomic-technique")

# node id prefix -> key in ``official``
PREFIX = {
    "technique:": "techniques", "tactic:": "tactics", "detection-strategy:": "detection_strategies",
    "analytic:": "analytics", "data-component:": "data_components", "mitigation:": "atlas_mitigations",
    "capec:": "capec", "cwe:": "cwe", "car:": "car", "sigma:": "sigma", "atomic:": "atomic",
    "chain:atlas:": "case_studies", "chain:af:": "flows",
}


def unsourced_items(data: dict) -> list[str]:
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
    """Ids of official kinds that are not in the sets the caller parsed from the official files."""
    bad = []
    for n in data["nodes"]:
        nid = n["id"]
        if n["kind"] in ("rule", "step"):
            continue
        for p in sorted(PREFIX, key=len, reverse=True):
            if nid.startswith(p):
                if nid[len(p):] not in official[PREFIX[p]]:
                    bad.append(nid)
                break
        else:
            bad.append(nid)
    return bad


def rule_edges_outside_allowed(data: dict) -> list[str]:
    allowed = V1_RULE_LINK_TYPES + V2_RULE_CITATION_TYPES
    return ["%s -> %s (%s)" % (e["source"], e["target"], e["type"]) for e in data["edges"]
            if e["source"].startswith("rule:") and e["type"] not in allowed]
