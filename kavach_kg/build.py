"""Build the fixed knowledge graph from files on disk. Offline. Deterministic.

Every node and edge carries ``src = {"file": <logical source name>, "ref": <id inside that source>}``.
Nothing is written by hand: every id, name, link and order comes from one of these files:

  attack       MITRE ATT&CK Enterprise STIX (enterprise-attack.json)
  atlas        MITRE ATLAS 2026.11, slim JSON made from the official YAML (see tools/)
  attack-flow  CTID Attack Flow corpus (.afb builder files)
  registry     kavach/data/rule_registry.json (active rules only)
  sigma        SigmaHQ rule files cited by registry rules (tags only)
  atomic       Atomic Red Team files that hold tests cited by registry rules

Step order (``leads-to``) is copied from ATLAS case studies and Attack Flow lines. No order is derived
from tactics, from Kavach's own data or from any test dataset; this module reads none of those.

Usage:
    python -I -m kavach_kg.build [--standards DIR] [--out FILE]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
DEFAULT_STANDARDS = Path.home() / "Desktop" / "kavach-data" / "standards"
DEFAULT_OUT = REPO / "kavach_kg" / "data" / "kg_v1.json"
ATLAS_SLIM = REPO / "kavach_kg" / "data" / "atlas-2026.11.slim.json"
REGISTRY = REPO / "kavach" / "data" / "rule_registry.json"

SCHEMA = "kavach-kg-v1"
RULE_LINK_TYPES = ("direct", "via-sigma-tag", "via-atomic-test")
AF_FLOW_KINDS = ("action", "condition", "AND_operator", "OR_operator")
TECH_ID_RE = re.compile(r"^(T\d{4}(\.\d{3})?|AML\.T\d{4}(\.\d{3})?)$")
SIGMA_ID_RE = re.compile(r"^id:\s*([0-9a-fA-F-]{36})\s*$", re.M)
SIGMA_TAG_RE = re.compile(r"^\s*-\s*attack\.(t\d{4}(?:\.\d{3})?)\s*$", re.M | re.I)
ATOMIC_GUID_RE = re.compile(r"^\s*auto_generated_guid:\s*([0-9a-fA-F-]{36})\s*$", re.M)
ATOMIC_TECH_RE = re.compile(r"^attack_technique:\s*(T\d{4}(?:\.\d{3})?)\s*$", re.M)


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def _props(obj: dict) -> dict:
    """Attack Flow builder objects keep properties as [name, value] pairs."""
    return {p[0]: p[1] for p in obj.get("properties") or [] if isinstance(p, list) and len(p) == 2}


class _Graph:
    def __init__(self) -> None:
        self.nodes: dict[str, dict] = {}
        self.edges: dict[tuple[str, str, str], dict] = {}
        self.unresolved: list[dict] = []

    def node(self, nid: str, kind: str, file: str, ref: str, **attrs) -> None:
        if nid in self.nodes:
            raise ValueError("duplicate node id: " + nid)
        self.nodes[nid] = {"id": nid, "kind": kind, "src": {"file": file, "ref": ref}, **attrs}

    def edge(self, u: str, v: str, etype: str, file: str, ref: str, **attrs) -> None:
        if u not in self.nodes or v not in self.nodes:
            raise ValueError("edge between unknown nodes: %s -> %s" % (u, v))
        key = (u, v, etype)
        if key in self.edges:
            self.edges[key].setdefault("also", []).append(ref)
            return
        self.edges[key] = {"source": u, "target": v, "type": etype,
                           "src": {"file": file, "ref": ref}, **attrs}


# ----------------------------------------------------------------------------------------- ATT&CK
def add_attack(g: _Graph, path: Path) -> dict:
    data = json.load(open(path, encoding="utf-8"))
    objs = data["objects"]
    by_stix: dict[str, str] = {}
    shortname: dict[str, str] = {}
    version = None

    def ext_id(o: dict) -> str | None:
        for r in o.get("external_references") or []:
            if r.get("source_name") == "mitre-attack" and r.get("external_id"):
                return r["external_id"]
        return None

    for o in objs:
        if o["type"] == "x-mitre-collection":
            version = o.get("x_mitre_version")
        if o["type"] == "x-mitre-tactic":
            tid = ext_id(o)
            g.node("tactic:" + tid, "tactic", "attack", o["id"], name=o["name"], framework="attack")
            by_stix[o["id"]] = "tactic:" + tid
            shortname[o["x_mitre_shortname"]] = "tactic:" + tid
    for o in objs:
        if o["type"] == "attack-pattern":
            tid = ext_id(o)
            g.node("technique:" + tid, "technique", "attack", o["id"], name=o["name"], framework="attack",
                   revoked=bool(o.get("revoked")), deprecated=bool(o.get("x_mitre_deprecated")))
            by_stix[o["id"]] = "technique:" + tid
    for o in objs:
        if o["type"] == "attack-pattern":
            for ph in o.get("kill_chain_phases") or []:
                if ph.get("kill_chain_name") == "mitre-attack":
                    g.edge(by_stix[o["id"]], shortname[ph["phase_name"]], "in-tactic", "attack",
                           o["id"] + "#kill_chain_phases/" + ph["phase_name"])
        elif o["type"] == "relationship" and o.get("relationship_type") == "subtechnique-of":
            if o.get("revoked") or o.get("x_mitre_deprecated"):
                continue
            u, v = by_stix.get(o["source_ref"]), by_stix.get(o["target_ref"])
            if u and v:
                g.edge(u, v, "subtechnique-of", "attack", o["id"])
    return {"file": path.name, "sha256": _sha256(path), "version": version}


# ------------------------------------------------------------------------------------------ ATLAS
def add_atlas(g: _Graph, path: Path) -> dict:
    data = json.load(open(path, encoding="utf-8"))
    for tid, t in data["tactics"].items():
        g.node("tactic:" + tid, "tactic", "atlas", "tactics/" + tid, name=t["name"], framework="atlas")
    for tid, t in data["techniques"].items():
        g.node("technique:" + tid, "technique", "atlas", "techniques/" + tid, name=t["name"],
               framework="atlas", revoked=False, deprecated=False)
    for cid, c in data["case-studies"].items():
        g.node("chain:atlas:" + cid, "chain", "atlas", "case-studies/" + cid, name=c["name"],
               origin="atlas-case-study")
    rels = data["relationships"]
    for src in sorted(rels):
        for e in rels[src].get("achieves", []):
            g.edge("technique:" + e["source"], "tactic:" + e["target"], "in-tactic", "atlas",
                   "relationships/%s/achieves/%s" % (e["source"], e["target"]))
        for e in rels[src].get("specializes", []):
            g.edge("technique:" + e["source"], "technique:" + e["target"], "subtechnique-of", "atlas",
                   "relationships/%s/specializes/%s" % (e["source"], e["target"]))
    for cid in sorted(data["case-studies"]):
        steps = rels.get(cid, {}).get("employs", [])
        for e in steps:
            sid = "step:atlas:%s:%s" % (cid, e["step-id"])
            g.node(sid, "step", "atlas", "relationships/%s/employs/%s" % (cid, e["step-id"]),
                   chain="chain:atlas:" + cid, step_kind="action",
                   technique_stated=e["target"], tactic_stated=e.get("tactic"))
        for e in steps:
            sid = "step:atlas:%s:%s" % (cid, e["step-id"])
            ref = "relationships/%s/employs/%s" % (cid, e["step-id"])
            tnode = "technique:" + e["target"]
            if tnode in g.nodes:
                g.edge(sid, tnode, "uses-technique", "atlas", ref + "/target")
            else:
                g.unresolved.append({"what": "step technique not in official files", "step": sid,
                                     "id": e["target"]})
            for nxt in e.get("leads-to") or []:
                g.edge(sid, "step:atlas:%s:%s" % (cid, nxt), "leads-to", "atlas", ref + "/leads-to/" + nxt)
    s = data["_source"]
    return {"file": path.name, "sha256": _sha256(path), "version": data["collection"]["version"],
            "format_version": data["format-version"], "yaml_file": s["file"], "yaml_sha256": s["sha256"],
            "repository_commit": s["repository_commit"]}


# ------------------------------------------------------------------------------------ Attack Flow
def add_attack_flow(g: _Graph, corpus: Path, commit: str | None) -> dict:
    files = {}
    skipped_lines = 0
    for path in sorted(corpus.glob("*.afb")):
        stem = path.name[:-4]
        files[path.name] = _sha256(path)
        data = json.load(open(path, encoding="utf-8"))
        objs = data["objects"]
        flow = next(o for o in objs if o["id"] == "flow")
        fp = _props(flow)
        cid = "chain:af:" + stem
        fref = "corpus/" + path.name
        g.node(cid, "chain", "attack-flow", fref + "#flow/" + flow["instance"], name=fp.get("name") or stem,
               origin="attack-flow", scope=fp.get("scope"))
        anchor_owner = {a: o["instance"] for o in objs for a in (o.get("anchors") or {}).values()}
        latch_owner = {}
        for o in objs:
            if o["id"].endswith("_anchor"):
                for latch in o.get("latches") or []:
                    latch_owner[latch] = anchor_owner.get(o["instance"])
        kinds = {o["instance"]: o["id"] for o in objs}
        for o in objs:
            if o["id"] not in AF_FLOW_KINDS:
                continue
            p = _props(o)
            stated = None
            if o["id"] == "action":
                stated = (p.get("technique_id") or "").strip() or None
                if not stated and isinstance(p.get("ttp"), list):
                    stated = (str(dict((x[0], x[1]) for x in p["ttp"]).get("technique") or "")).strip() or None
            sid = "step:af:%s:%s" % (stem, o["instance"])
            g.node(sid, "step", "attack-flow", fref + "#" + o["id"] + "/" + o["instance"], chain=cid,
                   step_kind=o["id"], technique_stated=stated)
            if stated:
                tnode = "technique:" + stated
                if tnode in g.nodes:
                    g.edge(sid, tnode, "uses-technique", "attack-flow",
                           fref + "#action/" + o["instance"] + "/technique")
                else:
                    g.unresolved.append({"what": "step technique not in official files", "step": sid,
                                         "id": stated})
        for o in objs:
            if o["id"] != "dynamic_line":
                continue
            a, b = latch_owner.get(o.get("source")), latch_owner.get(o.get("target"))
            if a and b and kinds.get(a) in AF_FLOW_KINDS and kinds.get(b) in AF_FLOW_KINDS:
                g.edge("step:af:%s:%s" % (stem, a), "step:af:%s:%s" % (stem, b), "leads-to", "attack-flow",
                       fref + "#dynamic_line/" + o["instance"])
            else:
                skipped_lines += 1
    return {"commit": commit, "files": files, "lines_not_between_flow_steps": skipped_lines}


# ------------------------------------------------------------------------------------------ rules
def _sigma_index(sigma_dir: Path) -> dict[str, Path]:
    idx: dict[str, Path] = {}
    for root, dirs, names in os.walk(sigma_dir):
        dirs[:] = sorted(d for d in dirs if d != ".git")
        for n in sorted(names):
            if n.endswith(".yml"):
                p = Path(root) / n
                m = SIGMA_ID_RE.search(p.read_text(encoding="utf-8", errors="replace"))
                if m:
                    idx.setdefault(m.group(1).lower(), p)
    return idx


def _atomic_index(atomic_dir: Path) -> dict[str, tuple[Path, str]]:
    idx: dict[str, tuple[Path, str]] = {}
    for p in sorted((atomic_dir / "atomics").glob("T*/T*.yaml")):
        text = p.read_text(encoding="utf-8", errors="replace")
        m = ATOMIC_TECH_RE.search(text)
        if not m:
            continue
        for guid in ATOMIC_GUID_RE.findall(text):
            idx.setdefault(guid.lower(), (p, m.group(1)))
    return idx


def add_rules(g: _Graph, registry: Path, sigma_dir: Path, atomic_dir: Path) -> dict:
    data = json.load(open(registry, encoding="utf-8"))
    sigma_idx = _sigma_index(sigma_dir)
    atomic_idx = _atomic_index(atomic_dir)
    used_sigma: dict[str, str] = {}
    used_atomic: dict[str, str] = {}
    for r in data["rules"]:
        if r.get("status") != "active":
            continue
        rid = "rule:" + r["id"]
        g.node(rid, "rule", "registry", r["id"], minister=r.get("minister"), status="active")
        for sid in r.get("standard_ids") or []:
            if not TECH_ID_RE.match(sid):
                continue
            if "technique:" + sid in g.nodes:
                g.edge(rid, "technique:" + sid, "direct", "registry", r["id"] + "#standard_ids/" + sid)
            else:
                g.unresolved.append({"what": "rule standard id not in official files", "rule": r["id"], "id": sid})
        for s in r.get("sources") or []:
            if s.get("type") == "sigma":
                p = sigma_idx.get(str(s.get("id", "")).lower())
                if p is None:
                    g.unresolved.append({"what": "cited Sigma rule id not found on disk", "rule": r["id"],
                                         "id": s.get("id")})
                    continue
                rel = p.relative_to(sigma_dir).as_posix()
                used_sigma[rel] = _sha256(p)
                for tag in sorted(set(t.upper() for t in SIGMA_TAG_RE.findall(p.read_text(encoding="utf-8", errors="replace")))):
                    if "technique:" + tag in g.nodes:
                        g.edge(rid, "technique:" + tag, "via-sigma-tag", "sigma",
                               "%s#tags/attack.%s" % (rel, tag.lower()), sigma_id=s["id"])
                    else:
                        g.unresolved.append({"what": "Sigma tag technique not in official files",
                                             "rule": r["id"], "id": tag})
            elif s.get("type") == "atomic":
                hit = atomic_idx.get(str(s.get("id", "")).lower())
                if hit is None:
                    g.unresolved.append({"what": "cited Atomic test id not found on disk", "rule": r["id"],
                                         "id": s.get("id")})
                    continue
                p, tech = hit
                rel = p.relative_to(atomic_dir).as_posix()
                used_atomic[rel] = _sha256(p)
                if "technique:" + tech in g.nodes:
                    g.edge(rid, "technique:" + tech, "via-atomic-test", "atomic",
                           "%s#%s" % (rel, s["id"]), atomic_guid=s["id"])
                else:
                    g.unresolved.append({"what": "Atomic technique not in official files", "rule": r["id"],
                                         "id": tech})
    return {"registry": {"file": "kavach/data/rule_registry.json", "sha256": _sha256(registry)},
            "sigma": {"files": dict(sorted(used_sigma.items()))},
            "atomic": {"files": dict(sorted(used_atomic.items()))}}


# ------------------------------------------------------------------------------------------ build
def build(standards: Path = DEFAULT_STANDARDS, atlas_slim: Path = ATLAS_SLIM, registry: Path = REGISTRY) -> dict:
    standards = Path(standards)
    g = _Graph()
    sources = {}
    sources["attack"] = add_attack(g, standards / "enterprise-attack.json")
    sources["atlas"] = add_atlas(g, Path(atlas_slim))
    commit = None
    sj = standards / "kg-sources" / "SOURCES.json"
    if sj.exists():
        commit = (json.load(open(sj, encoding="utf-8")).get("attack_flow_corpus") or {}).get("commit")
    sources["attack-flow"] = add_attack_flow(g, standards / "kg-sources" / "attack-flow" / "corpus", commit)
    sources.update(add_rules(g, Path(registry), standards / "sigma", standards / "atomic-red-team"))
    nodes = [g.nodes[k] for k in sorted(g.nodes)]
    edges = [g.edges[k] for k in sorted(g.edges)]
    for e in edges:
        if "also" in e:
            e["also"] = sorted(e["also"])
    counts = {"nodes": {}, "edges": {}}
    for n in nodes:
        counts["nodes"][n["kind"]] = counts["nodes"].get(n["kind"], 0) + 1
    for e in edges:
        counts["edges"][e["type"]] = counts["edges"].get(e["type"], 0) + 1
    return {
        "directed": True,
        "multigraph": True,
        "graph": {
            "schema": SCHEMA,
            "about": "Kavach knowledge graph v1 (fixed half). Generated by kavach_kg/build.py. Do not edit by hand.",
            "sources": sources,
            "counts": counts,
            "unresolved": sorted(g.unresolved, key=lambda d: json.dumps(d, sort_keys=True)),
        },
        "nodes": nodes,
        "edges": edges,
    }


def dumps(graph: dict) -> str:
    return json.dumps(graph, indent=1, sort_keys=True, ensure_ascii=True) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--standards", type=Path, default=DEFAULT_STANDARDS)
    ap.add_argument("--out", type=Path, default=DEFAULT_OUT)
    a = ap.parse_args(argv)
    text = dumps(build(a.standards))
    a.out.parent.mkdir(parents=True, exist_ok=True)
    with open(a.out, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
    print("%s  %d bytes  sha256 %s" % (a.out, len(text.encode()), hashlib.sha256(text.encode()).hexdigest()))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
