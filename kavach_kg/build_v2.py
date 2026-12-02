"""Build knowledge graph v2: v1 plus published link sets, copied as stated. Offline. Deterministic.

v1 is built unchanged by ``kavach_kg.build``; this module adds layers on top. Every new node and edge
carries ``src = {"file": <logical source>, "ref": <file path or object id + field path>}``. No node,
edge, weight, score, threshold or mapping is written by us. Ids that a source states but that are not
in the file they point to are listed under ``graph.unresolved``; they are never invented or dropped
silently.

New logical sources:
  attack   (same file as v1)  detection strategies, analytics, data components
  atlas    (same file as v1)  attack-reference cross-references, mitigations
  capec    CAPEC 3.9 XML      attack patterns, related weaknesses, ATT&CK taxonomy mappings
  cwe      CWE 5.0 XML (zip)  weaknesses, related attack patterns
  car      MITRE CAR YAML     the one analytic on disk and its stated technique coverage
  sigma    SigmaHQ clone      every rule with an id, and its attack.tNNNN tags
  atomic   Atomic Red Team    every test, and the technique of its file
  registry (same file as v1)  rule -> CWE, rule -> Sigma rule, rule -> Atomic test citations

Not used: the research's data-component-to-Mapper table (ours), order read from prose, ATT&CK
mitigations (not in the brief's list).

Usage:
    python -I -m kavach_kg.build_v2 [--standards DIR] [--out FILE]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from kavach_kg import build as v1  # noqa: E402

DEFAULT_STANDARDS = v1.DEFAULT_STANDARDS
DEFAULT_OUT = REPO / "kavach_kg" / "data" / "kg_v2.json"
SCHEMA = "kavach-kg-v2"

CAPEC_REL = "kg-sources/capec/capec_latest.xml"
CWE_REL = "cwec_latest.xml.zip"
CAR_DIR_REL = "kg-sources/car-repo/analytics"
CAR_COMMIT = "1b922fe1527d956e222a99473472e594f10f610b"
SIGMA_REL = "sigma"
ATOMIC_REL = "atomic-red-team"

SIGMA_FIELD_RE = {k: re.compile(r"^%s:[ \t]*(.*?)\s*$" % k, re.M) for k in ("title", "status", "level", "author")}
ATOMIC_TEST_START = re.compile(r"^( *)- name:[ \t]*(.*?)\s*$")
ATOMIC_TECH_RE = v1.ATOMIC_TECH_RE
CWE_ID_RE = re.compile(r"^CWE-(\d+)$")


def _ext(o: dict, source: str = "mitre-attack") -> str | None:
    for r in o.get("external_references") or []:
        if r.get("source_name") == source and r.get("external_id"):
            return r["external_id"]
    return None


def _flags(o: dict) -> dict:
    return {"revoked": bool(o.get("revoked")), "deprecated": bool(o.get("x_mitre_deprecated"))}


# ---------------------------------------------------------------------------------- ATT&CK detection
def add_attack_detection(g: v1._Graph, path: Path) -> dict:
    objs = json.load(open(path, encoding="utf-8"))["objects"]
    by_stix: dict[str, str] = {}
    tech_by_stix = {o["id"]: "technique:" + _ext(o) for o in objs if o["type"] == "attack-pattern"}
    added = {"nodes": 0, "edges": 0}
    for o in sorted(objs, key=lambda x: x["id"]):
        kind = {"x-mitre-data-component": "data-component", "x-mitre-analytic": "analytic",
                "x-mitre-detection-strategy": "detection-strategy"}.get(o["type"])
        if not kind:
            continue
        nid = "%s:%s" % (kind, _ext(o))
        attrs = {"name": o["name"], **_flags(o)}
        if kind == "analytic":
            attrs["platforms"] = sorted(o.get("x_mitre_platforms") or [])
            attrs["mutable_element_fields"] = sorted(m["field"] for m in o.get("x_mitre_mutable_elements") or [])
        g.node(nid, kind, "attack", o["id"], **attrs)
        by_stix[o["id"]] = nid
        added["nodes"] += 1
    before = len(g.edges)
    for o in sorted(objs, key=lambda x: x["id"]):
        if o["type"] == "x-mitre-detection-strategy":
            for i, ref in enumerate(o.get("x_mitre_analytic_refs") or []):
                if ref in by_stix:
                    g.edge(by_stix[o["id"]], by_stix[ref], "has-analytic", "attack",
                           "%s#x_mitre_analytic_refs/%d" % (o["id"], i))
                else:
                    g.unresolved.append({"what": "analytic ref not in ATT&CK file", "id": ref, "from": o["id"]})
        elif o["type"] == "x-mitre-analytic":
            for i, ls in enumerate(o.get("x_mitre_log_source_references") or []):
                dc = by_stix.get(ls.get("x_mitre_data_component_ref"))
                if dc is None:
                    g.unresolved.append({"what": "data component ref not in ATT&CK file",
                                         "id": ls.get("x_mitre_data_component_ref"), "from": o["id"]})
                    continue
                g.edge(by_stix[o["id"]], dc, "log-source", "attack",
                       "%s#x_mitre_log_source_references/%d" % (o["id"], i))
        elif o["type"] == "relationship" and o.get("relationship_type") == "detects":
            u, v = by_stix.get(o["source_ref"]), tech_by_stix.get(o["target_ref"])
            if u and v:
                g.edge(u, v, "detects", "attack", o["id"], **_flags(o))
            else:
                g.unresolved.append({"what": "detects relationship end not in ATT&CK file", "id": o["id"]})
    added["edges"] = len(g.edges) - before
    return added


# ------------------------------------------------------------------------- ATLAS xref + mitigations
def add_atlas_extra(g: v1._Graph, slim: Path) -> dict:
    data = json.load(open(slim, encoding="utf-8"))
    n0, e0 = len(g.nodes), len(g.edges)
    for tid in sorted(data["techniques"]):
        ref = (data["techniques"][tid].get("attack-reference") or {}).get("id")
        if not ref:
            continue
        if "technique:" + ref in g.nodes:
            g.edge("technique:" + tid, "technique:" + ref, "attack-reference", "atlas",
                   "techniques/%s/attack-reference/id" % tid)
        else:
            g.unresolved.append({"what": "ATLAS attack-reference not in ATT&CK file", "from": tid, "id": ref})
    for mid in sorted(data["mitigations"]):
        m = data["mitigations"][mid]
        g.node("mitigation:" + mid, "mitigation", "atlas", "mitigations/" + mid, name=m["name"],
               framework="atlas", categories=sorted(m.get("categories") or []),
               attack_reference_stated=(m.get("attack-reference") or {}).get("id"))
    for src in sorted(data["relationships"]):
        for e in data["relationships"][src].get("mitigates", []):
            u, v = "mitigation:" + e["source"], "technique:" + e["target"]
            if u in g.nodes and v in g.nodes:
                g.edge(u, v, "mitigates", "atlas", "relationships/%s/mitigates/%s" % (e["source"], e["target"]))
            else:
                g.unresolved.append({"what": "ATLAS mitigates end not in ATLAS file", "id": e["target"],
                                     "from": e["source"]})
    return {"nodes": len(g.nodes) - n0, "edges": len(g.edges) - e0}


# ---------------------------------------------------------------------------------- CAPEC and CWE
def add_capec_cwe(g: v1._Graph, capec_path: Path, cwe_zip: Path) -> tuple[dict, dict]:
    n0, e0 = len(g.nodes), len(g.edges)
    zf = zipfile.ZipFile(cwe_zip)
    inner = sorted(zf.namelist())[0]
    cwe_root = ET.fromstring(zf.read(inner))
    ns = cwe_root.tag.split("}")[0] + "}"
    for w in sorted(cwe_root.find(ns + "Weaknesses"), key=lambda x: int(x.get("ID"))):
        g.node("cwe:CWE-" + w.get("ID"), "weakness", "cwe", "%s#Weaknesses/Weakness[@ID=%s]" % (inner, w.get("ID")),
               name=w.get("Name"), status=w.get("Status"), abstraction=w.get("Abstraction"))
    cwe_nodes = len(g.nodes) - n0
    cwe_info = {"file": cwe_zip.name, "inner_file": inner, "sha256": v1._sha256(cwe_zip),
                "version": cwe_root.get("Version"), "date": cwe_root.get("Date")}

    croot = ET.parse(capec_path).getroot()
    cns = croot.tag.split("}")[0] + "}"
    aps = sorted(croot.find(cns + "Attack_Patterns"), key=lambda x: int(x.get("ID")))
    for a in aps:
        g.node("capec:CAPEC-" + a.get("ID"), "attack-pattern", "capec",
               "capec_latest.xml#Attack_Patterns/Attack_Pattern[@ID=%s]" % a.get("ID"),
               name=a.get("Name"), status=a.get("Status"), abstraction=a.get("Abstraction"))
    for a in aps:
        u = "capec:CAPEC-" + a.get("ID")
        base = "capec_latest.xml#Attack_Pattern[@ID=%s]" % a.get("ID")
        for rw in a.iter(cns + "Related_Weakness"):
            v = "cwe:CWE-" + rw.get("CWE_ID")
            if v in g.nodes:
                g.edge(u, v, "related-weakness", "capec", base + "/Related_Weaknesses/Related_Weakness[@CWE_ID=%s]" % rw.get("CWE_ID"))
            else:
                g.unresolved.append({"what": "CAPEC related weakness not a CWE 5.0 weakness", "from": u, "id": "CWE-" + rw.get("CWE_ID")})
        for tm in a.iter(cns + "Taxonomy_Mapping"):
            if tm.get("Taxonomy_Name") != "ATTACK":
                continue
            entry = (tm.findtext(cns + "Entry_ID") or "").strip()
            # CAPEC writes ATT&CK ids without the leading "T" (for example "1574.010"); the T is the
            # ATT&CK id prefix, nothing else is changed. The stated text is kept on the edge.
            v = "technique:T" + entry
            if v in g.nodes:
                g.edge(u, v, "attack-taxonomy-mapping", "capec",
                       base + "/Taxonomy_Mappings/Taxonomy_Mapping[@Taxonomy_Name=ATTACK]/Entry_ID=" + entry,
                       entry_id_stated=entry)
            else:
                g.unresolved.append({"what": "CAPEC ATTACK mapping not in ATT&CK file", "from": u, "id": entry})
    capec_edges = len(g.edges) - e0
    e1 = len(g.edges)
    for w in sorted(cwe_root.find(ns + "Weaknesses"), key=lambda x: int(x.get("ID"))):
        u = "cwe:CWE-" + w.get("ID")
        for rap in w.iter(ns + "Related_Attack_Pattern"):
            v = "capec:CAPEC-" + rap.get("CAPEC_ID")
            if v in g.nodes:
                g.edge(u, v, "related-attack-pattern", "cwe",
                       "%s#Weakness[@ID=%s]/Related_Attack_Patterns/Related_Attack_Pattern[@CAPEC_ID=%s]"
                       % (inner, w.get("ID"), rap.get("CAPEC_ID")))
            else:
                g.unresolved.append({"what": "CWE related attack pattern not in CAPEC file", "from": u,
                                     "id": "CAPEC-" + rap.get("CAPEC_ID")})
    cwe_info["added"] = {"nodes": cwe_nodes, "edges": len(g.edges) - e1}
    capec_info = {"file": capec_path.name, "sha256": v1._sha256(capec_path), "version": croot.get("Version"),
                  "date": croot.get("Date"), "added": {"nodes": len(aps), "edges": capec_edges}}
    return capec_info, cwe_info


# ------------------------------------------------------------------------------------------- CAR
def _car_parse(text: str) -> tuple[str, str, list[tuple[str, str, str]]]:
    """Return (id, title, [(technique id, field path, coverage)]) from a CAR analytic YAML, by line."""
    cid = re.search(r"^id:[ \t]*(\S+)\s*$", text, re.M).group(1)
    title = re.search(r"^title:[ \t]*(.*?)\s*$", text, re.M).group(1)
    entries: list[dict] = []
    block: list[dict] = []
    i, in_cov, in_sub = -1, False, False
    for line in text.splitlines():
        if line.startswith("coverage:"):
            in_cov = True
            continue
        if in_cov and line and not line.startswith(" "):
            break
        if not in_cov:
            continue
        m = re.match(r"^  - technique:[ \t]*(T\d{4})\s*$", line)
        if m:
            i += 1
            block = [{"tech": m.group(1), "field": "coverage/%d/technique" % i, "level": None}]
            entries.extend(block)
            in_sub = False
            continue
        if re.match(r"^    subtechniques:\s*$", line):
            in_sub = True
            continue
        m = re.match(r"^      - (T\d{4}\.\d{3})\s*$", line)
        if m and in_sub:
            e = {"tech": m.group(1), "field": "coverage/%d/subtechniques/%d" % (i, len(block) - 1),
                 "level": block[0]["level"]}  # the level stated for this coverage item, before or after
            block.append(e)
            entries.append(e)
            continue
        m = re.match(r"^    coverage:[ \t]*(\S+)\s*$", line)
        if m:
            level = m.group(1)
            for e in block:
                e["level"] = level
        if re.match(r"^    \S", line):
            in_sub = False
    return cid, title, [(e["tech"], e["field"], e["level"]) for e in entries]


def add_car(g: v1._Graph, car_dir: Path) -> dict:
    n0, e0 = len(g.nodes), len(g.edges)
    files = {}
    for p in sorted(car_dir.glob("CAR-*.yaml")):
        text = p.read_text(encoding="utf-8")
        cid, title, cov = _car_parse(text)
        files[p.name] = v1._sha256(p)
        g.node("car:" + cid, "car-analytic", "car", "analytics/" + p.name + "#id", name=title)
        stated: dict[str, list] = {}  # a file may list one technique in two coverage items (two levels)
        for tech, field, level in cov:
            stated.setdefault(tech, []).append((field, level))
        for tech in sorted(stated):
            if "technique:" + tech not in g.nodes:
                g.unresolved.append({"what": "CAR coverage technique not in ATT&CK file", "from": cid, "id": tech})
                continue
            for field, _level in stated[tech]:  # first call makes the edge; later ones add to its "also"
                g.edge("car:" + cid, "technique:" + tech, "car-coverage", "car", "analytics/" + p.name + "#" + field,
                       coverage_stated=[lv for _f, lv in stated[tech]])
    return {"repository": "mitre-attack/car", "commit": CAR_COMMIT, "licence": "Apache-2.0",
            "files": files, "added": {"nodes": len(g.nodes) - n0, "edges": len(g.edges) - e0}}


# ----------------------------------------------------------------------------------------- Sigma
def sigma_rule_files(sigma_dir: Path) -> list[Path]:
    out = []
    for root, dirs, names in os.walk(sigma_dir):
        dirs[:] = sorted(d for d in dirs if d != ".git")
        rel = Path(root).relative_to(sigma_dir).parts
        top = rel[0] if rel else ""
        if not (top.startswith("rules") or top in ("deprecated", "unsupported")):
            continue
        out.extend(Path(root) / n for n in sorted(names) if n.endswith(".yml"))
    return sorted(out, key=lambda p: p.relative_to(sigma_dir).as_posix())


def add_sigma(g: v1._Graph, sigma_dir: Path) -> dict:
    n0, e0 = len(g.nodes), len(g.edges)
    seen = 0
    for p in sigma_rule_files(sigma_dir):
        text = p.read_text(encoding="utf-8", errors="replace")
        m = v1.SIGMA_ID_RE.search(text)
        if not m:
            continue
        seen += 1
        sid = m.group(1).lower()
        rel = p.relative_to(sigma_dir).as_posix()
        nid = "sigma:" + sid
        if nid in g.nodes:
            g.unresolved.append({"what": "Sigma id stated in two files; first file kept", "id": sid, "file": rel})
            continue
        attrs = {k: (r.search(text).group(1) if r.search(text) else None) for k, r in SIGMA_FIELD_RE.items()}
        for k in ("status", "level"):  # one-word values; in YAML, " #" starts a comment, not part of the value
            if attrs[k]:
                attrs[k] = re.split(r"\s+#", attrs[k])[0]
        g.node(nid, "sigma-rule", "sigma", rel + "#id", name=attrs.pop("title"), folder=rel.split("/")[0], **attrs)
        for tag in sorted(set(t.upper() for t in v1.SIGMA_TAG_RE.findall(text))):
            if "technique:" + tag in g.nodes:
                g.edge(nid, "technique:" + tag, "sigma-tag", "sigma", "%s#tags/attack.%s" % (rel, tag.lower()))
            else:
                g.unresolved.append({"what": "Sigma tag technique not in ATT&CK file", "from": nid, "id": tag})
    by = {"by_folder": {}, "by_status": {}}
    for n in g.nodes.values():
        if n["kind"] != "sigma-rule":
            continue
        for key, val in (("by_folder", n["folder"]), ("by_status", n["status"] or "(none stated)")):
            row = by[key].setdefault(val, {"rules": 0, "sigma_tag_edges": 0})
            row["rules"] += 1
    for (u, _v, t) in g.edges:
        if t == "sigma-tag":
            n = g.nodes[u]
            by["by_folder"][n["folder"]]["sigma_tag_edges"] += 1
            by["by_status"][n["status"] or "(none stated)"]["sigma_tag_edges"] += 1
    by = {k: dict(sorted(v.items())) for k, v in by.items()}
    return {"commit": "ddf1d4f87fd283513ac1dbf7e178c8a4064047df", "rule_files_with_id": seen, **by,
            "added": {"nodes": len(g.nodes) - n0, "edges": len(g.edges) - e0}}


# ---------------------------------------------------------------------------------------- Atomic
def atomic_tests(text: str) -> list[dict]:
    """Tests of one Atomic technique file, by line: name, guid, supported platforms.

    Files use two list styles (``- name:`` at column 0 or indented); the indent of the first test
    under ``atomic_tests:`` is taken as the indent of every test in that file.
    """
    tests, cur, in_plat, ti, started = [], None, False, None, False
    for line in text.splitlines():
        if line.startswith("atomic_tests:"):
            started = True
            continue
        if not started:
            continue
        m = ATOMIC_TEST_START.match(line)
        if m and (ti is None or len(m.group(1)) == ti):
            ti = len(m.group(1))
            cur = {"name": m.group(2), "guid": None, "platforms": []}
            tests.append(cur)
            in_plat = False
            continue
        if cur is None:
            continue
        field = " " * (ti + 2)
        m = re.match(r"^%sauto_generated_guid:[ \t]*([0-9a-fA-F-]{36})\s*$" % field, line)
        if m:
            cur["guid"] = m.group(1).lower()
            in_plat = False
            continue
        if re.match(r"^%ssupported_platforms:\s*$" % field, line):
            in_plat = True
            continue
        if in_plat:
            m = re.match(r"^%s *- (\S.*?)\s*$" % field, line)
            if m:
                cur["platforms"].append(m.group(1))
                continue
            in_plat = False
    return tests


def add_atomic(g: v1._Graph, atomic_dir: Path) -> dict:
    n0, e0 = len(g.nodes), len(g.edges)
    for p in sorted((atomic_dir / "atomics").glob("T*/T*.yaml")):
        text = p.read_text(encoding="utf-8", errors="replace")
        m = ATOMIC_TECH_RE.search(text)
        if not m:
            continue
        tech = m.group(1)
        rel = p.relative_to(atomic_dir).as_posix()
        for t in atomic_tests(text):
            if not t["guid"]:
                g.unresolved.append({"what": "Atomic test without auto_generated_guid", "file": rel, "name": t["name"]})
                continue
            nid = "atomic:" + t["guid"]
            if nid in g.nodes:
                g.unresolved.append({"what": "Atomic guid stated twice; first kept", "id": t["guid"], "file": rel})
                continue
            g.node(nid, "atomic-test", "atomic", "%s#auto_generated_guid=%s" % (rel, t["guid"]),
                   name=t["name"], platforms=sorted(t["platforms"]))
            if "technique:" + tech in g.nodes:
                g.edge(nid, "technique:" + tech, "atomic-technique", "atomic", rel + "#attack_technique")
            else:
                g.unresolved.append({"what": "Atomic technique not in ATT&CK file", "from": nid, "id": tech})
    return {"commit": "a0e3f9bc69fed2fd711bd1f1aa87a40c33482fe6",
            "added": {"nodes": len(g.nodes) - n0, "edges": len(g.edges) - e0}}


# ------------------------------------------------------------------------------ rule citations
def add_rule_citations(g: v1._Graph, registry: Path) -> dict:
    e0 = len(g.edges)
    for r in json.load(open(registry, encoding="utf-8"))["rules"]:
        if r.get("status") != "active":
            continue
        rid = "rule:" + r["id"]
        for sid in r.get("standard_ids") or []:
            if CWE_ID_RE.match(sid):
                if "cwe:" + sid in g.nodes:
                    g.edge(rid, "cwe:" + sid, "cites-cwe", "registry", r["id"] + "#standard_ids/" + sid)
                else:
                    g.unresolved.append({"what": "rule CWE id not a CWE 5.0 weakness", "rule": r["id"], "id": sid})
        for s in r.get("sources") or []:
            sid = str(s.get("id", "")).lower()
            if s.get("type") == "sigma" and "sigma:" + sid in g.nodes:
                g.edge(rid, "sigma:" + sid, "cites-sigma-rule", "registry", r["id"] + "#sources/sigma/" + sid)
            elif s.get("type") == "atomic" and "atomic:" + sid in g.nodes:
                g.edge(rid, "atomic:" + sid, "cites-atomic-test", "registry", r["id"] + "#sources/atomic/" + sid)
    return {"added": {"nodes": 0, "edges": len(g.edges) - e0}}


# ------------------------------------------------------------------------------------------ build
def build(standards: Path = DEFAULT_STANDARDS, atlas_slim: Path = v1.ATLAS_SLIM, registry: Path = v1.REGISTRY) -> dict:
    standards = Path(standards)
    base = v1.build(standards, atlas_slim, registry)
    g = v1._Graph()
    for n in base["nodes"]:
        g.nodes[n["id"]] = n
    for e in base["edges"]:
        g.edges[(e["source"], e["target"], e["type"])] = e
    g.unresolved = list(base["graph"]["unresolved"])
    sources = base["graph"]["sources"]
    layers = {}
    layers["attack-detection"] = add_attack_detection(g, standards / "enterprise-attack.json")
    layers["atlas-xref-mitigations"] = add_atlas_extra(g, Path(atlas_slim))
    capec, cwe = add_capec_cwe(g, standards / CAPEC_REL, standards / CWE_REL)
    sources["capec"], sources["cwe"] = capec, cwe
    sources["car"] = add_car(g, standards / CAR_DIR_REL)
    sources["sigma-all"] = add_sigma(g, standards / SIGMA_REL)
    sources["atomic-all"] = add_atomic(g, standards / ATOMIC_REL)
    layers["rule-citations"] = add_rule_citations(g, Path(registry))
    sources["v2_layers"] = layers
    nodes = [g.nodes[k] for k in sorted(g.nodes)]
    edges = [g.edges[k] for k in sorted(g.edges)]
    for e in edges:
        if "also" in e:
            e["also"] = sorted(set(e["also"]))
    counts = {"nodes": {}, "edges": {}, "nodes_by_source": {}, "edges_by_source": {}}
    for n in nodes:
        counts["nodes"][n["kind"]] = counts["nodes"].get(n["kind"], 0) + 1
        counts["nodes_by_source"][n["src"]["file"]] = counts["nodes_by_source"].get(n["src"]["file"], 0) + 1
    for e in edges:
        counts["edges"][e["type"]] = counts["edges"].get(e["type"], 0) + 1
        counts["edges_by_source"][e["src"]["file"]] = counts["edges_by_source"].get(e["src"]["file"], 0) + 1
    return {
        "directed": True,
        "multigraph": True,
        "graph": {
            "schema": SCHEMA,
            "about": "Kavach knowledge graph v2: v1 plus published link sets. Generated by kavach_kg/build_v2.py. "
                     "Do not edit by hand.",
            "sources": sources,
            "counts": counts,
            "unresolved": sorted(g.unresolved, key=lambda d: json.dumps(d, sort_keys=True)),
        },
        "nodes": nodes,
        "edges": edges,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--standards", type=Path, default=DEFAULT_STANDARDS)
    ap.add_argument("--out", type=Path, default=DEFAULT_OUT)
    a = ap.parse_args(argv)
    text = v1.dumps(build(a.standards))
    a.out.parent.mkdir(parents=True, exist_ok=True)
    with open(a.out, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
    print("%s  %d bytes  sha256 %s" % (a.out, len(text.encode()), hashlib.sha256(text.encode()).hexdigest()))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
