"""The gap view: a read-only view on top of knowledge graph v1. Information only.

For every technique used in the steps of the chains (ATLAS case studies and Attack Flow flows) it says,
from the sources only: id, name and tactics; how many steps and chains use it; whether an active Kavach
rule links to it and by which link type; and, for techniques with no direct link, how many chains would
gain a covered step if a rule existed for it (arithmetic on the graph, not a promise that such a rule
can be written), which ATLAS mitigations the source states for it, and, where ATLAS itself gives a
cross-reference to an ATT&CK technique, how many ATT&CK analytics that technique has.

There is no column of our own judgement (for example whether a tool-call guard could see a technique).
Nothing is added to the v1 graph. No rule, link, alert or verdict is created. Nothing in ``kavach/``
imports this module. No test dataset is read.

Words used:
  covered step   a step whose technique has a ``direct`` rule link, or is a stated sub-technique of a
                 technique that has one (the same reading as v1's ``coverage`` query). The weaker
                 link types are reported next to it, never mixed in.
  n              steps of a chain that state a technique (as in v1).

Usage:
    python -I kavach_kg/gaps.py [--standards DIR] [--out FILE] [--markdown FILE]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import defaultdict
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
if str(REPO) not in sys.path:  # allows running as a plain script under python -I
    sys.path.insert(0, str(REPO))

from kavach_kg.graph import KG  # noqa: E402

GRAPH = REPO / "kavach_kg" / "data" / "kg_v1.json"
ATLAS_SLIM = REPO / "kavach_kg" / "data" / "atlas-2026.11.slim.json"
DEFAULT_STANDARDS = Path.home() / "Desktop" / "kavach-data" / "standards"
DEFAULT_OUT = REPO / "kavach_kg" / "data" / "kg_gaps_v1.json"
DEFAULT_MD = REPO / "docs" / "knowledge-graph-gaps.md"

SCHEMA = "kavach-kg-gaps-v1"
LINK_TYPES = ("direct", "via-sigma-tag", "via-atomic-test")
FAMILY_FROM = ("AML.T0051",)
FAMILY_TO = ("AML.T0086", "AML.T0101")
T = len("technique:")


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def attack_analytic_counts(attack_path: Path) -> dict[str, dict]:
    """ATT&CK technique id -> {"analytics": count, "strategy": stix id}, from the STIX file as stated."""
    data = json.load(open(attack_path, encoding="utf-8"))
    by_id = {o["id"]: o for o in data["objects"]}
    out: dict[str, dict] = {}
    for o in data["objects"]:
        if o["type"] != "relationship" or o.get("relationship_type") != "detects":
            continue
        if o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        strat, tech = by_id.get(o["source_ref"]), by_id.get(o["target_ref"])
        if not strat or not tech or strat["type"] != "x-mitre-detection-strategy":
            continue
        tid = next(r["external_id"] for r in tech["external_references"] if r.get("source_name") == "mitre-attack")
        rec = out.setdefault(tid, {"analytics": 0, "strategies": []})
        rec["analytics"] += len(strat.get("x_mitre_analytic_refs") or [])
        rec["strategies"].append(strat["id"])
    for rec in out.values():
        rec["strategies"].sort()
    return out


def _stated_order(kg: KG, chain: str) -> tuple[list[str], bool]:
    """Steps listed so that every stated ``leads-to`` edge points forward (ties by step id).
    Returns (order, has_cycle). In a flow with a cycle the remaining steps follow in id order."""
    steps = kg.steps_of(chain)
    indeg = {s: 0 for s in steps}
    nxt = {s: sorted(e["target"] for e in kg.out(s, "leads-to")) for s in steps}
    for s in steps:
        for b in nxt[s]:
            if b != s:
                indeg[b] += 1
    ready = sorted(s for s in steps if indeg[s] == 0)
    order: list[str] = []
    while ready:
        s = ready.pop(0)
        order.append(s)
        for b in nxt[s]:
            if b == s:
                continue
            indeg[b] -= 1
            if indeg[b] == 0:
                ready.append(b)
                ready.sort()
    rest = sorted(s for s in steps if s not in set(order))
    return order + rest, bool(rest)


def build_gaps(standards: Path = DEFAULT_STANDARDS, graph: Path = GRAPH, atlas_slim: Path = ATLAS_SLIM) -> dict:
    kg = KG.load(graph)
    slim = json.load(open(atlas_slim, encoding="utf-8"))
    attack_path = Path(standards) / "enterprise-attack.json"
    analytics = attack_analytic_counts(attack_path)

    # ---- rule links per technique, exactly as the v1 edges state them
    links = defaultdict(lambda: defaultdict(set))          # technique node -> link type -> rule ids
    for lt in LINK_TYPES:
        for e in kg.edges:
            if e["type"] == lt:
                links[e["target"]][lt].add(e["source"][len("rule:"):])

    def exact(t: str, lt: str) -> bool:
        return bool(links.get(t, {}).get(lt))

    def via_parent(t: str, lt: str) -> list[str]:
        return [p for p in kg.parents(t) if exact(p, lt)]

    def cover_kind(t: str | None) -> str:
        """How a step on technique node ``t`` is covered: one fixed label, strongest first."""
        if t is None:
            return "none"
        if exact(t, "direct"):
            return "direct"
        if via_parent(t, "direct"):
            return "direct-via-parent"
        if exact(t, "via-sigma-tag") or exact(t, "via-atomic-test"):
            return "weaker"
        if via_parent(t, "via-sigma-tag") or via_parent(t, "via-atomic-test"):
            return "weaker-via-parent"
        return "none"

    def is_covered(t: str | None) -> bool:
        return cover_kind(t) in ("direct", "direct-via-parent")

    # ---- chains
    family = {r["chain"] for r in kg.chains_with_path(FAMILY_FROM, FAMILY_TO)}
    chains, k_now = [], {}
    use_steps = defaultdict(list)                           # technique node -> step ids
    unresolved = defaultdict(list)
    for c in kg.chains():
        order, cyc = _stated_order(kg, c)
        rows, n, k, kw = [], 0, 0, 0
        for s in order:
            node = kg.nodes[s]
            t = kg.step_technique(s)
            stated = node.get("technique_stated")
            kind = cover_kind(t) if stated else None
            if stated:
                n += 1
                if t is None:
                    unresolved[stated].append(s)
                else:
                    use_steps[t].append(s)
                if kind in ("direct", "direct-via-parent"):
                    k += 1
                if kind in ("direct", "direct-via-parent", "weaker", "weaker-via-parent"):
                    kw += 1
            rows.append({
                "step": s, "step_kind": node["step_kind"], "technique_stated": stated,
                "technique": t[T:] if t else None, "technique_name": kg.nodes[t]["name"] if t else None,
                "tactic_stated": node.get("tactic_stated"),
                "covered": (kind in ("direct", "direct-via-parent")) if stated else None,
                "cover_kind": kind,
                "leads_to": sorted(e["target"] for e in kg.out(s, "leads-to")),
                "src": node["src"],
            })
        k_now[c] = k
        chains.append({"chain": c, "name": kg.nodes[c]["name"], "origin": kg.nodes[c]["origin"],
                       "src": kg.nodes[c]["src"], "in_prompt_injection_family": c in family,
                       "k": k, "k_with_weaker_links": kw, "n": n, "order_has_cycle": cyc, "steps": rows})

    # ---- ATLAS statements
    mitig = defaultdict(list)
    for src in sorted(slim["relationships"]):
        for e in slim["relationships"][src].get("mitigates", []):
            mitig[e["target"]].append({"id": e["source"], "name": slim["mitigations"][e["source"]]["name"],
                                       "src": {"file": "atlas", "ref": "relationships/%s/mitigates/%s" % (e["source"], e["target"])}})

    # ---- per technique
    techniques = []
    for t in sorted(use_steps):
        tid = t[T:]
        node = kg.nodes[t]
        steps = use_steps[t]
        chain_set = sorted({kg.nodes[s]["chain"] for s in steps})
        tactics = [{"id": e["target"][len("tactic:"):], "name": kg.nodes[e["target"]]["name"], "src": e["src"]}
                   for e in sorted(kg.out(t, "in-tactic"), key=lambda e: e["target"])]
        row = {
            "technique": tid, "name": node["name"], "framework": node["framework"], "src": node["src"],
            "revoked": node["revoked"], "deprecated": node["deprecated"],
            "tactics": tactics,
            "parents": [p[T:] for p in kg.parents(t)],
            "steps": len(steps), "chains": len(chain_set),
            "rule_links": {lt: sorted(links.get(t, {}).get(lt, ())) for lt in LINK_TYPES},
            "rule_links_on_parent": {lt: sorted({r for p in via_parent(t, lt) for r in links[p][lt]}) for lt in LINK_TYPES},
            "cover_kind": cover_kind(t),
            "covered": is_covered(t),
        }
        if not row["covered"]:
            # arithmetic: if a rule had a direct link to this technique, its steps and the uncovered
            # steps of its stated sub-techniques would count as covered.
            gain = defaultdict(int)
            for cand in [t] + kg.subtechniques(t):
                if cand == t or not is_covered(cand):
                    for s in use_steps.get(cand, ()):
                        gain[kg.nodes[s]["chain"]] += 1
            row["if_a_rule_existed"] = {
                "steps_gaining": sum(gain.values()),
                "chains_gaining_a_covered_step": len(gain),
                "chains_newly_at_2": sum(1 for c, g in gain.items() if k_now[c] < 2 <= k_now[c] + g),
                "chains_newly_at_3": sum(1 for c, g in gain.items() if k_now[c] < 3 <= k_now[c] + g),
                "chains_newly_at_4": sum(1 for c, g in gain.items() if k_now[c] < 4 <= k_now[c] + g),
                "family_chains_gaining": sum(1 for c in gain if c in family),
            }
            stated = {"atlas_mitigations": mitig.get(tid, []) if node["framework"] == "atlas" else [],
                      "atlas_attack_reference": None}
            ref = (slim["techniques"].get(tid) or {}).get("attack-reference") if node["framework"] == "atlas" else None
            if ref:
                a = analytics.get(ref["id"])
                stated["atlas_attack_reference"] = {
                    "id": ref["id"], "src": {"file": "atlas", "ref": "techniques/%s/attack-reference" % tid},
                    "attack_analytics": a["analytics"] if a else 0,
                    "attack_analytics_src": {"file": "attack", "ref": ",".join(a["strategies"])} if a else None,
                }
            row["sources_state"] = stated
        techniques.append(row)

    covered = [r for r in techniques if r["covered"]]
    unc = [r for r in techniques if not r["covered"]]
    top = sorted(unc, key=lambda r: (-r["chains"], -r["steps"], r["technique"]))[:10]
    headline = {
        "chains": len(chains),
        "techniques_used": len(techniques),
        "techniques_covered": len(covered),
        "techniques_not_covered": len(unc),
        "by_cover_kind": {k: sum(1 for r in techniques if r["cover_kind"] == k)
                          for k in ("direct", "direct-via-parent", "weaker", "weaker-via-parent", "none")},
        "by_framework": {fw: {"used": sum(1 for r in techniques if r["framework"] == fw),
                              "covered": sum(1 for r in covered if r["framework"] == fw)} for fw in ("atlas", "attack")},
        "steps_with_a_technique": sum(c["n"] for c in chains),
        "steps_covered": sum(c["k"] for c in chains),
        "chains_with_at_least_2_covered_steps": sum(1 for c in chains if c["k"] >= 2),
        "chains_with_at_least_3_covered_steps": sum(1 for c in chains if c["k"] >= 3),
        "chains_with_at_least_4_covered_steps": sum(1 for c in chains if c["k"] >= 4),
        "top_10_uncovered_by_chains": [{"technique": r["technique"], "name": r["name"], "chains": r["chains"],
                                        "steps": r["steps"]} for r in top],
        "family_chains": sorted(family),
    }
    return {
        "schema": SCHEMA,
        "about": "Gap view on top of knowledge graph v1. Generated by kavach_kg/gaps.py. Do not edit by hand. "
                 "Information only: no verdict, no alert, no judgement column.",
        "definitions": {
            "covered": "the step's technique has a direct rule link, or is a stated sub-technique of a technique that has one",
            "n": "steps of the chain that state a technique",
            "if_a_rule_existed": "arithmetic on the graph: steps on this technique, and uncovered steps on its stated "
                                 "sub-techniques, would count as covered. Not a promise that such a rule can be written.",
        },
        "sources": {
            "graph": {"file": "kavach_kg/data/kg_v1.json", "sha256": _sha256(Path(graph))},
            "atlas": {"file": "kavach_kg/data/atlas-2026.11.slim.json", "sha256": _sha256(Path(atlas_slim)),
                      "version": slim["collection"]["version"]},
            "attack": {"file": attack_path.name, "sha256": _sha256(attack_path)},
        },
        "headline": headline,
        "unresolved_step_labels": [{"stated": k, "steps": sorted(v)} for k, v in sorted(unresolved.items())],
        "techniques": techniques,
        "chains": chains,
    }


def dumps(view: dict) -> str:
    return json.dumps(view, indent=1, sort_keys=True, ensure_ascii=True) + "\n"


# ------------------------------------------------------------------------------------- queries
class GapView:
    """Read-only access to a generated gap file."""

    def __init__(self, view: dict) -> None:
        self.view = view
        self._tech = {r["technique"]: r for r in view["techniques"]}
        self._chain = {c["chain"]: c for c in view["chains"]}

    @classmethod
    def load(cls, path: Path | str = DEFAULT_OUT) -> "GapView":
        with open(path, encoding="utf-8") as fh:
            return cls(json.load(fh))

    def technique(self, technique_id: str) -> dict | None:
        return self._tech.get(technique_id)

    def chain(self, chain_id: str) -> dict | None:
        return self._chain.get(chain_id if chain_id.startswith("chain:") else "chain:atlas:" + chain_id)

    def uncovered(self, framework: str | None = None) -> list[dict]:
        return [r for r in self.view["techniques"] if not r["covered"] and framework in (None, r["framework"])]

    def what_would_help_most(self, top: int | None = None, framework: str | None = None) -> list[dict]:
        rows = sorted(self.uncovered(framework),
                      key=lambda r: (-r["if_a_rule_existed"]["chains_gaining_a_covered_step"],
                                     -r["if_a_rule_existed"]["chains_newly_at_2"],
                                     -r["if_a_rule_existed"]["steps_gaining"], r["technique"]))
        return rows if top is None else rows[:top]

    def family_chains(self) -> list[dict]:
        return [c for c in self.view["chains"] if c["in_prompt_injection_family"]]


# ------------------------------------------------------------------------------------ markdown
def _cell(text) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def render_markdown(view: dict) -> str:
    gv = GapView(view)
    h = view["headline"]
    out = []
    w = out.append
    w("# Knowledge graph: the gap view")
    w("")
    w("Generated by `kavach_kg/gaps.py` from knowledge graph v1. Do not edit by hand.")
    w("Everything below is copied or counted from MITRE's files and the rule registry. Information only.")
    w("")
    w("**How to read it.** A step is *covered* when an active Kavach rule has a `direct` link to the step's")
    w("technique, or to the technique it is an official sub-technique of. \"Covered\" means a rule cites the")
    w("technique. It does not mean the rule would fire. The \"if a rule existed\" columns are arithmetic on the")
    w("graph, not a promise that such a rule can be written. This view does not say whether Kavach could")
    w("ever observe a technique; that would be a judgement, and it has no column here.")
    w("")
    w("## Headline numbers")
    w("")
    w("| | |")
    w("|---|---|")
    w("| Chains (ATLAS case studies + Attack Flow flows) | %d |" % h["chains"])
    w("| Techniques used in chain steps | %d (ATLAS %d, ATT&CK %d) |" % (
        h["techniques_used"], h["by_framework"]["atlas"]["used"], h["by_framework"]["attack"]["used"]))
    w("| Techniques covered | %d (ATLAS %d, ATT&CK %d) |" % (
        h["techniques_covered"], h["by_framework"]["atlas"]["covered"], h["by_framework"]["attack"]["covered"]))
    w("| Techniques not covered | %d |" % h["techniques_not_covered"])
    bk = h["by_cover_kind"]
    w("| ...by link | direct %d; direct on the parent technique %d; only a weaker link (Sigma tag or Atomic test) %d; "
      "weaker link on the parent %d; no link %d |" % (bk["direct"], bk["direct-via-parent"], bk["weaker"],
                                                     bk["weaker-via-parent"], bk["none"]))
    w("| Steps that state a technique | %d |" % h["steps_with_a_technique"])
    w("| Steps covered | %d |" % h["steps_covered"])
    w("| Chains with at least 2 / 3 / 4 covered steps | %d / %d / %d |" % (
        h["chains_with_at_least_2_covered_steps"], h["chains_with_at_least_3_covered_steps"],
        h["chains_with_at_least_4_covered_steps"]))
    w("")
    w("### The ten uncovered techniques that appear in the most chains")
    w("")
    w("| Technique | Name | Chains | Steps |")
    w("|---|---|---|---|")
    for r in h["top_10_uncovered_by_chains"]:
        w("| %s | %s | %d | %d |" % (r["technique"], _cell(r["name"]), r["chains"], r["steps"]))
    w("")
    w("## What would help most: uncovered techniques")
    w("")
    w("Sorted by the number of chains that would gain a covered step. \"To 2\" = chains that would newly reach")
    w("two covered steps. \"Family\" = how many of the %d prompt-injection family chains would gain a step." % len(h["family_chains"]))
    w("Mitigations are the ATLAS mitigation ids stated for that technique. \"ATT&CK ref\" is ATLAS's own")
    w("cross-reference, with the number of ATT&CK analytics that technique has. \"Steps\" and \"Chains\" count")
    w("steps on exactly this id; \"chains gaining\" also counts the uncovered steps on its official")
    w("sub-techniques, so it can be larger.")
    w("")
    w("| Technique | Name | Tactic(s) | Steps | Chains | Weaker link | If a rule existed: chains gaining | To 2 | Family | ATLAS mitigations | ATT&CK ref (analytics) |")
    w("|---|---|---|---|---|---|---|---|---|---|---|")
    for r in gv.what_would_help_most():
        g = r["if_a_rule_existed"]
        st = r["sources_state"]
        ref = st["atlas_attack_reference"]
        weak = {"weaker": "yes", "weaker-via-parent": "on parent", "none": ""}[r["cover_kind"]]
        w("| %s | %s | %s | %d | %d | %s | %d | %d | %d | %s | %s |" % (
            r["technique"], _cell(r["name"]), _cell(", ".join(t["name"] for t in r["tactics"])), r["steps"], r["chains"],
            weak, g["chains_gaining_a_covered_step"], g["chains_newly_at_2"], g["family_chains_gaining"],
            " ".join(m["id"] for m in st["atlas_mitigations"]),
            ("%s (%d)" % (ref["id"], ref["attack_analytics"])) if ref else ""))
    w("")
    w("## Covered techniques")
    w("")
    w("| Technique | Name | Steps | Chains | How | Rules |")
    w("|---|---|---|---|---|---|")
    for r in sorted((r for r in view["techniques"] if r["covered"]), key=lambda r: (-r["chains"], r["technique"])):
        rules = r["rule_links"]["direct"] or r["rule_links_on_parent"]["direct"]
        how = "direct" if r["cover_kind"] == "direct" else "direct link on parent %s" % ", ".join(r["parents"])
        w("| %s | %s | %d | %d | %s | %s |" % (r["technique"], _cell(r["name"]), r["steps"], r["chains"], how,
                                             _cell(", ".join("`%s`" % x for x in rules))))
    w("")
    w("## The prompt-injection family, chain by chain")
    w("")
    w("These are the chains with a stated path from prompt injection (`AML.T0051` or a sub-technique) to")
    w("exfiltration or destruction through an agent tool (`AML.T0086`, `AML.T0101`). Steps are listed so that")
    w("every stated \"leads to\" link points forward.")
    for c in gv.family_chains():
        w("")
        w("### %s  %s" % (c["chain"].split(":")[-1], c["name"]))
        w("")
        w("Covered: **%d of %d** steps (%d with weaker links)." % (c["k"], c["n"], c["k_with_weaker_links"]))
        w("")
        w("| Step | Tactic (as stated) | Technique | Name | Covered | Leads to |")
        w("|---|---|---|---|---|---|")
        for s in c["steps"]:
            mark = {"direct": "yes", "direct-via-parent": "yes (parent)", "weaker": "no (weaker link only)",
                    "weaker-via-parent": "no (weaker link on parent)", "none": "no"}[s["cover_kind"]]
            w("| %s | %s | %s | %s | %s | %s |" % (
                s["step"].split(":")[-1], s["tactic_stated"] or "", s["technique"] or _cell(s["technique_stated"]),
                _cell(s["technique_name"] or ""), mark, " ".join(x.split(":")[-1] for x in s["leads_to"])))
    w("")
    w("## All chains: k of n")
    w("")
    w("| Chain | Name | Covered steps | With weaker links | Steps with a technique |")
    w("|---|---|---|---|---|")
    for c in sorted(view["chains"], key=lambda c: (-c["k"], c["chain"])):
        w("| %s | %s | %d | %d | %d |" % (c["chain"].split(":", 2)[-1], _cell(c["name"]), c["k"], c["k_with_weaker_links"], c["n"]))
    if view["unresolved_step_labels"]:
        w("")
        w("## Step labels that are not an id in the official files")
        w("")
        w("Kept as written; they count in n and can never be covered.")
        w("")
        for u in view["unresolved_step_labels"]:
            w("- `%s` (%d steps)" % (u["stated"], len(u["steps"])))
    w("")
    w("## Sources")
    w("")
    for k, v in sorted(view["sources"].items()):
        w("- %s: `%s`, sha256 `%s`" % (k, v["file"], v["sha256"]))
    w("")
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Build the gap view (JSON and Markdown).")
    ap.add_argument("--standards", type=Path, default=DEFAULT_STANDARDS)
    ap.add_argument("--out", type=Path, default=DEFAULT_OUT)
    ap.add_argument("--markdown", type=Path, default=DEFAULT_MD)
    a = ap.parse_args(argv)
    view = build_gaps(a.standards)
    for path, text in ((a.out, dumps(view)), (a.markdown, render_markdown(view))):
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        print("%s  %d bytes  sha256 %s" % (path, len(text.encode()), hashlib.sha256(text.encode()).hexdigest()))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
