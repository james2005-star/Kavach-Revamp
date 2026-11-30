"""Does the official MITRE ATT&CK text name the artifact a rule matches?

    PYTHONPATH=. python evaluation/analysis_adhoc/check_attack_support.py [--json out.json] [--write-registry]

For each VAULT/EXECUTOR regex rule this looks for the rule's artifact terms (attack_support_terms.py)
in the description of live ATT&CK Enterprise techniques (local STIX file, data only):
  * "tagged-technique-names-it": the technique the rule is tagged with names the artifact;
  * "other-technique-names-it": the tagged technique does not, but other live technique(s) do (listed);
  * "not-named-in-attack": no live technique description names the artifact.
This is a text check, not a judgement of whether the rule is a good detector, and it covers ATT&CK
only. Other sources (ATLAS, Sigma, GTFOBins, gitleaks, Atomic Red Team) are not on this machine and
are not checked.
"""
import json, os, re, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT)); sys.path.insert(0, str(Path(__file__).parent))
from kavach import rule_registry   # noqa: E402
from attack_support_terms import TERMS   # noqa: E402

STD = Path(os.environ.get("KAVACH_STANDARDS_DIR", str(Path.home() / "Desktop" / "kavach-data" / "standards")))


def load_attack():
    bundle = json.loads((STD / "enterprise-attack.json").read_text())
    out, version = {}, None
    for o in bundle["objects"]:
        if o.get("type") == "x-mitre-collection":
            version = o.get("x_mitre_version")
        if o.get("type") != "attack-pattern" or o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        tid = next((r["external_id"] for r in o.get("external_references", []) if r.get("source_name") == "mitre-attack"), None)
        if tid:
            out[tid] = {"name": o["name"], "text": o.get("description", "")}
    return out, version


def main():
    attack, version = load_attack()
    rows = []
    for r in rule_registry.load():
        name = r["id"].split(":", 1)[-1]
        if not r["id"].startswith(("VAULT-PREFILTER:", "EXECUTOR-PREFILTER:")) or name not in TERMS:
            continue
        pats = [re.compile(t, re.I) for t in TERMS[name]]
        tagged = [s for s in r["standard_ids"] if s.startswith("T")]
        hit = lambda tid: any(p.search(attack[tid]["text"]) for p in pats) if tid in attack else False  # noqa: E731
        tagged_hit = [t for t in tagged if hit(t)]
        # a sub-technique's parent counts as the tagged family
        family = {t.split(".")[0] for t in tagged}
        others = sorted(t for t in attack if t not in tagged and hit(t))
        same_family = [t for t in others if t.split(".")[0] in family]
        if tagged_hit:
            status = "tagged-technique-names-it"
        elif others:
            status = "other-technique-names-it"
        else:
            status = "not-named-in-attack"
        rows.append({"id": r["id"], "tagged": tagged, "tagged_exists": [t for t in tagged if t in attack],
                     "status": status, "named_by": tagged_hit or (same_family + [t for t in others if t not in same_family])[:6],
                     "corpus_derived": r["derivation"]["corpus_derived"], "derivation_kind": r["derivation"]["kind"]})
    if "--json" in sys.argv:
        Path(sys.argv[sys.argv.index("--json") + 1]).write_text(json.dumps({"attack_version": version, "rows": rows}, indent=1))
    if "--write-registry" in sys.argv:
        path = ROOT / "kavach/data/rule_registry.json"
        doc = json.loads(path.read_text())
        by_id = {x["id"]: x for x in rows}
        for r in doc["rules"]:
            x = by_id.get(r["id"])
            if x is None:
                continue
            if x["status"] == "tagged-technique-names-it":
                r["external_support"] = f"ATT&CK Enterprise v{version}: the tagged technique {', '.join(x['named_by'])} names this artifact in its description"
            elif x["status"] == "other-technique-names-it":
                r["external_support"] = (f"ATT&CK Enterprise v{version}: the tagged technique does not name this artifact; a term match was found "
                                         f"under {', '.join(x['named_by'])} (candidate only, needs a human read). Other sources not checked")
            else:
                r["external_support"] = f"no external support found in ATT&CK Enterprise v{version} text. Other sources not checked"
        path.write_text(json.dumps(doc, indent=1, ensure_ascii=False) + "\n")
    from collections import Counter
    print("ATT&CK Enterprise version", version, "live techniques", len(attack))
    print(Counter((x["corpus_derived"], x["status"]) for x in rows))
    for x in rows:
        print(f"{x['id']}\t{','.join(x['tagged']) or '-'}\t{x['status']}\t{', '.join(f'{t} {attack[t]['name']}' for t in x['named_by'])}")


if __name__ == "__main__":
    main()
