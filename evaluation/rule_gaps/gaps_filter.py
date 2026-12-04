"""Steps 1 and 2 of docs/rule-gaps-plan.md: the ATT&CK gap list and the relevance filter fixed in that plan.

Reads data only (no downloaded code is run). Needs PyYAML (the system python3 has it):

    /usr/bin/python3 -I evaluation/rule_gaps/gaps_filter.py
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

try:
    import yaml
except ImportError:  # under -I the user site is off; add it by name (never the current or script folder)
    import site

    sys.path.append(site.getusersitepackages())
    import yaml

REPO = Path(__file__).resolve().parents[2]
STD = Path.home() / "Desktop" / "kavach-data" / "standards"
GAPS = REPO / "kavach_kg" / "data" / "kg_gaps_v1.json"
ATTACK = STD / "enterprise-attack.json"
ATOMIC = STD / "atomic-red-team" / "atomics"
OUT = REPO / "evaluation" / "rule_gaps" / "results" / "filter.json"
SANDWORM = ("T1505.003", "T1033", "T1082", "T1021.002", "T1569.002", "T1056.001")


def attack_techniques() -> dict:
    out = {}
    for o in json.loads(ATTACK.read_text())["objects"]:
        if o.get("type") != "attack-pattern":
            continue
        ext = [r["external_id"] for r in o.get("external_references", []) if r.get("source_name") == "mitre-attack"]
        if ext:
            out[ext[0]] = o
    return out


def atomic_shell_tests(tid: str) -> list:
    p = ATOMIC / tid / f"{tid}.yaml"
    if not p.exists():
        return []
    doc = yaml.safe_load(p.read_text()) or {}
    got = []
    for t in doc.get("atomic_tests") or []:
        plats = {str(x).lower() for x in t.get("supported_platforms") or []}
        ex = (t.get("executor") or {}).get("name")
        if plats & {"linux", "macos"} and ex in ("sh", "bash"):
            got.append({"guid": t.get("auto_generated_guid"), "name": t.get("name"),
                        "platforms": sorted(plats & {"linux", "macos"}), "executor": ex})
    return got


def main() -> int:
    gaps = json.loads(GAPS.read_text())
    rows = [t for t in gaps["techniques"] if t["framework"] == "attack" and not t["covered"]]
    atlas_left = sorted(t["technique"] for t in gaps["techniques"] if t["framework"] == "atlas" and not t["covered"])
    missing_sw = [s for s in SANDWORM if s not in {r["technique"] for r in rows}]
    if missing_sw:
        sys.exit(f"Sandworm techniques not in the ATT&CK gap rows: {missing_sw}")
    att = attack_techniques()
    out = []
    for r in sorted(rows, key=lambda r: r["technique"]):
        tid = r["technique"]
        o = att.get(tid)
        rec = {"technique": tid, "name": r["name"], "cover_kind": r["cover_kind"], "chains": r["chains"],
               "steps": r["steps"], "sandworm": tid in SANDWORM}
        if o is None or o.get("revoked") or o.get("x_mitre_deprecated"):
            rec.update(platforms=[], keep=False, reason="not an active technique in ATT&CK 20.1")
            out.append(rec)
            continue
        plats = o.get("x_mitre_platforms") or []
        rec["platforms"] = plats
        rec["tactics"] = [p["phase_name"] for p in o.get("kill_chain_phases", [])]
        a = bool(set(plats) & {"Linux", "macOS"})
        tests = atomic_shell_tests(tid) if a else []
        rec["atomic_shell_tests"] = tests
        if not a:
            rec.update(keep=False, reason="platform")
        elif not tests:
            rec.update(keep=False, reason="no Linux/macOS shell test in Atomic Red Team")
        else:
            rec.update(keep=True, reason="kept")
        out.append(rec)
    summary = {
        "attack_gap_rows": len(out),
        "kept": sum(r["keep"] for r in out),
        "dropped_platform": sum(r["reason"] == "platform" for r in out),
        "dropped_no_shell_test": sum(r["reason"].startswith("no Linux") for r in out),
        "dropped_inactive": sum(r["reason"].startswith("not an active") for r in out),
        "atlas_left_uncovered": len(atlas_left),
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps({"plan": "docs/rule-gaps-plan.md", "summary": summary, "techniques": out,
                               "atlas_out_of_scope": atlas_left}, indent=1, sort_keys=True) + "\n")
    print(json.dumps(summary, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
