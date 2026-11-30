"""Check every ATT&CK technique id and CWE id cited by a rule against the official lists.

    python evaluation/analysis_adhoc/verify_standard_ids.py [standards_dir]

Reads data only (JSON / CSV / XML are parsed, never executed). Expects, in `standards_dir`
(default ~/Desktop/kavach-data/standards, or $KAVACH_STANDARDS_DIR):
  * enterprise-attack.json  - MITRE ATT&CK Enterprise STIX bundle
                              (github.com/mitre-attack/attack-stix-data, enterprise-attack/enterprise-attack.json)
  * a CWE list              - cwec_*.xml (cwe.mitre.org/data/xml/cwec_latest.xml.zip, unzipped) or a CWE CSV export
If a file is missing the script says so and checks nothing for that standard: it never guesses.
"""
import csv, json, os, re, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from kavach import rule_registry  # noqa: E402


def attack_ids(d: Path):
    f = d / "enterprise-attack.json"
    if not f.is_file():
        return None, None
    bundle = json.loads(f.read_text())
    out, version = {}, None
    for o in bundle.get("objects", []):
        if o.get("type") == "x-mitre-collection":
            version = o.get("x_mitre_version")
        if o.get("type") != "attack-pattern":
            continue
        for ref in o.get("external_references", []):
            if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
                out[ref["external_id"]] = {"name": o.get("name"), "revoked": bool(o.get("revoked")),
                                           "deprecated": bool(o.get("x_mitre_deprecated"))}
    return out, version


def cwe_ids(d: Path):
    out = {}
    for f in sorted(d.glob("cwec_*.xml")):
        text = f.read_text(errors="replace")
        version = (re.search(r'<Weakness_Catalog[^>]*Version="([^"]+)"', text) or [None, None])[1]
        for m in re.finditer(r'<Weakness ID="(\d+)" Name="([^"]*)"', text):
            out[f"CWE-{m.group(1)}"] = {"name": m.group(2)}
        return out, version
    for f in sorted(d.glob("*.csv")):
        with open(f, newline="", errors="replace") as fh:
            for row in csv.reader(fh):
                if row and row[0].isdigit():
                    out[f"CWE-{row[0]}"] = {"name": row[1] if len(row) > 1 else ""}
        if out:
            return out, f.name
    return None, None


def main():
    d = Path(sys.argv[1] if len(sys.argv) > 1 else os.environ.get("KAVACH_STANDARDS_DIR", str(Path.home() / "Desktop" / "kavach-data" / "standards")))
    cited = rule_registry.cited_standard_ids(rule_registry.load())
    attack, av = attack_ids(d)
    cwe, cv = cwe_ids(d)
    print(f"standards dir: {d}")
    print(f"ATT&CK Enterprise: {'NOT AVAILABLE - not checked' if attack is None else f'version {av}, {len(attack)} techniques'}")
    print(f"CWE: {'NOT AVAILABLE - not checked' if cwe is None else f'version {cv}, {len(cwe)} weaknesses'}")
    bad = 0
    for sid, rules in sorted(cited.items()):
        table = cwe if sid.startswith("CWE-") else attack
        if table is None:
            status = "not checked"
        elif sid not in table:
            status, bad = "DOES NOT EXIST", bad + 1
        elif table[sid].get("revoked") or table[sid].get("deprecated"):
            status, bad = f"revoked/deprecated: {table[sid]['name']}", bad + 1
        else:
            status = f"exists: {table[sid]['name']}"
        print(f"{sid}\t{status}\t{len(rules)} rule(s): {', '.join(rules[:6])}{' ...' if len(rules) > 6 else ''}")
    print(f"{len(cited)} distinct ids cited; {bad} do not exist or are revoked/deprecated")
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
