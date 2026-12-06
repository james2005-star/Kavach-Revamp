"""Step 1: read Atomic Red Team's YAML (and SigmaHQ's rule YAML) as text. NOTHING IS EXECUTED.

Plan: docs/atomic-red-team-plan.md, sections 2, 3 and 6. Run with `python3 -I` so that nothing in the data
folders can be imported. Needs PyYAML (the version range of requirements-kg.txt); the evaluation step does not.

  python3 -I evaluation/atomic_red_team/extract.py --atomics DIR/atomics --sigma DIR/rules --out PRIVATE_DIR

Writes PRIVATE_DIR/tests.json (holds command text: keep it outside the repository) and
PRIVATE_DIR/sigma_refs.json (GUIDs and technique ids only).
"""
import argparse
import glob
import json
import os
import re
import sys

ATOMICS_FOLDER = "/home/user/AtomicRedTeam/atomics"      # plan section 3: $HOME/AtomicRedTeam/atomics
PLATFORMS = ("linux", "macos")
EXECUTORS = ("sh", "bash")
GUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
PAGE = re.compile(r"atomic-red-team/[^\s\"')>]*?(T\d{4}(?:\.\d{3})?)", re.I)
PLACEHOLDER = re.compile(r"#\{[^}]*\}")


def fill(command, input_arguments, atomics_folder=ATOMICS_FOLDER):
    """Atomic's own filling (Invoke-AtomicRedTeam, Merge-InputArgs): every `#{name}` becomes the argument's
    default, then `$PathToAtomicsFolder` and `PathToAtomicsFolder` become the atomics folder. One pass."""
    out = command
    for name, spec in (input_arguments or {}).items():
        default = spec.get("default") if isinstance(spec, dict) else None
        out = out.replace("#{" + str(name) + "}", "" if default is None else str(default))
    return out.replace("$PathToAtomicsFolder", atomics_folder).replace("PathToAtomicsFolder", atomics_folder)


def keep(test):
    """None when the test is kept, else why it is left out (plan section 2)."""
    platforms = test.get("supported_platforms") or []
    executor = test.get("executor") or {}
    if not any(p in PLATFORMS for p in platforms):
        return "other platforms only"
    if executor.get("name") not in EXECUTORS:
        return "executor " + str(executor.get("name"))
    if not isinstance(executor.get("command"), str) or not executor["command"].strip():
        return "no command"
    if not isinstance(test.get("auto_generated_guid"), str) or not GUID.fullmatch(test["auto_generated_guid"]):
        return "no guid"
    return None


def read_techniques(documents):
    """`documents`: parsed technique files. Returns (kept tests, counts). Reads only; runs nothing."""
    kept, counts, seen = [], {"tests_found": 0, "left_out": {}}, set()
    for doc in documents:
        if not isinstance(doc, dict):
            continue
        for test in doc.get("atomic_tests") or []:
            counts["tests_found"] += 1
            why = keep(test)
            if why is None and test["auto_generated_guid"] in seen:
                why = "guid seen twice"
            if why is not None:
                counts["left_out"][why] = counts["left_out"].get(why, 0) + 1
                continue
            seen.add(test["auto_generated_guid"])
            executor = test["executor"]
            command = executor["command"]
            deps = test.get("dependencies") or []
            filled = fill(command, test.get("input_arguments"))
            kept.append({
                "guid": test["auto_generated_guid"],
                "technique": str(doc.get("attack_technique")),
                "name": str(test.get("name")),
                "platforms": sorted(p for p in (test.get("supported_platforms") or []) if p in PLATFORMS),
                "executor": executor["name"],
                "elevation_required": bool(executor.get("elevation_required")),
                "has_cleanup": bool(executor.get("cleanup_command")),
                "prerequisites": len(deps),
                "has_placeholder": bool(PLACEHOLDER.search(command)) or "PathToAtomicsFolder" in command,
                "placeholder_left": bool(PLACEHOLDER.search(filled)),
                "command_unfilled": command,
                "command": filled,
            })
    counts["kept"] = len(kept)
    return kept, counts


def sigma_refs(texts):
    """`texts`: (parsed rule or None, raw text) per rule file. GUIDs a rule names in its `simulation` field, and
    the technique ids of Atomic Red Team URLs in the rule text."""
    guids, pages, rules_with_url = set(), set(), 0
    for rule, raw in texts:
        for sim in (rule.get("simulation") or []) if isinstance(rule, dict) else []:
            if isinstance(sim, dict) and str(sim.get("type")) == "atomic-red-team" and GUID.fullmatch(str(sim.get("atomic_guid"))):
                guids.add(sim["atomic_guid"])
        found = set(PAGE.findall(raw))
        rules_with_url += bool(found)
        pages |= found
    return {"simulation_guids": sorted(guids), "page_techniques": sorted(pages), "rules_with_atomic_url": rules_with_url}


def main():
    import yaml                                        # PyYAML; safe_load only: data, never code
    ap = argparse.ArgumentParser()
    ap.add_argument("--atomics", required=True)
    ap.add_argument("--sigma", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    docs = []
    for path in sorted(glob.glob(os.path.join(a.atomics, "T*", "T*.yaml"))):
        with open(path, encoding="utf-8") as fh:
            docs.append(yaml.safe_load(fh))
    kept, counts = read_techniques(docs)
    counts["technique_files"] = len(docs)
    texts = []
    for path in sorted(glob.glob(os.path.join(a.sigma, "**", "*.yml"), recursive=True)):
        with open(path, encoding="utf-8") as fh:
            raw = fh.read()
        try:
            rule = yaml.safe_load(raw)
        except yaml.YAMLError:
            rule = None
        texts.append((rule, raw))
    refs = sigma_refs(texts)
    refs["rule_files"] = len(texts)
    os.makedirs(a.out, exist_ok=True)
    with open(os.path.join(a.out, "tests.json"), "w", encoding="utf-8") as fh:
        json.dump({"counts": counts, "tests": kept}, fh)
    with open(os.path.join(a.out, "sigma_refs.json"), "w", encoding="utf-8") as fh:
        json.dump(refs, fh, indent=1)
    print(json.dumps({"counts": counts, "sigma": {k: (len(v) if isinstance(v, list) else v) for k, v in refs.items()}}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
