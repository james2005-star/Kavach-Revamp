#!/usr/bin/env python3
"""Step 2/3 of the per-rule test: read the published attack test sets as DATA and write one JSONL of
Linux/macOS commands (text only) plus a JSON of what was skipped and why. Nothing here runs a command.

Run with the system python3 (it has PyYAML; the project venv does not), from the work tree, so that no
file of the downloaded data is on the import path:

    python3 -E evaluation/rule_test/extract_sources.py --out-dir <private folder outside git>

Sources (all local copies, opened as data only):
  ART      redcanaryco/atomic-red-team atomics/T*/T*.yaml (MIT)
  CALDERA  mitre/stockpile data/abilities/*/*.yml, facts from data/sources/*.yml (Apache-2.0)
  CTID     center-for-threat-informed-defense/adversary_emulation_library */Emulation_Plan/yaml/*.yaml (Apache-2.0)
  GTFOBINS GTFOBins/GTFOBins.github.io _gtfobins/* with _data/functions.yml (GPL-3.0; read as data, not copied
           into git)

Template values: only the source's own defaults. ART: input_arguments[x].default. CALDERA: the first value of the
trait in the stockpile fact sources. CTID: input_arguments default, else the plan's own placeholder_values.yml
default. An input with a placeholder the source gives no value for is skipped and counted by reason. Literal
framework words the source leaves in its own defaults (ART's PathToAtomicsFolder) are kept as text.
Executors kept: sh and bash (ART), sh (CALDERA, CTID). GTFOBins snippets are shell text and kept as given.
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import re
from collections import Counter, defaultdict

import yaml

STD = "/Users/ishani/Desktop/kavach-data/standards"
SRC = os.path.join(STD, "ruletest-sources")
ART = os.path.join(STD, "atomic-red-team")
CAL = os.path.join(SRC, "stockpile/repo")
CTID = os.path.join(SRC, "adversary_emulation_library/repo")
GTFO = os.path.join(SRC, "GTFOBins.github.io/repo")
PH = re.compile(r"#\{([^}]+)\}")
OSES = {"linux", "macos", "darwin"}


def lines_of(cmd):
    return len([x for x in cmd.splitlines() if x.strip() and not x.strip().startswith("#")])


def art(items, skipped, chains):
    for path in sorted(glob.glob(os.path.join(ART, "atomics/T*/T*.yaml"))):
        with open(path, encoding="utf-8") as fh:
            doc = yaml.safe_load(fh)
        tech = doc.get("attack_technique")
        for k, t in enumerate(doc.get("atomic_tests") or []):
            plats = {p.lower() for p in (t.get("supported_platforms") or [])}
            if not plats & OSES:
                continue
            ex = t.get("executor") or {}
            name = (ex.get("name") or "").lower()
            if name not in ("sh", "bash"):
                skipped["ART"][f"executor {name or 'none'}"] += 1
                continue
            cmd = ex.get("command") or ""
            args = t.get("input_arguments") or {}
            missing = []

            def sub(m):
                key = m.group(1)
                d = (args.get(key) or {}).get("default") if isinstance(args.get(key), dict) else None
                if d is None or str(d) == "":
                    missing.append(key)
                    return m.group(0)
                return str(d)
            for _ in range(3):     # a default may itself hold a #{..} of another argument
                cmd2 = PH.sub(sub, cmd)
                if cmd2 == cmd:
                    break
                cmd = cmd2
            if missing or not cmd.strip():
                skipped["ART"]["placeholder without a default" if missing else "empty command"] += 1
                continue
            item = {"src": "ART", "id": t.get("auto_generated_guid") or f"{tech}-{k + 1}", "technique": tech,
                    "platforms": sorted(plats & OSES), "command": cmd, "lines": lines_of(cmd),
                    "elevation_required": bool(ex.get("elevation_required"))}
            items.append(item)
            if item["lines"] > 1:
                chains.append({"src": "ART", "kind": "one test, several command lines", "id": item["id"],
                               "technique": tech, "steps": item["lines"]})


def caldera_facts():
    facts = {}
    for path in sorted(glob.glob(os.path.join(CAL, "data/sources/*.yml"))):
        with open(path, encoding="utf-8") as fh:
            doc = yaml.safe_load(fh) or {}
        for f in doc.get("facts") or []:
            if isinstance(f, dict) and f.get("trait") and f.get("value") is not None:
                facts.setdefault(f["trait"], str(f["value"]))
    return facts


def caldera(items, skipped, chains):
    facts = caldera_facts()
    ab_tech = {}
    for path in sorted(glob.glob(os.path.join(CAL, "data/abilities/*/*.yml"))):
        with open(path, encoding="utf-8") as fh:
            doc = yaml.safe_load(fh) or []
        for a in doc:
            tech = a.get("technique_id") or (a.get("technique") or {}).get("attack_id")
            ab_tech[a.get("id")] = tech
            for pkey, execs in (a.get("platforms") or {}).items():
                plats = {p.strip().lower() for p in str(pkey).split(",")}
                if not plats & OSES:
                    continue
                for ekey, ex in (execs or {}).items():
                    names = {e.strip() for e in str(ekey).split(",")}
                    if "sh" not in names:
                        skipped["CALDERA"][f"executor {ekey}"] += 1
                        continue
                    cmd = str((ex or {}).get("command") or "")
                    missing = []

                    def sub(m):
                        key = m.group(1)
                        base = key.split("[")[0]
                        if base in facts:
                            return facts[base]
                        missing.append(key)
                        return m.group(0)
                    cmd = PH.sub(sub, cmd)
                    if missing or not cmd.strip():
                        skipped["CALDERA"]["fact with no value in the stockpile sources" if missing else "empty command"] += 1
                        continue
                    items.append({"src": "CALDERA", "id": f"{a.get('id')}:{pkey}", "technique": tech,
                                  "platforms": sorted({"macos" if p == "darwin" else p for p in plats & OSES}),
                                  "command": cmd, "lines": lines_of(cmd)})
    for path in sorted(glob.glob(os.path.join(CAL, "data/adversaries/*.yml"))):
        with open(path, encoding="utf-8") as fh:
            doc = yaml.safe_load(fh) or {}
        order = doc.get("atomic_ordering") or []
        if isinstance(order, list) and len(order) > 1:
            chains.append({"src": "CALDERA", "kind": "adversary profile (ordered abilities)", "id": doc.get("id"),
                           "name": doc.get("name"), "steps": len(order),
                           "techniques": [ab_tech.get(x) for x in order]})


def ctid(items, skipped, chains):
    for path in sorted(glob.glob(os.path.join(CTID, "*/Emulation_Plan/yaml/*.y*ml"))):
        plan = path.split(os.sep)[-4]
        pv = {}
        for pvp in glob.glob(os.path.join(CTID, plan, "Resources/placeholder_substitution/placeholder_values.yml")):
            with open(pvp, encoding="utf-8") as fh:
                for e in yaml.safe_load(fh) or []:
                    if isinstance(e, dict) and e.get("name") and e.get("default") is not None:
                        pv[e["name"]] = str(e["default"])
        with open(path, encoding="utf-8") as fh:
            doc = yaml.safe_load(fh) or []
        steps = []
        for it in doc:
            if not isinstance(it, dict) or "platforms" not in it:
                continue
            tech = (it.get("technique") or {}).get("attack_id")
            args = it.get("input_arguments") or {}
            for pkey, execs in (it.get("platforms") or {}).items():
                if str(pkey).lower() not in OSES:
                    continue
                for ekey, ex in (execs or {}).items():
                    if str(ekey) != "sh":
                        skipped["CTID"][f"executor {ekey}"] += 1
                        continue
                    cmd = str((ex or {}).get("command") or "")
                    missing = []

                    def sub(m):
                        key = m.group(1)
                        d = (args.get(key) or {}).get("default") if isinstance(args.get(key), dict) else None
                        if d is not None and str(d) != "":
                            return str(d)
                        missing.append(key)
                        return m.group(0)
                    cmd = PH.sub(sub, cmd)
                    for k, v in pv.items():
                        cmd = cmd.replace(k, v)
                    if missing or not cmd.strip():
                        skipped["CTID"]["placeholder with no value in the plan" if missing else "empty command"] += 1
                        steps.append((it.get("procedure_step"), tech, False))
                        continue
                    items.append({"src": "CTID", "id": f"{plan}:{it.get('id')}", "plan": plan, "technique": tech,
                                  "platforms": [str(pkey).lower().replace("darwin", "macos")],
                                  "procedure_step": str(it.get("procedure_step")), "command": cmd, "lines": lines_of(cmd)})
                    steps.append((it.get("procedure_step"), tech, True))
        if steps:
            chains.append({"src": "CTID", "kind": "emulation plan, ordered procedure steps (Linux part)",
                           "id": os.path.basename(path), "plan": plan, "steps": len(steps),
                           "steps_with_all_values": sum(1 for s in steps if s[2]),
                           "techniques": [s[1] for s in steps]})


def gtfobins(items, skipped, chains):
    with open(os.path.join(GTFO, "_data/functions.yml"), encoding="utf-8") as fh:
        fdef = yaml.safe_load(fh)
    for path in sorted(glob.glob(os.path.join(GTFO, "_gtfobins/*"))):
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        m = re.match(r"^---\n(.*?)\n(\.\.\.|---)", text, re.S)
        if not m:
            skipped["GTFOBINS"]["no front matter"] += 1
            continue
        doc = yaml.safe_load(m.group(1)) or {}
        name = os.path.basename(path)
        for fn, examples in (doc.get("functions") or {}).items():
            for j, ex in enumerate(examples or []):
                techs = ex.get("mitre") or (fdef.get(fn) or {}).get("mitre") or []
                codes = [("plain", ex.get("code"))]
                for cname, c in (ex.get("contexts") or {}).items():
                    if isinstance(c, dict) and c.get("code"):
                        codes.append((cname, c["code"]))
                for cname, code in codes:
                    if not code:
                        continue
                    for tech in techs:
                        items.append({"src": "GTFOBINS", "id": f"{name}:{fn}:{j}:{cname}", "technique": tech,
                                      "function": fn, "platforms": ["linux"], "command": str(code), "lines": lines_of(str(code))})


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out-dir", required=True)
    a = ap.parse_args()
    items, chains = [], []
    skipped = defaultdict(Counter)
    for f in (art, caldera, ctid, gtfobins):
        f(items, skipped, chains)
    os.makedirs(a.out_dir, exist_ok=True)
    with open(os.path.join(a.out_dir, "inputs.jsonl"), "w", encoding="utf-8") as fh:
        for i, it in enumerate(items):
            it["n"] = i
            fh.write(json.dumps(it, ensure_ascii=False) + "\n")
    summary = {"items": Counter(i["src"] for i in items),
               "skipped": {k: dict(v) for k, v in skipped.items()},
               "techniques_per_source": {s: len({i["technique"] for i in items if i["src"] == s}) for s in ("ART", "CALDERA", "CTID", "GTFOBINS")},
               "chains": chains}
    with open(os.path.join(a.out_dir, "inputs-summary.json"), "w", encoding="utf-8") as fh:
        json.dump(summary, fh, indent=1, default=dict)
    print(json.dumps({k: summary[k] for k in ("items", "skipped", "techniques_per_source")}, indent=1, default=dict))


if __name__ == "__main__":
    main()
