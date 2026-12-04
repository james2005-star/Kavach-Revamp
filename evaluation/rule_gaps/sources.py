"""Step 3 of docs/rule-gaps-plan.md: published detection rules for each kept technique, and whether each can be
read by a hook (command line or file path alone). Data is read, never run.

Two parts, because PyYAML is on the system python and tomllib needs python >= 3.11:

    /usr/bin/python3 -I evaluation/rule_gaps/sources.py --part yaml        # Sigma, Falco, ATT&CK analytics
    .venv/bin/python -I evaluation/rule_gaps/sources.py --part elastic     # Elastic (ids, levels, fields only)
    /usr/bin/python3 -I evaluation/rule_gaps/sources.py --part merge

Elastic License v2: only rule ids, names, severities and field names are written; no query text.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
STD = Path.home() / "Desktop" / "kavach-data" / "standards"
MS = STD / "multistep-sources"
SIGMA = STD / "sigma"
FALCO = MS / "falco-rules" / "rules"
ELASTIC = MS / "elastic-detection-rules" / "rules"
ATTACK = STD / "enterprise-attack.json"
RES = REPO / "evaluation" / "rule_gaps" / "results"
FILTER = RES / "filter.json"

SIGMA_FOLDERS = ("rules", "rules-emerging-threats", "rules-threat-hunting")
FALCO_FILES = ("falco_rules.yaml", "falco-incubating_rules.yaml", "falco-sandbox_rules.yaml")
ELASTIC_DIRS = ("linux", "macos", "cross-platform")
SIGMA_MODS_OK = {"contains", "startswith", "endswith", "all", "re", "i", "m", "s"}  # re flags i/m/s ride on re
ELASTIC_VISIBLE = {"process.command_line", "process.args", "file.path"}
ELASTIC_KIND = {"event.type", "event.action", "event.category", "host.os.type"}
FALCO_VISIBLE = {"proc.cmdline", "proc.args", "fd.name"}
FALCO_KIND = {"evt.type", "evt.dir", "evt.is_open_write", "evt.is_open_read"}
LEVEL_VERDICT = {"critical": ("prompt review", "ESCALATE"), "high": ("prompt review", "ESCALATE"),
                 "medium": ("review", "ESCALATE"), "low": ("informational", None),
                 "informational": ("informational", None)}


def kept() -> list:
    return [t for t in json.loads(FILTER.read_text())["techniques"] if t["keep"]]


# ----------------------------------------------------------------------------------------------- Sigma
def sigma_fields(det: dict) -> tuple:
    """(fields, modifiers, has_keywords) over every selection and filter of a Sigma detection."""
    fields, mods, kw = set(), set(), False

    def walk(v):
        nonlocal kw
        if isinstance(v, dict):
            for k in v:
                parts = str(k).split("|")
                fields.add(parts[0])
                mods.update(parts[1:])
        elif isinstance(v, list):
            for x in v:
                if isinstance(x, (dict, list)):
                    walk(x)
                else:
                    kw = True
        elif v is not None:
            kw = True

    for name, v in det.items():
        if name in ("condition", "timeframe"):
            continue
        walk(v)
    return fields, mods, kw


def sigma_usable(rule: dict) -> tuple:
    ls = rule.get("logsource") or {}
    det = rule.get("detection") or {}
    fields, mods, kw = sigma_fields(det)
    cat, svc = ls.get("category"), ls.get("service")
    if svc == "auditd":
        types = set()
        for name, v in det.items():
            for d in (v if isinstance(v, list) else [v]):
                if isinstance(d, dict):
                    for k, val in d.items():
                        if str(k).split("|")[0] == "type":
                            types.update(val if isinstance(val, list) else [val])
        allowed = set()
        if types == {"EXECVE"}:
            allowed = {"type"} | {f"a{i}" for i in range(10)}
        elif types == {"PATH"}:
            allowed = {"type", "name"}
        visible = allowed
        read_as = "auditd " + "/".join(sorted(map(str, types))) if types else "auditd (no type)"
    elif cat == "process_creation":
        visible, read_as = {"CommandLine"}, "command line"
    elif cat == "file_event":
        visible, read_as = {"TargetFilename"}, "file path"
    elif not fields and kw:
        # A keyword rule is matched against the log's own text. With no auditd service, the rule does not
        # state that this text is a command line (lnx_privileged_user_creation names the auth log in
        # logsource.definition), so it is not read as one.
        return False, ["<keywords on a log whose text is not stated to be a command line>"], None, sorted(mods)
    else:
        visible, read_as = set(), None
    if kw and cat in ("process_creation", "file_event"):
        # plain keyword lists inside a process/file rule have no stated field; not read here
        return False, sorted(fields) + ["<keywords without a field>"], None, sorted(mods)
    bad = sorted(f for f in fields if f not in visible)
    if bad or read_as is None:
        return False, bad or sorted(fields) or ["<logsource not readable>"], None, sorted(mods)
    return True, [], read_as, sorted(mods)


def sigma_rules(ids: set) -> dict:
    import yaml

    out = {i: [] for i in ids}
    for folder in SIGMA_FOLDERS:
        for p in sorted((SIGMA / folder).rglob("*.yml")):
            try:
                docs = list(yaml.safe_load_all(p.read_text()))
            except Exception:
                continue
            for rule in docs:
                if not isinstance(rule, dict) or "detection" not in rule:
                    continue
                if rule.get("status") in ("deprecated", "unsupported"):
                    continue
                prod = (rule.get("logsource") or {}).get("product")
                if prod not in ("linux", "macos"):
                    continue
                tags = {str(t).lower() for t in rule.get("tags") or []}
                for tid in ids:
                    if "attack." + tid.lower() in tags:
                        ok, bad, read_as, mods = sigma_usable(rule)
                        lvl = rule.get("level")
                        meaning, verdict = LEVEL_VERDICT.get(lvl, (None, None))
                        rec = {"source": "sigma", "id": rule.get("id"), "title": rule.get("title"),
                               "file": str(p.relative_to(SIGMA)), "status": rule.get("status"), "level": lvl,
                               "logsource": rule.get("logsource"), "usable": ok,
                               "not_visible_fields": bad, "read_as": read_as, "modifiers": mods,
                               "level_meaning": meaning, "implied_verdict": verdict}
                        if ok:
                            unsupported = sorted(set(mods) - SIGMA_MODS_OK)
                            rec["evaluable"] = not unsupported
                            if unsupported:
                                rec["not_evaluated_reason"] = "modifier " + ",".join(unsupported)
                        out[tid].append(rec)
    return out


# ----------------------------------------------------------------------------------------------- Falco
FIELD_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*\.[A-Za-z_][A-Za-z0-9_.]*)")
QUOTED = re.compile(r'"(?:[^"\\]|\\.)*"|\'(?:[^\'\\]|\\.)*\'')


def unquoted(text: str) -> str:
    """The condition with quoted string literals removed, so a value like "access.log" is not read as a field."""
    return QUOTED.sub('""', text)


def falco_rules(ids: set) -> dict:
    import yaml

    items = []
    for f in FALCO_FILES:
        items += [(f, x) for x in (yaml.safe_load((FALCO / f).read_text()) or [])]
    macros = {x["macro"]: x.get("condition", "") for _, x in items if isinstance(x, dict) and "macro" in x}
    lists = {x["list"] for _, x in items if isinstance(x, dict) and "list" in x}

    def fields_of(cond: str, seen: set) -> set:
        got = set(m.split("[")[0] for m in FIELD_RE.findall(unquoted(cond)))
        for tok in re.findall(r"[A-Za-z_][A-Za-z0-9_]*", cond):
            if tok in macros and tok not in seen and tok not in lists:
                seen.add(tok)
                got |= fields_of(macros[tok], seen)
        return got

    out = {i: [] for i in ids}
    for f, x in items:
        if not isinstance(x, dict) or "rule" not in x:
            continue
        tags = {str(t) for t in x.get("tags") or []}
        for tid in ids:
            if tid in tags:
                flds = fields_of(x.get("condition", ""), set())
                bad = sorted(fl for fl in flds if fl not in FALCO_VISIBLE | FALCO_KIND)
                out[tid].append({"source": "falco", "id": x["rule"], "file": f, "level": x.get("priority"),
                                 "logsource": x.get("source", "syscall"), "usable": not bad,
                                 "not_visible_fields": bad, "level_meaning": None, "implied_verdict": None,
                                 "evaluable": False if not bad else None,
                                 "not_evaluated_reason": "Falco condition evaluator not built" if not bad else None})
    return out


# ----------------------------------------------------------------------------------------------- ATT&CK
def attack_analytics(ids: set) -> dict:
    objs = json.loads(ATTACK.read_text())["objects"]
    by_id = {o["id"]: o for o in objs}
    ext = {}
    for o in objs:
        for r in o.get("external_references", []):
            if r.get("source_name") == "mitre-attack":
                ext[o["id"]] = r.get("external_id")
    out = {i: [] for i in ids}
    for r in objs:
        if r.get("type") != "relationship" or r.get("relationship_type") != "detects":
            continue
        tid = ext.get(r["target_ref"])
        if tid not in ids:
            continue
        s = by_id.get(r["source_ref"])
        if not s or s.get("revoked") or s.get("x_mitre_deprecated"):
            continue
        ans = []
        for ar in s.get("x_mitre_analytic_refs", []):
            a = by_id.get(ar)
            if not a or not set(a.get("x_mitre_platforms", [])) & {"Linux", "macOS"}:
                continue
            ans.append({"id": ext.get(ar), "platforms": a.get("x_mitre_platforms"),
                        "log_sources": sorted({f"{l.get('name')} ({l.get('channel')})"
                                               for l in a.get("x_mitre_log_source_references", [])})})
        out[tid].append({"source": "attack", "id": ext.get(s["id"]), "name": s.get("name"), "analytics": ans,
                         "usable": False, "note": "prose analytic, no machine-readable condition"})
    return out


# ----------------------------------------------------------------------------------------------- Elastic
def elastic_rules(ids: set) -> dict:
    import tomllib

    out = {i: [] for i in ids}
    for d in ELASTIC_DIRS:
        for p in sorted((ELASTIC / d).glob("*.toml")):
            try:
                doc = tomllib.loads(p.read_text())
            except Exception:
                continue
            rule = doc.get("rule", {})
            tids = set()
            for th in rule.get("threat", []) or []:
                for te in th.get("technique", []) or []:
                    tids.add(te.get("id"))
                    for st in te.get("subtechnique", []) or []:
                        tids.add(st.get("id"))
            hit = tids & ids
            if not hit:
                continue
            q = rule.get("query", "") or ""
            lang = rule.get("language") or rule.get("type")
            flds = set(FIELD_RE.findall(unquoted(q)))
            bad = sorted(f for f in flds if f not in ELASTIC_VISIBLE | ELASTIC_KIND)
            if rule.get("type") in ("machine_learning", "threshold", "new_terms") and not bad:
                bad = [f"<rule type {rule.get('type')}>"]
            sev = rule.get("severity")
            meaning, verdict = LEVEL_VERDICT.get(sev, (None, None))
            for tid in hit:
                out[tid].append({"source": "elastic", "id": rule.get("rule_id"), "title": rule.get("name"),
                                 "file": f"rules/{d}/{p.name}", "level": sev, "language": lang,
                                 "logsource": {"index": rule.get("index")}, "usable": not bad,
                                 "not_visible_fields": bad, "level_meaning": meaning, "implied_verdict": verdict,
                                 "maturity": (doc.get("metadata") or {}).get("maturity")})
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--part", choices=("yaml", "elastic", "merge"), required=True)
    a = ap.parse_args()
    ids = {t["technique"] for t in kept()}
    if a.part == "yaml":
        s, f, at = sigma_rules(ids), falco_rules(ids), attack_analytics(ids)
        (RES / "sources-yaml.json").write_text(json.dumps({"sigma": s, "falco": f, "attack": at}, indent=1,
                                                          sort_keys=True) + "\n")
    elif a.part == "elastic":
        (RES / "sources-elastic.json").write_text(json.dumps({"elastic": elastic_rules(ids)}, indent=1,
                                                             sort_keys=True) + "\n")
    else:
        y = json.loads((RES / "sources-yaml.json").read_text())
        e = json.loads((RES / "sources-elastic.json").read_text())
        rows = []
        for t in kept():
            tid = t["technique"]
            rules = y["sigma"][tid] + e["elastic"][tid] + y["falco"][tid]
            rows.append({"technique": tid, "name": t["name"], "sandworm": t["sandworm"], "rules": rules,
                         "attack_detection_strategies": y["attack"][tid],
                         "n_rules": len(rules), "n_usable": sum(r["usable"] for r in rules),
                         "n_evaluable": sum(bool(r.get("evaluable")) for r in rules)})
        summary = {"kept_techniques": len(rows),
                   "with_any_published_rule": sum(r["n_rules"] > 0 for r in rows),
                   "with_a_usable_rule": sum(r["n_usable"] > 0 for r in rows),
                   "with_an_evaluable_rule": sum(r["n_evaluable"] > 0 for r in rows),
                   "rules_found": sum(r["n_rules"] for r in rows),
                   "rules_usable": sum(r["n_usable"] for r in rows),
                   "rules_evaluable": sum(r["n_evaluable"] for r in rows)}
        (RES / "sources.json").write_text(json.dumps({"plan": "docs/rule-gaps-plan.md", "summary": summary,
                                                      "techniques": rows}, indent=1, sort_keys=True) + "\n")
        (RES / "sources-yaml.json").unlink()
        (RES / "sources-elastic.json").unlink()
        print(json.dumps(summary, indent=1))
    return 0


if __name__ == "__main__":
    if "--part" in sys.argv and "yaml" in sys.argv or "merge" in sys.argv:
        try:
            import yaml  # noqa: F401
        except ImportError:  # under -I the user site is off; add it by name
            import site

            sys.path.append(site.getusersitepackages())
    raise SystemExit(main())
