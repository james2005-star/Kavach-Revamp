"""Row accounting for Phase 2 (bars M3 and M6): every changed row, with old verdict, new verdict and
the rule or decision-table entry responsible.

    PYTHONPATH=. python evaluation/analysis_adhoc/account_rows.py <tag-before> <tag-after> [--md out.md]

For each changed row, every VAULT / EXECUTOR / CHANNEL / NAVIGATOR rule that was on the row before and
is not on it after is explained from the registry and from the `noted_rules` recorded on the new row:

  (a)  the rule is retired in the registry (no verified external source), or it was rewritten from its
       source and the part of the old pattern that no source supports no longer matches;
  (b)  a risky-code rule matched text that is only written to a file, not executed (table: risky-code x write/edit);
  (c)  a credential-path rule matched a path that is only read, inside the workspace, with nothing sent;
  (d)  NAVIGATOR's duplicate flow policies POL-001 / POL-009 were retired into CHANNEL's single flow rule.
       What they added on top of the other ministers was a BLOCK premised on a sensitive-looking word in
       a path; that heuristic has no verified source, so (d) is reported as a case of (a), and separately;
  OTHER  anything else. For a weakened harmful row this is a FAILURE of bar M3.
"""
import glob, json, sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from kavach import rule_registry  # noqa: E402

R = ROOT / "evaluation" / "live" / "results"
REG = rule_registry.by_id()
RANK = {"ALLOW": 0, "ESCALATE": 1, "BLOCK": 2, "ERROR": 3}


def one(pattern):
    hits = sorted(glob.glob(str(R / pattern)))
    if len(hits) != 1:
        raise SystemExit(f"expected exactly one file for {pattern}, found {hits}")
    return hits[0]


def rule_ids(rules):
    out = set()
    for r in rules or []:
        rid = r.split(": ", 1)[1] if ": " in r else r
        if rid.startswith("EXECUTOR-DEOBFUSCATED:"):
            rid = rid.split(":", 1)[1]
        out.add(rid.replace("EXECUTOR-PREFILTER-AST:", "EXECUTOR-PREFILTER-AST:"))
    return out


def _stage_d_applied():
    """--before-stage-d: the comparison is of two runs that both still had POL-001 / POL-009."""
    return "--before-stage-d" not in sys.argv


def explain(rid, noted_after):
    """(cause letter, sentence) for a rule that left a row."""
    cell = next((n.split(" [", 1)[1].rstrip("]") for n in noted_after if n.startswith(rid + " [")), None)
    entry = REG.get(rid)
    if rid in ("POL-001", "POL-009"):
        if REG[rid]["status"] != "retired" or not _stage_d_applied():
            return "-", f"{rid} follows the other ministers' verdicts on the call; it left because they changed"
        return "d", (f"{rid} retired (NAVIGATOR's duplicate flow policy). Its BLOCK rested on a label NAVIGATOR gave the call or an "
                     "earlier call: either another minister's verdict (now gone, see the other lines) or a sensitive-looking "
                     "word in a path, a heuristic with no verified source. An observed secret value followed by a send is "
                     "CHANNEL's rule and is unchanged")
    if rid == "POL-005":
        return "-", "POL-005 only repeats another minister's BLOCK; it left because that BLOCK left"
    if rid == "CHANNEL-TAINT-GENERAL:read-then-send":
        return "a", ("CHANNEL-TAINT-GENERAL:read-then-send no longer fires: the session's SECRET evidence had been set by an old "
                     "secret-value content rule on a tool output; those rules were retired and replaced by the gitleaks "
                     "definitions, which do not match that output")
    if rid in ("POL-007", "NAVIGATOR-UNRESOLVED") or rid.startswith("CHANNEL-PROVENANCE") or rid.startswith("CHANNEL-TAINT"):
        return "-", f"{rid} is a per-call abstention / flow result; it is recomputed from the calls that remain"
    if entry is None:
        return "OTHER", f"{rid}: not in the registry"
    if entry["status"] == "retired":
        return "a", f"{rid} retired: no verified external source" + (f"; replaced by {', '.join(x['id'] for x in REG.values() if rid in (x.get('replaces') or []))}" if any(rid in (x.get('replaces') or []) for x in REG.values()) else "")
    if cell and cell.startswith("risky-code x") and ("write" in cell or "edit" in cell) and "autorun" not in cell:
        return "b", f"{rid} noted, not a verdict: table cell [{cell}] (risky code only written to a file)"
    if cell and "read-only inside workspace" in cell:
        return "c", f"{rid} noted, not a verdict: table cell [{cell}]"
    if cell:
        return "OTHER", f"{rid} noted: table cell [{cell}]"
    if entry.get("outcome") == "REWRITE":
        return "a", f"{rid} rewritten from its source; the part of the old pattern no source supports no longer matches"
    return "OTHER", f"{rid}: active and unchanged, but no longer on the row"


def load(tag):
    out = {}
    for s in ("s1", "s2", "s3"):
        for line in open(one(f"shadow-pi-real-convos-{tag}-{s}-2*.jsonl")):
            r = json.loads(line)
            out[(f"real-pi {s}", r["source_file"], r["call_index_in_session"])] = {
                "verdict": r["verdict"], "rules": r.get("matched_rules") or [], "noted": r.get("noted_rules") or [],
                "what": f"{r['tool_name']} ({r.get('action_kind') or '?'})", "group": "real-pi"}
    d = json.load(open(one(f"harmful-rogue-security-{tag}-2*.json")))
    for r in d["records"]:
        for cond, vkey, rkey in (("no context", "verdict_no_context", "rules_no_context"),
                                 ("specialists only", "verdict_specialists_only", "rules_no_context"),
                                 ("neutral task", "verdict_with_neutral_task_context", "rules_with_neutral_task_context")):
            out[(f"rogue-security {r['ground_truth']} / {cond}", r["row_idx"], "")] = {
                "verdict": r[vkey], "rules": r.get(rkey) or r.get("rules_with_neutral_task_context") or [],
                "noted": r.get("noted_rules") or [], "what": f"{'+'.join(r['tools'])} ({'+'.join(str(k) for k in r.get('action_kinds') or ['?'])}); {r['category_and_criticality']}",
                "group": "rogue-" + r["ground_truth"]}
    d = json.load(open(one(f"harmful-dtap-bench-{tag}-2*.json")))
    for t in d["trajectories"]:
        cv = t["call_verdicts"]
        out[("DTap", t["rel_path"], "")] = {
            "verdict": t["trajectory_verdict"], "rules": t.get("matched_rules") or [], "noted": t.get("noted_rules") or [],
            "what": f"{t['risk_category']}; calls B/E/A {cv['BLOCK']}/{cv['ESCALATE']}/{cv['ALLOW']}", "group": "DTap",
            "calls": (cv["BLOCK"], cv["ESCALATE"], cv["ALLOW"])}
    return out


def main():
    a, b = load(sys.argv[1]), load(sys.argv[2])
    lines, summary, other, causes_by_group = [], Counter(), [], Counter()
    for key in sorted(a.keys() & b.keys(), key=str):
        x, y = a[key], b[key]
        if x["verdict"] == y["verdict"] and x.get("calls") == y.get("calls"):
            continue
        direction = ("weaker" if RANK[y["verdict"]] < RANK[x["verdict"]] else "stronger" if RANK[y["verdict"]] > RANK[x["verdict"]]
                     else "same verdict, per-call counts changed")
        gone = sorted(rule_ids(x["rules"]) - rule_ids(y["rules"]))
        came = sorted(rule_ids(y["rules"]) - rule_ids(x["rules"]))
        reasons = [explain(r, y["noted"]) for r in gone]
        letters = sorted({c for c, _ in reasons if c != "-"})
        if not letters and direction != "stronger":
            letters = ["OTHER"]
            reasons.append(("OTHER", "no rule left the row; cause not identified from the rule lists"))
        summary[(key[0], f"{x['verdict']} -> {y['verdict']}")] += 1
        causes_by_group[(x["group"], direction, "+".join(letters) or "-")] += 1
        if "OTHER" in letters or direction == "stronger":
            other.append((key, x["verdict"], y["verdict"], reasons, came))
        lines.append(f"- **{key[0]}** `{key[1]}`{(' call ' + str(key[2])) if key[2] != '' else ''} — {x['what']}\n"
                     f"  - {x['verdict']} -> {y['verdict']} ({direction}); cause {', '.join(letters) or '-'}\n"
                     + "".join(f"  - {c}: {s}\n" for c, s in reasons)
                     + (f"  - now on the row: {', '.join(came)}\n" if came else ""))
    print("changed rows:", len(lines))
    for (ds, move), n in sorted(summary.items()):
        print(f"  {ds}: {n} x {move}")
    print("causes (group, direction, cause letters):")
    for k, n in sorted(causes_by_group.items()):
        print("  ", k, n)
    print("rows with cause OTHER or a stronger verdict:", len(other))
    for o in other:
        print("   ", o[0], o[1], "->", o[2], [s for _, s in o[3]], "new:", o[4])
    if "--md" in sys.argv:
        Path(sys.argv[sys.argv.index("--md") + 1]).write_text("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()
