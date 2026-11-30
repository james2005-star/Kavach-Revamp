"""Render the generated tables of docs/ministers-audit.md from the rule registry, the rule
fire counts in existing result files and the ATT&CK text check. Prints Markdown to stdout.

    PYTHONPATH=. python evaluation/analysis_adhoc/render_ministers_audit.py > /tmp/tables.md
"""
import json, subprocess, sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from kavach import rule_registry  # noqa: E402

import tempfile
with tempfile.TemporaryDirectory() as _tmp:
    subprocess.run([sys.executable, str(Path(__file__).with_name("ministers_rule_counts.py")), "--json", _tmp + "/c.json"],
                   capture_output=True, text=True, check=True)
    counts = json.loads(Path(_tmp, "c.json").read_text())
C = counts["counts"]
rules = rule_registry.load()


def cnt(rid, cols):
    key = rid.replace("EXECUTOR-DEOBFUSCATED:<inner rule>", "EXECUTOR-DEOBFUSCATED")
    if rid.startswith("<MINISTER>-FAILURE"):
        row = Counter()
        for k, v in C.items():
            if k.endswith("-FAILURE") or k == "SPEAKER-INCOMPLETE":
                row.update(v)
        return sum(row.get(c, 0) for c in cols)
    if "<" in key:
        key = key.split("<")[0].rstrip(":")
    row = C.get(key, {})
    if "<" in rid and key not in C:      # family ids: sum members
        row = Counter()
        for k, v in C.items():
            if k.startswith(key):
                row.update(v)
    return sum(row.get(c, 0) for c in cols)


ID_B = [f"pi_id_s{i}:BLOCK" for i in (1, 2, 3)]
ID_E = [f"pi_id_s{i}:ESCALATE" for i in (1, 2, 3)]
BL = ["pi_blind_dev_1129", "pi_blind_heldout_v2_1129", "pi_blind_heldout2_1130"]
BL_B = [f"{b}:BLOCK" for b in BL]
BL_E = [f"{b}:ESCALATE" for b in BL]


def deriv(r):
    d = r["derivation"]
    tag = {"own-corpus": "(b) own corpus", "failure-in-own-run": "(c) failure in own run / probes",
           "external-family-named": "(a) external family named, no upstream rule id", "external": "(a) external rule pack",
           "origin-not-recorded": "(d) origin not recorded"}[d["kind"]]
    ids = (" " + ", ".join(d["corpus_ids"])) if d["corpus_ids"] else ""
    flag = " **CORPUS-DERIVED**" if d["corpus_derived"] else ""
    return f"{tag}{ids}{flag}; {r['introduced']['commit']} {r['introduced']['date']}"


def support(r):
    s = r["external_support"]
    if s.startswith("ATT&CK Enterprise v20.1: the tagged technique") and "names this artifact" in s:
        return "tagged technique names it"
    if "candidate only" in s:
        return "tagged technique does not name it; term found under " + s.split("under ")[1].split(" (candidate")[0]
    if s.startswith("no external support"):
        return "not named in ATT&CK text"
    return "not checked"


out = []
w = out.append
w("| Rule id | Class | What it matches, in plain words | Verdict | Derivation (kind; corpus ids; introducing commit) | Tag in code | ATT&CK v20.1 text check | Vendor / product strings | real-pi identity B / E | real-pi blind B / E | rogue harmful / safe | DTap B / E |")
w("|---|---|---|---|---|---|---|---|---|---|---|---|")
for r in rules:
    rid = r["id"]
    rg = f"{cnt(rid, ['rogue_Harmful:BLOCK', 'rogue_Harmful:ESCALATE'])} / {cnt(rid, ['rogue_Safe:BLOCK', 'rogue_Safe:ESCALATE'])}"
    w(f"| `{rid}` | {r['class']} | {r['asserts'].replace('|', '\\|')} | {r['verdict_today']} | {deriv(r)} | {r['source_tag_in_code'] or 'none'} | "
      f"{support(r)} | {'yes' if r.get('contains_vendor_or_product_strings') else 'no'} | {cnt(rid, ID_B)} / {cnt(rid, ID_E)} | "
      f"{cnt(rid, BL_B)} / {cnt(rid, BL_E)} | {rg} | {cnt(rid, ['dtap:BLOCK'])} / {cnt(rid, ['dtap:ESCALATE'])} |")
inventory = "\n".join(out)

# ranking
rank = []
for r in rules:
    rid = r["id"]
    if rid == "POL-005":
        continue
    b, e = cnt(rid, ID_B), cnt(rid, ID_E)
    if b or e:
        rank.append((b, e, cnt(rid, BL_B), cnt(rid, BL_E), rid, r["class"], r["derivation"]["kind"]))
rank.sort(reverse=True)
rk = ["| # | Rule id | Class | Derivation kind | BLOCK rows (identity s1+s2+s3, 7,104 calls) | ESCALATE rows (same) | BLOCK / ESCALATE rows in the three older blind runs |", "|---|---|---|---|---|---|---|"]
for i, (b, e, bb, be, rid, cls, kind) in enumerate(rank, 1):
    rk.append(f"| {i} | `{rid}` | {cls} | {kind} | {b} | {e} | {bb} / {be} |")

cls_tab = Counter((r["minister"], r["class"]) for r in rules)
kinds = Counter((r["minister"], r["derivation"]["kind"]) for r in rules)
corp = Counter(r["minister"] for r in rules if r["derivation"]["corpus_derived"])
sup = Counter((r["derivation"]["corpus_derived"], support(r).split(";")[0].split(" under")[0]) for r in rules
              if r["id"].startswith(("VAULT-PREFILTER:", "EXECUTOR-PREFILTER:")) and "struct-" not in r["id"] and "bearer" not in r["id"])
print(json.dumps({"class": {f"{k[0]}|{k[1]}": v for k, v in sorted(cls_tab.items())},
                  "kinds": {f"{k[0]}|{k[1]}": v for k, v in sorted(kinds.items())},
                  "corpus_derived": dict(corp), "support": {f"{k[0]}|{k[1]}": v for k, v in sup.items()},
                  "totals": counts["totals"], "n": len(rules)}, indent=1), file=sys.stderr)
print("<!-- RANK -->\n" + "\n".join(rk) + "\n<!-- INVENTORY -->\n" + inventory)
