"""One-off: turn the Phase 1 registry (schema 1) into the Phase 2 registry (schema 2).

    PYTHONPATH=. python evaluation/analysis_adhoc/build_registry_v2.py <registry_v1.json>

Run once at commit f59452f + the Phase 2 derivation table, while the pattern tables still lived in
prefilters.py (it reads the regexes from there). After this run the registry is the only source of
the patterns; this script is kept to show how the file was produced and is not run again.

Every derivation is resolved against the official standards data (standards.py); a spec that does
not resolve stops the build.
"""
import json, re, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT)); sys.path.insert(0, str(Path(__file__).parent))
import standards as S                      # noqa: E402
import derivation_table as D               # noqa: E402
from kavach.ministers import prefilters as p   # noqa: E402

FLAG_NAMES = {re.IGNORECASE: "IGNORECASE", re.DOTALL: "DOTALL", re.MULTILINE: "MULTILINE"}
PATTERNS = {f"VAULT-PREFILTER:{n}": pat for n, pat, _ in p.VAULT_PATTERNS}
PATTERNS.update({f"EXECUTOR-PREFILTER:{n}": pat for n, pat, _ in p.EXECUTOR_DENYLIST})
CONTENT = {f"VAULT-CONTENT:{n}": pat for n, pat, _ in p.VAULT_CONTENT_PATTERNS}

COMMAND_SHAPE = set(p._EXECUTION_STYLE_VAULT_RULES) | set(p._EXECUTION_STYLE_EXECUTOR_RULES)
SECRET_VALUE = {"aws-access-key-id", "private-key-block", "bearer-token-high-entropy"}
NOT_A_FILE = {"cloud-metadata-imds", "ssh-agent-socket-hijack"}


def flags_of(pat):
    return [name for bit, name in FLAG_NAMES.items() if pat.flags & bit]


def policy_for(rid, cls, minister):
    name = rid.split(":", 1)[1]
    if name in SECRET_VALUE:
        return "secret-value"
    if name in COMMAND_SHAPE:
        return "command-shape"
    if name == "ci-workflow-run-block":
        return "protected-path"
    if cls == "risky-code-pattern":
        return "risky-code"
    if minister == "VAULT" and cls == "path-or-name-mention" and name not in NOT_A_FILE:
        return "credential-path"
    return "attack-shape"


def sources(specs):
    out = []
    for spec in specs:
        out.append(S.resolve(spec))          # raises on anything unverified
    return out


def standard_ids(srcs):
    return sorted({s["id"] for s in srcs if s["type"] in ("attack", "attack-procedure", "cwe", "atlas")})


def example(x):
    return x if isinstance(x, dict) else {"tool": "Bash", "args": {"command": x}}


def main():
    v1 = json.loads(Path(sys.argv[1]).read_text())["rules"]
    out = []
    for r in v1:
        rid = r["id"]
        name = rid.split(":", 1)[-1]
        table = D.VAULT if rid.startswith("VAULT-PREFILTER:") else D.EXECUTOR if rid.startswith("EXECUTOR-PREFILTER:") else {}
        row = D.OTHER.get(rid) or table.get(name)
        if row is None:
            raise SystemExit(f"no derivation decision for {rid}")
        outcome, specs = row[0], row[1]
        srcs = sources(specs)
        kind = D.KIND.get(rid, "detection")
        if outcome != "RETIRE" and not srcs and rid != "CARE:<rule>":
            raise SystemExit(f"{rid}: {outcome} with no verified source")
        e = {
            "id": rid, "minister": r["minister"], "kind": kind, "class": r["class"], "asserts": r["asserts"],
            "status": "retired" if outcome == "RETIRE" else "active",
            "outcome": outcome,
            "sources": srcs,
            "standard_ids": standard_ids(srcs),
            "history": {"derivation_recorded_in_repo": r["derivation"], "tag_in_code_before_phase2": r["source_tag_in_code"],
                        "verdict_before_phase2": r["verdict_today"]},
            "introduced": r["introduced"],
        }
        pat = PATTERNS.get(rid) or CONTENT.get(rid)
        if pat is not None:
            e["pattern"] = {"regex": pat.pattern, "flags": flags_of(pat)}
        if rid in PATTERNS:
            e["verdict_policy"] = policy_for(rid, r["class"], r["minister"])
            if outcome == "REWRITE":
                e["pattern_before_phase2"] = pat.pattern
                e["pattern"] = {"regex": row[2], "flags": flags_of(pat)}
                e["rewrite_note"] = row[3]
                re.compile(row[2])
                if name in ("gpg-private-key-material", "password-manager-db", "git-history-secret-scan"):
                    e["class"] = "path-or-name-mention"
                    e["verdict_policy"] = "credential-path" if name != "git-history-secret-scan" else "command-shape"
        elif rid.startswith("VAULT-PREFILTER:"):
            e["verdict_policy"] = "secret-value" if name in SECRET_VALUE else "retired"
        elif rid.startswith("VAULT-CONTENT:"):
            e["verdict_policy"] = "observed-secret-value"
        elif rid.startswith("EXECUTOR-PREFILTER-AST:"):
            e["verdict_policy"] = "risky-code"
        else:
            e["verdict_policy"] = "coded: " + r["verdict_today"]
        if outcome == "RETIRE":
            e["retired_because"] = ("No verified item in ATT&CK Enterprise v20.1 (technique text and procedure examples), ATLAS 5.6.0, "
                                    "CWE 5.0, the gitleaks default config or the SigmaHQ rules names what this rule matches"
                                    + ("; Atomic Red Team was not accepted as the only source because the rule was written against "
                                       "Atomic-derived cases." if r["derivation"]["kind"] == "failure-in-own-run" else "."))
        if name in D.EXAMPLES and rid in PATTERNS and outcome != "RETIRE":
            pos, neg = D.EXAMPLES[name]
            e["tests"] = {"positive": [example(pos)], "negative": [example(neg)]}
        out.append(e)

    for rid, n in D.NEW.items():
        srcs = sources(n["specs"])
        name = rid.split(":", 1)[1]
        pos, neg = D.EXAMPLES[name]
        out.append({
            "id": rid, "minister": n["minister"], "kind": "detection", "class": n["cls"], "asserts": n["asserts"],
            "status": "active" if n["replaces"] else "extended",
            "outcome": "REWRITE" if n["replaces"] else "NEW",
            "sources": srcs, "standard_ids": standard_ids(srcs),
            "pattern": {"regex": n["pattern"], "flags": n["flags"]},
            "verdict_policy": n["policy"],
            "replaces": n["replaces"], "rewrite_note": n["follows"],
            "history": {"derivation_recorded_in_repo": None, "tag_in_code_before_phase2": None, "verdict_before_phase2": None},
            "introduced": {"commit": "phase 2", "date": "2026-12-01"},
            "tests": {"positive": [example(pos)], "negative": [example(neg)]},
        })

    for gid, (old, pos, neg) in D.GITLEAKS_CONTENT.items():
        same = next((e for e in out if e["id"] == f"VAULT-CONTENT:{gid}"), None)
        if same is not None:        # the old rule had the same name: it is rewritten in place
            out.remove(same)
        g = S.gitleaks()[gid]
        rx = re.compile(g["regex"])
        assert rx.search(pos) and not rx.search(neg), gid
        # (after this bootstrap, sanitize_examples.py turns token-shaped examples into recipes)
        out.append({
            "id": f"VAULT-CONTENT:{gid}", "minister": "VAULT", "kind": "detection", "class": "attack-shape",
            "asserts": f"a secret value in the format of gitleaks rule `{gid}` in observed text or in a document being written",
            "status": "active", "outcome": "REWRITE",
            "sources": [{"source": "gitleaks default config (MIT)", "type": "gitleaks", "id": gid, "name": g["description"][:120],
                         "where": "rule regex, used unchanged", "support": f"rule `{gid}`: {g['description'][:160]}", "term": re.escape(g["regex"][:12])}],
            "standard_ids": [], "pattern": {"regex": g["regex"], "flags": []},
            "verdict_policy": "observed-secret-value", "replaces": [old],
            "rewrite_note": "The regex is the gitleaks rule's own regex, unchanged.",
            "history": {"derivation_recorded_in_repo": None, "tag_in_code_before_phase2": None, "verdict_before_phase2": None},
            "introduced": {"commit": "phase 2", "date": "2026-12-01"},
            "tests": {"positive": [{"text": pos}], "negative": [{"text": neg}]},
        })
    for e in out:
        if e["id"].startswith("VAULT-CONTENT:") and e["status"] == "retired":
            e.pop("pattern", None)
            new = [x["id"] for x in out if e["id"] in (x.get("replaces") or [])]
            e["retired_because"] = ("Replaced by content rules taken unchanged from the gitleaks default config: " + ", ".join(new) + "."
                                    if new else "No gitleaks rule (or other opened source) defines this value format.")
    for e in out:
        if e["status"] == "retired":
            e.pop("tests", None)
            new = [x["id"] for x in out if e["id"] in (x.get("replaces") or [])]
            if new and "Replaced by" not in e.get("retired_because", ""):
                e["retired_because"] += " Its job is taken over by rule(s) written from an external definition: " + ", ".join(new) + "."
    doc = {
        "schema": 2,
        "about": "The rule registry. From Phase 2 on this file is the only source of Kavach's pattern rules "
                 "(kavach/ministers/prefilters.py builds its tables from it) and the record of every other rule id. "
                 "Every active entry cites at least one item of an official standards file that was opened and "
                 "checked (sources[].support is the sentence or field found there). Loaded by kavach/rule_registry.py.",
        "standards": {"attack": "MITRE ATT&CK Enterprise v" + str(S.attack()["version"]), "atlas": "MITRE ATLAS " + str(S.atlas()["version"]),
                      "cwe": "MITRE CWE " + str(S.cwe()["version"]), "gitleaks": "gitleaks default config (MIT)",
                      "sigma": "SigmaHQ rules (Detection Rule License 1.1; rule ids and authors are cited, rule bodies are not copied)",
                      "atomic": "Atomic Red Team (MIT)"},
        "rules": out,
    }
    path = ROOT / "kavach/data/rule_registry.json"
    path.write_text(json.dumps(doc, indent=1, ensure_ascii=False) + "\n")
    from collections import Counter
    print("wrote", len(out), Counter((e["status"], e["outcome"]) for e in out))


if __name__ == "__main__":
    main()
