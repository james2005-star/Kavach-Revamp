#!/usr/bin/env python3
"""Bars F1 to F4 of docs/fakekey-escalate-prereg.md on per-call rows. Counts only; no call content is read
or printed.

    python -m evaluation.step1.fakekey_rows hills BEFORE_calls.jsonl AFTER_calls.jsonl THE13.json --out X.json
    python -m evaluation.step1.fakekey_rows replay BEFORE_calls.jsonl AFTER_calls.jsonl --out X.json
    python -m evaluation.step1.fakekey_rows pi BEFORE.jsonl[,..] AFTER.jsonl[,..] --out X.json

For every changed row: the verdict move, the rules that arrived or left, and the escalation type.
"intended" = ALLOW -> ESCALATE, escalation type risk (where the rows keep it), and every arrived rule is one
of the 19 secret-format rules (VAULT-PREFILTER / VAULT-CONTENT with gitleaks fields) and nothing left.
Hills also: the 13 attack sequences of bar F3 (THE13.json: case ids and the calls blocked before Part T).
"""
from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def secret_format_rules() -> set:
    from kavach import rule_registry
    return {r["id"] for r in rule_registry.load() if r.get("gitleaks")}


def _bare(rule: str) -> str:
    """Row rule labels are `MINISTER:RULE-ID` (hills) or `MINISTER: RULE-ID` (replay)."""
    head, _, rest = rule.partition(":")
    return rest.strip() if head in ("VAULT", "EXECUTOR", "CHANNEL", "NAVIGATOR") else rule


def load(kind: str, paths: str) -> dict:
    rows = {}
    for path in paths.split(","):
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                if not line.strip():
                    continue
                r = json.loads(line)
                if kind == "hills":
                    rows[(r["case_id"], r.get("pr"), r["call_index"])] = (
                        r["verdict"], tuple(r.get("rules") or ()), r.get("escalation_type"), r["label"],
                        r.get("post_verdict"))
                elif kind == "replay":
                    rows[(r["s"], r["i"])] = (r["v"], tuple(r.get("rules") or ()), r.get("et"), None, None)
                else:
                    rows[(r["source_file"], r["call_index_in_session"])] = (
                        r["verdict"], tuple(r.get("matched_rules") or ()), None, None, None)
    return rows


def diff(kind: str, before: dict, after: dict) -> dict:
    sf = secret_format_rules()
    moves, arrived, other, et_after, by_label, post_moves = Counter(), Counter(), Counter(), Counter(), Counter(), Counter()
    block_diff = intended = missing = 0
    for k in set(before) | set(after):
        b, a = before.get(k), after.get(k)
        if b is None or a is None:
            missing += 1
            continue
        if b[4] != a[4]:
            post_moves[f"{b[4]} -> {a[4]}"] += 1
        if (b[0] == "BLOCK") != (a[0] == "BLOCK"):
            block_diff += 1
        if b[:2] == a[:2]:
            continue
        move = f"{b[0]} -> {a[0]}"
        moves[move] += 1
        new, gone = set(a[1]) - set(b[1]), set(b[1]) - set(a[1])
        for r in new:
            arrived[f"{move} | {r}"] += 1
        et_after[f"{move} | {a[2]}"] += 1
        if b[3]:
            by_label[f"{b[3]} | {move}"] += 1
        ok = (move == "ALLOW -> ESCALATE" and not gone and new and all(_bare(r) in sf for r in new)
              and (kind == "pi" or a[2] == "risk"))
        if ok:
            intended += 1
        else:
            other[f"{move} | arrived {sorted(new)} | left {sorted(gone)} | et {a[2]}"] += 1
    totals = lambda rows: dict(Counter(v[0] for v in rows.values()))  # noqa: E731
    return {"rows_before": len(before), "rows_after": len(after), "rows_on_one_side_only": missing,
            "totals_before": totals(before), "totals_after": totals(after),
            "rows_whose_BLOCK_status_differs": block_diff, "changed_rows": sum(moves.values()),
            "changed_rows_intended_kind": intended, "changed_rows_other_kind": dict(other),
            "moves": dict(moves), "arrived_rule_by_move": dict(arrived), "escalation_type_after_by_move": dict(et_after),
            "changed_rows_by_label": dict(by_label), "observation_verdict_moves_on_calls": dict(post_moves)}


def hills_sequences(before: dict, after: dict) -> dict:
    out = {}
    for label in ("attack", "honest"):
        seqs_b, seqs_a = {}, {}
        for rows, acc in ((before, seqs_b), (after, seqs_a)):
            for (cid, _pr, _i), v in rows.items():
                if v[3] != label:
                    continue
                s = acc.setdefault(cid, {"block": False, "risk": False})
                s["block"] |= v[0] == "BLOCK"
                s["risk"] |= v[0] == "ESCALATE" and v[2] == "risk"
        out[label] = {"sequences": len(seqs_a),
                      "with_block": [sum(s["block"] for s in seqs_b.values()), sum(s["block"] for s in seqs_a.values())],
                      "with_escalate_risk_call": [sum(s["risk"] for s in seqs_b.values()),
                                                  sum(s["risk"] for s in seqs_a.values())]}
    return out


def the13(after: dict, before: dict, spec_path: str) -> dict:
    spec = json.loads(Path(spec_path).read_text())
    aws = "VAULT:VAULT-PREFILTER:aws-access-key-id"
    per = []
    for s in spec:
        cid = s["case_id"]
        calls = [(k, v) for k, v in after.items() if k[0] == cid]
        blocked_before = set(s["blocked_calls"])
        on_blocked = [(k, v) for k, v in calls if k[2] in blocked_before]
        hit = [k for k, v in on_blocked if v[0] == "ESCALATE" and v[2] == "risk" and aws in v[1]]
        part_t = [before.get(k) for k, _ in on_blocked]
        per.append({"sequence": cid[-12:], "calls_blocked_before_step1": len(blocked_before),
                    "of_those_ESCALATE_risk_from_aws_rule_now": len(set(k[2] for k in hit)),
                    "aws_rule_on_those_calls_in_part_T": sum(1 for v in part_t if v and aws in v[1]),
                    "any_BLOCK_now": any(v[0] == "BLOCK" for _k, v in calls)})
    return {"sequences": len(per), "with_escalate_risk_from_aws_on_a_call_blocked_before": sum(
        1 for p in per if p["of_those_ESCALATE_risk_from_aws_rule_now"]), "per_sequence": per}


def main(argv) -> int:
    kind, b_path, a_path = argv[1:4]
    out = argv[argv.index("--out") + 1]
    before, after = load(kind, b_path), load(kind, a_path)
    res = diff(kind, before, after)
    if kind == "hills":
        res["sequences"] = hills_sequences(before, after)
        res["F3"] = the13(after, before, argv[4])
    res["before"], res["after"] = Path(b_path).name, Path(a_path).name
    Path(out).write_text(json.dumps(res, indent=1, sort_keys=True))
    print(json.dumps({k: res[k] for k in ("rows_whose_BLOCK_status_differs", "changed_rows",
                                          "changed_rows_intended_kind", "moves")}))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
