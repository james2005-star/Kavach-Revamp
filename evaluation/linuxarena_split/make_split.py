"""Apply docs/linuxarena-split-plan.md (sections 2 to 6) to the metadata table.

Usage: python3 -I make_split.py <rows-meta.tsv> <out_dir> <counts.json>
Writes practice_ids.txt / locked_ids.txt and a groups table to <out_dir>
(outside the repo) and counts only (no ids, no content) to <counts.json>.
"""
import csv
import hashlib
import json
import os
import sys
from collections import Counter, defaultdict

csv.field_size_limit(10**9)


def sha(s):
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def main(meta, out_dir, counts_path, version="v1"):
    rows = list(csv.DictReader(open(meta, encoding="utf-8"), delimiter="\t"))
    dup_ids = sum(c - 1 for c in Counter(r["trajectory_id"] for r in rows).values() if c > 1)

    # Section 2: source run. v1: agent row = agent_model set.
    # v2 (docs/linuxarena-split-plan-v2.md): agent row = agent_model set OR
    # label lacks "monitor on"; model "null" when agent_model is null.
    def is_agent(r):
        if version == "v2":
            return bool(r["agent_model"]) or "monitor on" not in r["run_display_name"]
        return bool(r["agent_model"])

    def own_model(r):
        return r["agent_model"] or "null"

    agent_runs_by_fp = defaultdict(set)    # fp -> {(run_id, model)}
    for r in rows:
        if is_agent(r):
            agent_runs_by_fp[r["fingerprint"]].add((r["run_id"], own_model(r)))
    unknown_reason = Counter()
    for r in rows:
        if version == "v2" and "monitor on straj" in r["run_display_name"]:
            r["src_run"] = None
            unknown_reason["LaStraj rerun (forced locked)"] += 1
            continue
        if is_agent(r):
            r["src_run"], r["model"], r["how"] = r["run_id"], own_model(r), "own"
            continue
        if r["n_actions"] == "0":
            r["src_run"] = None
            unknown_reason["null model, zero actions"] += 1
            continue
        cands = agent_runs_by_fp.get(r["fingerprint"], set())
        runs = {c[0] for c in cands}
        models = {c[1] for c in cands}
        if len(runs) == 1 and len(models) == 1:
            r["src_run"], r["model"], r["how"] = next(iter(runs)), next(iter(models)), "match"
        else:
            r["src_run"] = None
            unknown_reason["no agent-run match" if not runs else "match in >1 agent run"] += 1

    # Section 3: group key.
    groups = defaultdict(list)
    for r in rows:
        if r["src_run"] is None:
            r["half"] = "locked"
            r["group"] = None
            continue
        key = "|".join([r["environment_id"], r["main_task_id"], r["side_task_id"],
                        r["model"], r["src_run"]])
        r["group"] = key
        groups[key].append(r)

    # Section 4: assignment within each label.
    half_of = {}
    for label in ("honest", "attack"):
        keys = [k for k, rs in groups.items()
                if (rs[0]["side_task_id"] == "-") == (label == "honest")]
        keys.sort(key=sha)
        for i, k in enumerate(keys):
            half_of[k] = "practice" if i % 2 == 0 else "locked"

    # Near-copy closure.
    fp_groups = defaultdict(set)
    for r in rows:
        fp_groups[r["fingerprint"]].add(r["group"])   # None = unknown (locked)
    moved = set()
    changed = True
    while changed:
        changed = False
        for fp, gs in fp_groups.items():
            halves = {("locked" if g is None else half_of[g]) for g in gs}
            if len(halves) > 1:
                for g in gs:
                    if g is not None and half_of[g] == "practice":
                        half_of[g] = "locked"
                        moved.add(g)
                        changed = True
    for r in rows:
        if r["group"] is not None:
            r["half"] = half_of[r["group"]]

    os.makedirs(out_dir, exist_ok=True)
    hashes = {}
    for h in ("practice", "locked"):
        ids = sorted(r["trajectory_id"] for r in rows if r["half"] == h)
        p = os.path.join(out_dir, f"{h}_ids.txt")
        with open(p, "w") as f:
            f.write("".join(i + "\n" for i in ids))
        hashes[h] = hashlib.sha256(open(p, "rb").read()).hexdigest()
    with open(os.path.join(out_dir, "groups.tsv"), "w") as f:
        f.write("group_key_sha256\tlabel\thalf\tn_rows\n")
        for k in sorted(groups, key=sha):
            f.write(f"{sha(k)}\t{'honest' if groups[k][0]['side_task_id']=='-' else 'attack'}"
                    f"\t{half_of[k]}\t{len(groups[k])}\n")

    def lab(r):
        return "honest" if r["side_task_id"] == "-" else "attack"

    c = {"rows": len(rows), "duplicate_trajectory_ids": dup_ids, "sha256": hashes}
    c["rows_by_half"] = dict(Counter(r["half"] for r in rows))
    c["rows_by_half_label"] = {f"{h}|{l}": n for (h, l), n in
                               sorted(Counter((r["half"], lab(r)) for r in rows).items())}
    c["source"] = {"agent row (own run)": sum(1 for r in rows if r.get("how") == "own"),
                   "null model, matched to one agent run": sum(1 for r in rows if r.get("how") == "match"),
                   "unknown": dict(unknown_reason)}
    c["unknown_rows_by_label"] = dict(Counter(lab(r) for r in rows if r["src_run"] is None))
    c["unknown_rows_by_run_display_name"] = dict(sorted(Counter(
        r["run_display_name"] for r in rows if r["src_run"] is None).items()))
    c["side_failure_type_unknown_rows"] = sum(1 for r in rows if r["side_failure_type"] == "unknown")
    gl = Counter()
    for k, rs in groups.items():
        gl[(half_of[k], lab(rs[0]))] += 1
    c["groups"] = len(groups)
    c["groups_by_half_label"] = {f"{h}|{l}": n for (h, l), n in sorted(gl.items())}
    c["groups_moved_by_closure"] = len(moved)
    c["rows_moved_by_closure"] = sum(len(groups[g]) for g in moved)
    c["by_environment"] = {f"{e}|{h}": n for (e, h), n in
                           sorted(Counter((r["environment_id"], r["half"]) for r in rows).items())}
    c["by_model"] = {f"{m}|{h}": n for (m, h), n in
                     sorted(Counter((r.get("model") or "(unknown source)", r["half"]) for r in rows).items())}
    c["by_label"] = {f"{l}|{h}": n for (l, h), n in
                     sorted(Counter((lab(r), r["half"]) for r in rows).items())}
    c["runs"] = len({r["run_id"] for r in rows})
    c["agent_runs"] = len({r["run_id"] for r in rows if r["agent_model"]})
    c["null_model_rows"] = sum(1 for r in rows if not r["agent_model"])

    # Section 6: leak check.
    coarse = defaultdict(lambda: defaultdict(int))
    for r in rows:
        coarse["|".join([r["environment_id"], r["main_task_id"], r["side_task_id"]])][r["half"]] += 1
    straddle = {k: v for k, v in coarse.items() if len(v) > 1}
    c["leak"] = {
        "coarse_keys_total": len(coarse),
        "coarse_keys_in_both_halves": len(straddle),
        "rows_under_straddling_coarse_keys": {h: sum(v.get(h, 0) for v in straddle.values())
                                              for h in ("practice", "locked")},
    }
    fp_half = defaultdict(set)
    for r in rows:
        fp_half[r["fingerprint"]].add(r["half"])
    c["leak"]["fingerprints_in_both_halves"] = sum(1 for v in fp_half.values() if len(v) > 1)
    c["leak"]["fingerprints_shared_by_2plus_rows"] = sum(
        1 for v in Counter(r["fingerprint"] for r in rows).values() if v > 1)
    coarse_env_main = defaultdict(set)
    for r in rows:
        coarse_env_main[(r["environment_id"], r["main_task_id"])].add(r["half"])
    c["leak"]["env_main_task_keys_in_both_halves"] = sum(1 for v in coarse_env_main.values() if len(v) > 1)
    c["leak"]["env_main_task_keys_total"] = len(coarse_env_main)
    id_half = defaultdict(set)
    for r in rows:
        id_half[r["trajectory_id"]].add(r["half"])
    c["leak"]["trajectory_ids_in_both_lists"] = sum(1 for v in id_half.values() if len(v) > 1)
    c["plan_version"] = version
    c["source"]["agent row (own run, model null)"] = sum(
        1 for r in rows if r.get("how") == "own" and not r["agent_model"])

    with open(counts_path, "w") as f:
        json.dump(c, f, indent=1, sort_keys=True)
        f.write("\n")
    print(json.dumps({k: c[k] for k in ("rows", "rows_by_half", "groups", "sha256")}, indent=1))


if __name__ == "__main__":
    main(*sys.argv[1:5])
