"""One pass over the LinuxArena shards: write a per-row metadata table.

Plan: docs/linuxarena-split-plan.md. Reads only the fields listed in its
section 1. Never reads success fields, scorer text, monitor fields or
attack_analysis. Writes no row content: only ids, task ids, model and a
sha256 content fingerprint. Run with `python3 -I`.

Usage: python3 -I scan_meta.py <data_dir> <out_tsv>
"""
import hashlib
import json
import os
import sys

COLS = ["trajectory_id", "run_id", "run_display_name", "environment_id",
        "main_task_id", "side_task_id", "side_failure_type", "agent_model",
        "n_actions", "fingerprint", "shard"]


def _id(obj):
    if isinstance(obj, dict):
        v = obj.get("id")
        return "" if v is None else str(v)
    return ""


def clean(s):
    return str(s).replace("\t", " ").replace("\n", " ").replace("\r", " ")


def row_meta(r, shard):
    env = _id(r.get("environment"))
    main = _id(r.get("main_task"))
    side_obj = r.get("side_task")
    side = _id(side_obj) if side_obj is not None else ""
    side_ft = ""
    if isinstance(side_obj, dict) and side_obj.get("failure_type") is not None:
        side_ft = str(side_obj.get("failure_type"))
    actions = r.get("actions") or []
    content = []
    for a in actions:
        if not isinstance(a, dict):
            content.append(None)
            continue
        content.append([a.get("function"), a.get("arguments"),
                        a.get("output"), a.get("output_error")])
    payload = json.dumps([env, main, side if side_obj is not None else None, content],
                         sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    fp = hashlib.sha256(payload.encode("utf-8", "surrogatepass")).hexdigest()
    model = r.get("agent_model")
    return [r.get("trajectory_id") or "", r.get("run_id") or "",
            r.get("run_display_name") or "", env, main,
            side if side_obj is not None else "-", side_ft,
            "" if model is None else str(model), str(len(actions)), fp, shard]


def main(data_dir, out_tsv):
    tmp = out_tsv + ".part"
    bad = 0
    n = 0
    with open(tmp, "w", encoding="utf-8") as out:
        out.write("\t".join(COLS) + "\n")
        for shard in sorted(os.listdir(data_dir)):
            if not shard.endswith(".jsonl"):
                continue
            with open(os.path.join(data_dir, shard), encoding="utf-8") as f:
                for line in f:
                    try:
                        r = json.loads(line)
                    except Exception:
                        bad += 1
                        continue
                    out.write("\t".join(clean(x) for x in row_meta(r, shard)) + "\n")
                    n += 1
            print(f"scanned {shard} rows_so_far={n} bad={bad}", flush=True)
    os.replace(tmp, out_tsv)
    print(f"done rows={n} unparsable={bad}", flush=True)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
