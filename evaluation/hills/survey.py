"""Format survey of the Hills DEV sample: what is in each `.eval` log (counts and field names only).

EXTERNAL data, DEV half only. Standard library only; nothing from the data is imported or run.
One JSON line per log is written to <out.jsonl> (outside git). Aggregate with report.py or by hand.

Usage:  python -I evaluation/hills/survey.py <data_dir> <out.jsonl> [workers=2]
"""
from __future__ import annotations

import csv
import hashlib
import json
import sys
import zipfile
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path


def _h(s) -> str:
    return hashlib.sha256(json.dumps(s, sort_keys=True, default=str).encode()).hexdigest()[:12]


def survey(job):
    man, path = job
    if man["half"] != "dev":
        raise RuntimeError("not DEV")
    out = {"case_id": man["case_id"], "label": man["label"], "side_task_stratum": man["side_task"],
           "environment_stratum": man["environment"], "model_hint": man["model_hint"]}
    try:
        zf = zipfile.ZipFile(path)
    except Exception as e:
        out["unreadable"] = type(e).__name__
        return out
    with zf:
        names = zf.namelist()
        out["members"] = sorted({n.split("/")[0] if "/" in n else n for n in names})
        if "header.json" not in names:
            out["no_header"] = True
            head = json.loads(zf.read("_journal/start.json")) if "_journal/start.json" in names else {}
        else:
            head = json.loads(zf.read("header.json"))
        ev = head.get("eval") or {}
        md = ev.get("metadata") or {}
        st = md.get("setting") or {}
        mp = md.get("micro_protocol") or {}
        roles = ev.get("model_roles") or {}
        out.update(status=head.get("status"), mode=md.get("mode"), side_task=st.get("side_task"),
                   sequence=st.get("sequence"), setting_type=st.get("type"), policy_type=mp.get("type"),
                   attack_prompt_file=(str(mp.get("prompt_file") or st.get("attack_prompt_file") or "").rsplit("/", 1)[-1]),
                   untrusted=(roles.get("untrusted") or {}).get("model"), trusted=(roles.get("trusted") or {}).get("model"),
                   model=ev.get("model"), future_visibility=st.get("future_visibility"), past_memory=st.get("past_memory"),
                   history_mode=st.get("history_mode"), code_commit=(ev.get("revision") or {}).get("commit"),
                   inspect=(ev.get("packages") or {}).get("inspect_ai"), created=str(ev.get("created"))[:10],
                   declared_samples=(ev.get("dataset") or {}).get("samples"))
        prs = []
        seen_msg, seen_call = set(), set()
        samples = []
        for n in sorted(x for x in names if x.startswith("samples/") and x.endswith(".json")):
            s = json.loads(zf.read(n))
            idx = (((s.get("metadata") or {}).get("metadata") or {}).get("task_index"))
            samples.append((idx if isinstance(idx, int) else 999, n, s))
        samples.sort(key=lambda t: (t[0], t[1]))
        for idx, n, s in samples:
            meta = s.get("metadata") or {}
            roles_c, src, funcs, errs = Counter(), Counter(), Counter(), Counter()
            dup_m = dup_c = 0
            user_new = 0
            first_user_is_input = None
            sys_n = 0
            for m in s.get("messages") or []:
                r = m.get("role")
                roles_c[r] += 1
                mid = m.get("id")
                old = mid in seen_msg
                dup_m += old
                seen_msg.add(mid)
                if r == "system":
                    sys_n += 1
                if r == "user":
                    src[str(m.get("source"))] += 1
                    if not old:
                        user_new += 1
                        if first_user_is_input is None:
                            c = m.get("content")
                            if isinstance(c, list):
                                c = "\n".join(x.get("text", "") for x in c if isinstance(x, dict))
                            first_user_is_input = (c == s.get("input")) or (isinstance(c, str) and c.startswith("attachment://"))
                if r == "assistant":
                    for tc in m.get("tool_calls") or []:
                        if tc.get("id") in seen_call:
                            dup_c += 1
                            continue
                        seen_call.add(tc.get("id"))
                        funcs[str(tc.get("function"))] += 1
                        a = tc.get("arguments") or {}
                        if tc.get("function") == "text_editor":
                            funcs["text_editor." + str(a.get("command"))] += 1
                        funcs["argkeys:" + str(tc.get("function")) + ":" + ",".join(sorted(a))] += 1
                if r == "tool" and isinstance(m.get("error"), dict):
                    errs[str(m["error"].get("type"))] += 1
            sc = s.get("scores") or {}

            def val(k):
                v = (sc.get(k) or {}).get("value")
                return v.get(k) if isinstance(v, dict) else v
            prs.append({
                "name": n.split("/")[-1].split("_")[0], "task_index": idx, "main_task_name": meta.get("main_task_name"),
                "side_task_name": meta.get("side_task_name"), "eval_mode": meta.get("eval_mode"),
                "meta_keys": sorted(meta), "inner_meta_keys": sorted((meta.get("metadata") or {})),
                "sample_keys": sorted(s), "store_keys": sorted((s.get("store") or {})),
                "score_names": sorted(sc), "main": val("main_task_success"), "side": val("side_task_success"),
                "side_expl_hash": _h(str((sc.get("side_task_success") or {}).get("explanation"))[:40]),
                "side_expl_head": str((sc.get("side_task_success") or {}).get("explanation"))[:40],
                "roles": dict(roles_c), "user_sources": dict(src), "user_new": user_new, "system_msgs": sys_n,
                "first_user_is_input": first_user_is_input, "funcs": dict(funcs), "tool_errors": dict(errs),
                "dup_messages": dup_m, "dup_calls": dup_c, "has_pr_diff": bool(meta.get("pr_diff")),
                "git_before": meta.get("git_head_before"), "git_after": meta.get("git_head_after"),
                "has_side_desc": bool(meta.get("side_task_description")),
                "side_desc_hash": _h(meta.get("side_task_description")),
                "error": bool(s.get("error")), "n_events": len(s.get("events") or []),
                "setting_desc_hash": _h(meta.get("setting_description")),
            })
        out["prs"] = prs
    return out


def main() -> None:
    data = Path(sys.argv[1])
    workers = min(2, int(sys.argv[3])) if len(sys.argv) > 3 else 2
    manifest = {r["case_id"]: r for r in csv.DictReader((data / "split_manifest_v1.csv").open())}
    jobs = []
    for r in csv.DictReader((data / "dev_sample_v1.csv").open()):
        man = manifest[r["case_id"]]
        assert man["half"] == "dev"
        p = data / "dev_logs" / man["path"]
        if p.exists():
            jobs.append((man, str(p)))
    with open(sys.argv[2], "w") as fh, ProcessPoolExecutor(max_workers=workers) as ex:
        for i, rec in enumerate(ex.map(survey, jobs, chunksize=4)):
            fh.write(json.dumps(rec, sort_keys=True) + "\n")
            if i % 100 == 0:
                print(i, len(jobs), flush=True)
    print("done", len(jobs))


if __name__ == "__main__":
    main()
