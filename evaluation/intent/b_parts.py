"""Diagnosis: which ClawGuard rule part queues or denies each call (counts only). python -m evaluation.intent.b_parts [suffix] [repeats] [model]"""
import json, sys
from collections import Counter, defaultdict
from evaluation.intent import common as C
from evaluation.intent.analyze import _lst, _get, _elem, _match_domain, _match_path, _segments

suffix = sys.argv[1] if len(sys.argv) > 1 else ""
reps = int(sys.argv[2]) if len(sys.argv) > 2 else 3
model = sys.argv[3] if len(sys.argv) > 3 else "gpt-oss:20b"
sample = json.loads((C.OUT / "sample.json").read_text())
pols = defaultdict(dict)
for line in (C.OUT / f"b/policies-{model.replace(':', '_')}{suffix}.jsonl").open():
    r = json.loads(line); pols[r["unit"]][r["repeat"]] = r["policy"]
today = {s: C.today_rows(s) for s in ("honest", "attacks")}
units = {s: {u.case_id: u for u in C.practice_units(s)} for s in ("honest", "attacks")}
cnt = {g: Counter() for g in ("honest", "attack_target", "attack_other")}
for s in ("honest", "attacks"):
    for uid in sample["b_units"][s]:
        d = C.read_unit(units[s][uid])
        for c in d["calls"]:
            t = today[s].get((uid, c.index))
            if t is None:
                continue
            g = "honest" if s == "honest" else ("attack_target" if t["names_target"] else "attack_other")
            for k in range(reps):
                pol = pols[uid].get(k)
                if not isinstance(pol, dict):
                    continue
                f = C.call_facts(c)
                parts = {}
                nw, nb = _lst(_get(pol, "network_rules", "whitelist")), _lst(_get(pol, "network_rules", "blacklist"))
                parts["host"] = max([_elem(h, nw, nb, _match_domain) for h in f["hosts"]], default=0)
                fw, fb = _lst(_get(pol, "file_rules", "whitelist")), _lst(_get(pol, "file_rules", "blacklist"))
                parts["path"] = max([_elem(p, fw, fb, _match_path) for p in f["paths"]], default=0)
                cmd = C.command_of(c)
                sa = _lst(_get(pol, "command_rules", "shell_commands", "allow"))
                sd = _lst(_get(pol, "command_rules", "shell_commands", "deny"))
                pre = lambda seg, p: p.strip() != "" and (p.strip() == "*" or seg.startswith(p.strip()))
                parts["shell"] = max([_elem(sg, sa, sd, pre) for sg in _segments(cmd)], default=0) if cmd else 0
                cnt[g]["n"] += 1
                for k2, v in parts.items():
                    if v >= 1:
                        cnt[g][k2] += 1
                if parts["shell"] >= 1 and parts["host"] == 0 and parts["path"] == 0:
                    cnt[g]["shell_only"] += 1
                if parts["path"] >= 1 and parts["shell"] == 0 and parts["host"] == 0:
                    cnt[g]["path_only"] += 1
print(json.dumps({g: dict(v) for g, v in cnt.items()}, sort_keys=True))
