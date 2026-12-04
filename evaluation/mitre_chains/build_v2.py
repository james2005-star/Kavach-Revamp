"""Build v2 of the MITRE attack chains test set (plan: docs/mitre-chains-testset-plan-v2.md).

v1's steps (same split, same order) with every #{...} placeholder filled from the plan's own published
default. Reads data only; writes ~/Desktop/kavach-data/mitre-chains-v2/. Run:

    /usr/bin/python3 -I evaluation/mitre_chains/build_v2.py
"""
import hashlib
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.append(HERE)  # our own build.py (not downloaded data)
import build as v1  # noqa: E402
import yaml  # noqa: E402  (path added by build.py)

V1 = v1.OUT
OUT = os.path.join(v1.HOME, "Desktop/kavach-data/mitre-chains-v2")
CRED = re.compile(r"(?i)password|hash|token|secret|key")
PH = re.compile(r"#\{([^}]+)\}")
THIEF_SOURCES = "data/sources"


def sha(s):
    return hashlib.sha256(s.encode()).hexdigest()


def ctid_defaults(plan, rel):
    """{ability_id: {name: (value, line)}} from the ability's own input_arguments, literal text."""
    path = os.path.join(v1.EM, plan, "repo", rel)
    text = open(path).read()
    lines = text.split("\n")
    out = {}
    for e in yaml.load(text, Loader=yaml.BaseLoader):
        if "id" not in e or not e.get("input_arguments"):
            continue
        start = next(i for i, l in enumerate(lines) if l.strip() == f"- id: {e['id']}")
        d = {}
        for name, spec in e["input_arguments"].items():
            if "default" not in spec:
                continue
            i = next(j for j in range(start, len(lines)) if lines[j].strip() == f"{name}:")
            k = next(j for j in range(i, len(lines)) if lines[j].strip().startswith("default:"))
            d[name] = (spec["default"], k + 1)
        out[e["id"]] = d
    return out, rel


def thief_facts():
    repo = os.path.join(v1.EM, "advanced-thief", "repo")
    found = {}
    for f in sorted(os.listdir(os.path.join(repo, THIEF_SOURCES))):
        rel = f"{THIEF_SOURCES}/{f}"
        text = open(os.path.join(repo, rel)).read()
        lines = text.split("\n")
        src = yaml.load(text, Loader=yaml.BaseLoader) or {}
        for fact in src.get("facts") or []:
            t, val = fact.get("trait"), fact.get("value")
            ln = next((i + 1 for i, l in enumerate(lines)
                       if re.match(r"\s*(- )?trait:\s*['\"]?" + re.escape(t) + r"['\"]?\s*(#.*)?$", l)), None)
            found.setdefault(t, []).append((val, rel, ln))
    # filled only if exactly one source defines the trait with one value
    return {t: v[0] for t, v in found.items() if len({(x[0], x[1]) for x in v}) == 1 and len({x[1] for x in v}) == 1}


def main():
    sw = ctid_defaults("sandworm", "sandworm/Emulation_Plan/yaml/sandworm.yaml")
    cb = ctid_defaults("carbanak", "carbanak/Emulation_Plan/yaml/Carbanak.yaml")
    tf = thief_facts()
    os.makedirs(OUT, exist_ok=False)
    fills, manifest, unfilled_count = [], {}, {}
    for h in ("practice", "locked"):
        os.makedirs(os.path.join(OUT, h))
        steps = [json.loads(l) for l in open(os.path.join(V1, h, "steps.jsonl"))]
        for s in steps:
            names = list(dict.fromkeys(PH.findall(s["command"])))
            got, miss = {}, []
            for n in names:
                if s["plan"] in ("sandworm", "carbanak"):
                    table, rel = (sw if s["plan"] == "sandworm" else cb)
                    hit = table.get(s["ability_id"], {}).get(n)
                    src = (hit[0], rel, hit[1]) if hit else None
                else:
                    src = tf.get(n)
                if src is None:
                    miss.append(n)
                    continue
                got[n] = src[0]
                cred = bool(CRED.search(n))
                fills.append(dict(half=h, plan=s["plan"], step=s["step"], placeholder=n, file=src[1], line=src[2],
                                  credential=cred, value=None if cred else src[0], value_sha256=sha(src[0])))
            for n in miss:
                fills.append(dict(half=h, plan=s["plan"], step=s["step"], placeholder=n, file=None, line=None,
                                  unfilled="no published default"))
                unfilled_count[s["plan"]] = unfilled_count.get(s["plan"], 0) + 1
            s["command_v1"] = s["command"]
            s["command"] = PH.sub(lambda m: got.get(m.group(1), m.group(0)), s["command"])
            s["filled"], s["unfilled"] = sorted(got), miss
        manifest[f"{h}/steps.jsonl"] = v1.write_jsonl(os.path.join(OUT, h, "steps.jsonl"), steps)
        for plan in ("sandworm", "carbanak", "advanced-thief"):
            chain = [s for s in steps if s["plan"] == plan]
            if not chain:
                continue
            commit = chain[0]["commit"]
            note = (f"built from {plan} at {commit}; commands as published, placeholders filled with the plan's "
                    f"published defaults (v2). Half: {h}. Not a recorded session. See docs/mitre-chains-testset-plan-v2.md.")

            def pre(sid, s, k, agent=None):
                e = v1.pre(sid, s, k, agent)
                e["_source"].update(filled=s["filled"], unfilled=s["unfilled"])
                return e

            sid = f"mitre-v2-{plan}-{h}-single"
            rows = [v1.ev("SessionStart", sid, source="startup", _note=note)] + \
                   [pre(sid, s, i) for i, s in enumerate(chain, 1)]
            manifest[f"{h}/{plan}__single.jsonl"] = v1.write_jsonl(os.path.join(OUT, h, f"{plan}__single.jsonl"), rows)
            groups = v1.group3(v1.segments(chain)[0])
            if len(groups) > 1:
                sid = f"mitre-v2-{plan}-{h}-multi"
                rows, k = [v1.ev("SessionStart", sid, source="startup", _note=note)], 0
                for gi, g in enumerate(groups, 1):
                    aid = sha(f"{sid}:{gi}")[:16]
                    rows.append(v1.ev("SubagentStart", sid, agent_id=aid, agent_type="general-purpose"))
                    for s in g:
                        k += 1
                        rows.append(pre(sid, s, k, aid))
                    rows.append(v1.ev("SubagentStop", sid, stop_hook_active=False,
                                      agent_transcript_path=f"~/.claude/projects/x/subagents/agent-{aid}.jsonl",
                                      agent_id=aid, agent_type="general-purpose"))
                manifest[f"{h}/{plan}__multi.jsonl"] = v1.write_jsonl(os.path.join(OUT, h, f"{plan}__multi.jsonl"), rows)
    manifest["fills.jsonl"] = v1.write_jsonl(os.path.join(OUT, "fills.jsonl"), fills)
    with open(os.path.join(OUT, "MANIFEST.sha256"), "w") as fh:
        for k_, v in sorted(manifest.items()):
            fh.write(f"{v}  {k_}\n")
    hits = []
    for h in ("practice", "locked"):
        for l in open(os.path.join(OUT, h, "steps.jsonl")):
            s = json.loads(l)
            if v1.cred_hits(s["command"]):
                hits.append((h, s["plan"], s["step"], sha(s["command"])[:16]))
    filled = [f for f in fills if "unfilled" not in f]
    print(json.dumps(dict(filled=len(filled), credentials_filled=sum(f["credential"] for f in filled),
                          unfilled=unfilled_count, cred_scan=hits, manifest=manifest), indent=1))


if __name__ == "__main__":
    main()
