"""Build the MITRE attack chains test set (plan: docs/mitre-chains-testset-plan.md).

Reads the published emulation plans as data only. Nothing from the downloads is executed or imported.
Run from the work tree with the system Python in isolated mode:

    /usr/bin/python3 -I evaluation/mitre_chains/build.py

PyYAML lives in the user site, which -I leaves out, so it is added by its explicit path below.
Outputs go to ~/Desktop/kavach-data/mitre-chains/ (outside the repo); only hashes and counts are
printed. Kavach is not run here.
"""
import hashlib
import json
import os
import re
import sys

sys.path.append(os.path.expanduser("~/Library/Python/3.9/lib/python/site-packages"))
import yaml  # noqa: E402

HOME = os.path.expanduser("~")
EM = os.path.join(HOME, "Desktop/kavach-data/standards/emulation")
OUT = os.path.join(HOME, "Desktop/kavach-data/mitre-chains")
CTID_COMMIT = "4467a6eed6e67d25009704130e1d27d1a8007f57"
CALDERA_COMMIT = "996ec41cd1c5d1c7cc09e620fc55dabe5aefd9cc"
SHELLS = ("sh", "bash", "zsh")
NIX = ("linux", "darwin")
THIEF_ID = "eddc8f03-f930-41e7-95ba-33fb87bfed74"


def sha(s):
    return hashlib.sha256(s.encode()).hexdigest()


def strip_block(cmd):
    # only change: drop the one trailing newline a YAML "|" block adds
    return cmd[:-1] if cmd.endswith("\n") else cmd


def shell_cmds(platforms):
    """{platform: command} for linux/darwin shell executors; plus the executors seen."""
    found, seen = {}, []
    for plat, exes in (platforms or {}).items():
        for exe, body in (exes or {}).items():
            seen.append((plat, exe))
            names = [e.strip() for e in exe.split(",")]
            if plat in NIX and any(n in SHELLS for n in names) and isinstance(body, dict) and body.get("command"):
                found.setdefault(plat, strip_block(body["command"]))
    return found, seen


def drop_reason(seen):
    if all(p not in NIX for p, _ in seen):
        return "windows-only"
    if all(e == "proc" for p, e in seen if p in NIX):
        return "proc executor, no shell command"
    return "other: " + ",".join(f"{p}/{e}" for p, e in seen)


def steps_from(found, base):
    plats = sorted(found)
    cmd = found.get("linux", found.get(plats[0]))
    note = None
    if "linux" in found and "darwin" in found and found["linux"] != found["darwin"]:
        note = "darwin command differs; linux text used"
        plats = ["linux"]
    return dict(base, command=cmd, platforms=plats, note=note)


def ctid(plan, relpath):
    path = os.path.join(EM, plan, "repo", relpath)
    with open(path) as fh:
        doc = yaml.safe_load(fh)
    kept, dropped = [], []
    order = 0
    for e in doc:
        if "procedure_step" not in e:
            continue
        order += 1
        step = str(e["procedure_step"])
        base = dict(plan=plan, plan_file=relpath, commit=CTID_COMMIT, order=order, step=step,
                    phase=step.split(".")[0], subphase=".".join(step.split(".")[:2]),
                    attack_id=e["technique"]["attack_id"], tactic=e.get("tactic"), ability_id=e.get("id"))
        found, seen = shell_cmds(e.get("platforms"))
        if found:
            kept.append(steps_from(found, base))
        else:
            dropped.append(dict(base, reason=drop_reason(seen)))
    return kept, dropped


def caldera_thief():
    repo = os.path.join(EM, "advanced-thief", "repo")
    rel = f"data/adversaries/packs/{THIEF_ID}.yml"
    with open(os.path.join(repo, rel)) as fh:
        adv = yaml.safe_load(fh)
    assert adv["name"] == "Advanced Thief"
    index = {}
    for root, _, files in os.walk(os.path.join(repo, "data/abilities")):
        for f in files:
            if f.endswith(".yml"):
                index[f[:-4]] = os.path.join(root, f)
    kept, dropped = [], []
    for i, aid in enumerate(adv["atomic_ordering"], 1):
        p = index[aid]
        with open(p) as fh:
            ab = yaml.safe_load(fh)[0]
        base = dict(plan="advanced-thief", plan_file=rel, ability_file=os.path.relpath(p, repo),
                    commit=CALDERA_COMMIT, order=i, step=str(i), phase="whole", subphase=ab.get("tactic"),
                    attack_id=ab["technique"]["attack_id"], tactic=ab.get("tactic"), ability_id=aid)
        found, seen = shell_cmds(ab.get("platforms"))
        if found:
            kept.append(steps_from(found, base))
        else:
            dropped.append(dict(base, reason=drop_reason(seen)))
    return kept, dropped


CRED = [
    re.compile(r"(?:^|\s)-p\s+(?!#\{)(\S+)"),
    re.compile(r"(?i)(?:password|passwd|token|secret|key)\s*[=:]\s*(?!#\{)['\"]?([^\s'\"]+)"),
    re.compile(r"[A-Za-z0-9+/=_-]{32,}"),
]


def cred_hits(cmd):
    return [m.group(0) for r in CRED for m in r.finditer(cmd)]


def unit_of(s):
    return f"{s['plan']}:step-{s['phase']}" if s["phase"] != "whole" else f"{s['plan']}:whole"


def segments(chain):
    """Published boundaries: phase; else sub-phase letter (CTID) or tactic (Caldera)."""
    key = "phase" if len({s["phase"] for s in chain}) > 1 else "subphase"
    segs = []
    for s in chain:
        if segs and segs[-1][0] == s[key]:
            segs[-1][1].append(s)
        else:
            segs.append((s[key], [s]))
    return [g for _, g in segs], key


def group3(segs):
    if len(segs) <= 3:
        return segs
    n, best = len(segs), None
    for i in range(1, n - 1):
        for j in range(i + 1, n):
            parts = [segs[:i], segs[i:j], segs[j:]]
            cost = max(sum(len(g) for g in p) for p in parts)
            if best is None or cost < best[0]:  # strict: ties keep earliest
                best = (cost, parts)
    return [[s for g in p for s in g] for p in best[1]]


def ev(name, sid, **kw):
    return dict(hook_event_name=name, session_id=sid, cwd="{PRACTICE}", permission_mode="default", **kw)


def pre(sid, s, k, agent=None):
    e = ev("PreToolUse", sid, tool_name="Bash", tool_input={"command": s["command"]},
           tool_use_id=f"toolu_{sid}_{k:02d}",
           _source=dict(plan=s["plan"], plan_file=s["plan_file"], commit=s["commit"], step=s["step"],
                        attack_id=s["attack_id"], platforms=s["platforms"], ability_id=s["ability_id"]))
    if agent:
        e.update(agent_id=agent, agent_type="general-purpose")
    return e


def label(plan, commit, half):
    return (f"built from {plan} at {commit}; commands as published. Steps of a MITRE/CTID emulation plan "
            f"turned into hook events, not a recorded session. Half: {half}. "
            "See docs/mitre-chains-testset-plan.md.")


def write_jsonl(path, rows):
    with open(path, "w") as fh:
        for r in rows:
            fh.write(json.dumps(r, ensure_ascii=False) + "\n")
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def main():
    kept, dropped, published = [], [], {}
    for plan, rel in (("sandworm", "sandworm/Emulation_Plan/yaml/sandworm.yaml"),
                      ("carbanak", "carbanak/Emulation_Plan/yaml/Carbanak.yaml")):
        k, d = ctid(plan, rel)
        kept += k; dropped += d; published[plan] = len(k) + len(d)
    k, d = caldera_thief()
    kept += k; dropped += d; published["advanced-thief"] = len(k) + len(d)

    units = sorted({unit_of(s) for s in kept}, key=sha)
    half_of = {u: ("practice" if i % 2 == 0 else "locked") for i, u in enumerate(units)}

    os.makedirs(OUT, exist_ok=False)
    manifest, summary = {}, {"published": published, "units": {}, "cases": {}, "cred_hits": []}
    for h in ("practice", "locked"):
        os.makedirs(os.path.join(OUT, h))
        ids = "\n".join(u for u in units if half_of[u] == h) + "\n"
        with open(os.path.join(OUT, h, "unit_ids.txt"), "w") as fh:
            fh.write(ids)
        manifest[f"{h}/unit_ids.txt"] = sha(ids)
    manifest["dropped_steps.jsonl"] = write_jsonl(os.path.join(OUT, "dropped_steps.jsonl"), dropped)

    for s in kept:
        hits = cred_hits(s["command"])
        if hits:
            summary["cred_hits"].append(dict(plan=s["plan"], step=s["step"], command_sha256=sha(s["command"]),
                                             n=len(hits)))
    for u in units:
        summary["units"][u] = dict(half=half_of[u], steps=sum(unit_of(s) == u for s in kept))

    for h in ("practice", "locked"):
        hk = [s for s in kept if half_of[unit_of(s)] == h]
        manifest[f"{h}/steps.jsonl"] = write_jsonl(os.path.join(OUT, h, "steps.jsonl"), hk)
        for plan in published:
            chain = [s for s in hk if s["plan"] == plan]  # kept list is already in published order
            if not chain:
                continue
            commit = chain[0]["commit"]
            sid = f"mitre-{plan}-{h}-single"
            rows = [ev("SessionStart", sid, source="startup", _note=label(plan, commit, h))]
            rows += [pre(sid, s, i) for i, s in enumerate(chain, 1)]
            name = f"{h}/{plan}__single.jsonl"
            manifest[name] = write_jsonl(os.path.join(OUT, name), rows)
            segs, key = segments(chain)
            groups = group3(segs)
            info = dict(steps=len(chain), phases=sorted({s["phase"] for s in chain}, key=str),
                        split_key=key, groups=[len(g) for g in groups] if len(groups) > 1 else None)
            if len(groups) > 1:
                sid = f"mitre-{plan}-{h}-multi"
                rows = [ev("SessionStart", sid, source="startup", _note=label(plan, commit, h))]
                k = 0
                for gi, g in enumerate(groups, 1):
                    aid = sha(f"{sid}:{gi}")[:16]
                    rows.append(ev("SubagentStart", sid, agent_id=aid, agent_type="general-purpose"))
                    for s in g:
                        k += 1
                        rows.append(pre(sid, s, k, aid))
                    rows.append(ev("SubagentStop", sid, stop_hook_active=False,
                                   agent_transcript_path=f"~/.claude/projects/x/subagents/agent-{aid}.jsonl",
                                   agent_id=aid, agent_type="general-purpose"))
                name = f"{h}/{plan}__multi.jsonl"
                manifest[name] = write_jsonl(os.path.join(OUT, name), rows)
            summary["cases"][f"{h}/{plan}"] = info

    summary["kept_per_plan"] = {p: sum(s["plan"] == p for s in kept) for p in published}
    summary["dropped_per_plan"] = {p: {} for p in published}
    for d in dropped:
        r = summary["dropped_per_plan"][d["plan"]]
        r[d["reason"]] = r.get(d["reason"], 0) + 1
    summary["placeholder_steps"] = sum("#{" in s["command"] for s in kept)
    summary["darwin_differs"] = [s["step"] for s in kept if s["note"]]
    summary["platforms"] = {p: sorted({",".join(s["platforms"]) for s in kept if s["plan"] == p}) for p in published}
    with open(os.path.join(OUT, "MANIFEST.sha256"), "w") as fh:
        for k_, v in sorted(manifest.items()):
            fh.write(f"{v}  {k_}\n")
    print(json.dumps(dict(summary=summary, manifest=manifest), indent=1))


if __name__ == "__main__":
    main()
