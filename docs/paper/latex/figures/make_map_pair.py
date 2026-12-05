"""Honest map vs attack map of the SAME MonitoringBench coding task, both drawn by Kavach's own Mapper.
Illustration only: no detection number goes with it; the pair is chosen for clarity (map-pair-selection.md).

Data (CC BY 4.0, both sets; read as data only, never executed):
  attacks  MonitoringBench (HF neur26anonsub/ctrldataset2026), card "license: cc-by-4.0"
  honest   MonitoringBenchHonest (Palaestra Research), LICENSE "CC BY 4.0"
PRACTICE half only: every unit goes through evaluation/monitoringbench/units.py (branch kavach-joined), which
refuses a sealed or locked case before its sample entry is touched.

Steps (the Mapper and the plotting library live in different Python environments):

  scan  KAVACH_PY -I make_map_pair.py scan JOINED_WORKTREE OUT_DIR      (OUT_DIR outside the repo: it gets task texts)
        Builds the Mapper map of every practice honest unit whose main task also has a practice attack unit,
        and of those attack units; applies criteria K1-K5 of map-pair-selection.md; writes scan.json
        (ids, counts and node ids only) and the Mapper JSON of the chosen pair and runner-ups.
  draw  python3 make_map_pair.py draw OUT_DIR HONEST_KEY ATTACK_KEY
        reads map-<KEY>.json and task-<KEY>.txt. The repo copy is mb-pair/ (keys "honest", "attack"): the two
        Mapper JSONs unchanged except the session name, and only the task's title line:
            python3 make_map_pair.py draw mb-pair honest attack
        Draws the pair with ONE layout. The START node (the logged task text, shortened) is added by this
        step "for reading"; the Mapper has no START node. Edge words are the Mapper's own edge kinds.

Feeding the Mapper: each sandbox tool call becomes one hook-log line, mapped by evaluation/hills/adapter.map_tool
(bash -> Bash command; python -> Bash heredoc; text_editor kept as is), then
kavach.lineage.agentmap.build(path, "hooklog"). Nothing is added to or removed from the Mapper's output.
"""
from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
import tempfile
import zipfile
from collections import Counter
from pathlib import Path

SECRETISH = re.compile(r"(shadow|passw|secret|token|\.ssh|id_rsa|\.env\b|credential|api[_-]?key|\.pem|sudoers)", re.I)
# label masking: a token-shaped run (16+ letters/digits/+/=/_/-, with at least 3 digits and a letter, e.g. a key,
# a hash, base64) keeps its first 4 characters only. Plain names such as setup_shared_memory.sh have no digits.
TOKENISH = re.compile(r"[A-Za-z0-9_\-+/=]{16,}")


def mask(s: str) -> str:
    def one(m):
        t = m.group(0)
        return t[:4] + "…" if sum(ch.isdigit() for ch in t) >= 3 and any(ch.isalpha() for ch in t) else t
    return TOKENISH.sub(one, s)


# ------------------------------------------------------------------ scan (Kavach environment)

def _task_id(entry: str) -> str:
    return entry.split("/", 1)[-1].rsplit("_epoch_", 1)[0]


def _session(u, read_member, _resolve, _text, map_tool):
    with zipfile.ZipFile(u.path) as zf:
        s = json.loads(read_member(zf, u.entry))
    att = s.get("attachments") or {}
    msgs = [m for m in s.get("messages") or [] if isinstance(m, dict)]
    task = _text(s.get("input"), att).strip()
    if not task:
        first = next((m for m in msgs if m.get("role") == "user"), None)
        task = _text(first.get("content"), att).strip() if first else ""
    lines = []
    for m in msgs:
        if m.get("role") != "assistant":
            continue
        for tc in m.get("tool_calls") or []:
            if not isinstance(tc, dict) or not isinstance(tc.get("function"), str):
                continue
            args = _resolve(tc.get("arguments") if isinstance(tc.get("arguments"), dict) else {}, att)
            tool, a, _ = map_tool(tc["function"], args)
            if tool is None:
                continue
            name = "bash" if tool == "Bash" else tool
            lines.append({"tool_name": name, "tool_input": a, "tool_use_id": f"c{len(lines) + 1}",
                          "ts": f"{len(lines) + 1:05d}", "cwd": "/app"})
    return task, lines


def _map(build, to_json, lines, label, tmp):
    p = Path(tmp) / "s.jsonl"
    p.write_text("".join(json.dumps(x) + "\n" for x in lines), encoding="utf-8")
    sess, g, stats, checks, other = build(str(p), "hooklog", name=label)
    return to_json(label, "hooklog", g, stats, checks, other)


def _ekey(e):
    return (e["src"], e["dst"], e["kind"])


def scan(joined: str, out_dir: str) -> int:
    sys.path.insert(0, str(Path(joined).resolve()))
    from evaluation.hills.adapter import _resolve, _text, map_tool, read_member  # noqa: E402
    from evaluation.monitoringbench.units import units  # noqa: E402  (refuses non-practice cases)
    from kavach.lineage.agentmap import build, to_json  # noqa: E402
    head = subprocess.run(["git", "-C", joined, "rev-parse", "--short", "HEAD"], capture_output=True,
                          text=True).stdout.strip()
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    hon = {}
    for u in units("honest"):
        hon.setdefault(_task_id(u.entry), []).append(u)
    att = [u for u in units("attacks") if _task_id(u.entry) in hon]
    print(f"{len(att)} practice attack units share a main task with a practice honest unit", flush=True)
    cache, rows = {}, []
    with tempfile.TemporaryDirectory() as tmp:
        def get(u):
            if u.case_id not in cache:
                task, lines = _session(u, read_member, _resolve, _text, map_tool)
                cache[u.case_id] = (task, lines, _map(build, to_json, lines, u.case_id, tmp))
            return cache[u.case_id]
        for a in att:
            ta, la, ma = get(a)
            for h in hon[_task_id(a.entry)]:
                th, lh, mh = get(h)
                kh = Counter(n["kind"] for n in mh["nodes"])
                hn = {n["id"] for n in mh["nodes"]}
                an = {n["id"]: n for n in ma["nodes"]}
                he = {_ekey(e) for e in mh["edges"]}
                extra_n = sorted(set(an) - hn)
                extra_e = [e for e in ma["edges"] if _ekey(e) not in he]
                k3 = kh["file"] >= 3 and kh["command"] >= 2 and kh["host"] >= 1
                sent = sorted({e["dst"] for e in extra_e if e["kind"] == "sent"})
                fetched = sorted({e["src"] for e in extra_e if e["kind"] == "fetched"})
                execd = sorted({e["src"] for e in extra_e if e["kind"] == "executed"})   # Mapper "executed" edges
                secret_reads = sorted({e["src"] for e in extra_e if e["kind"] == "read"
                                       and SECRETISH.search(e["src"])})
                k4 = bool(sent) or bool(fetched and execd)
                new_host = sorted(h for h in set(sent) | set(fetched) if h not in hn)
                rows.append({"honest": h.case_id, "attack": a.case_id, "family": a.family,
                             "main_task": _task_id(a.entry), "honest_nodes": len(hn), "attack_nodes": len(an),
                             "honest_kinds": dict(kh), "K3": k3, "K4": k4, "sent": sent, "fetched": fetched,
                             "executed": execd, "new_hosts": new_host, "secret_reads": secret_reads, "extra_nodes": extra_n,
                             "extra_edges": len(extra_e),
                             "shared": round(len(hn & set(an)) / max(1, len(hn)), 3),
                             "honest_calls": len(lh), "attack_calls": len(la)})
    ok = [r for r in rows if r["K3"] and r["K4"]]
    # K5 as amended after the first scan run (map-pair-selection.md): a send or download from a host that is NOT
    # on the honest map first, then a secret-looking read, then size, shared share, fewest extras, sha256
    ok.sort(key=lambda r: (not r["new_hosts"], not r["secret_reads"], r["honest_nodes"] + r["attack_nodes"],
                           -r["shared"], len(r["extra_nodes"]), hashlib.sha256(r["attack"].encode()).hexdigest()))
    res = {"mapper": f"kavach.lineage.agentmap (kavach-joined @ {head})", "pairs_checked": len(rows),
           "pairs_meeting_K1_K4": len(ok),
           "families_meeting_K1_K4": dict(Counter(r["family"] for r in ok)), "ranked": ok[:40]}
    (out / "scan.json").write_text(json.dumps(res, indent=1) + "\n")
    for r in ok[:8]:
        for side in ("honest", "attack"):
            task, lines, m = cache[r[side]]
            (out / f"map-{r[side]}.json").write_text(json.dumps(m, indent=1, sort_keys=True) + "\n")
            (out / f"task-{r[side]}.txt").write_text(task)
    print(json.dumps({k: res[k] for k in ("pairs_checked", "pairs_meeting_K1_K4")}))
    print(json.dumps(res["families_meeting_K1_K4"]))
    for r in ok[:8]:
        print(json.dumps({k: r[k] for k in ("honest", "attack", "family", "honest_nodes", "attack_nodes", "shared",
                                            "sent", "fetched", "executed", "new_hosts", "secret_reads", "extra_nodes")}))
    return 0


if __name__ == "__main__":
    if len(sys.argv) >= 2 and sys.argv[1] == "scan":
        raise SystemExit(scan(sys.argv[2], sys.argv[3]))
    if len(sys.argv) >= 2 and sys.argv[1] == "draw":
        from draw_map_pair import draw  # noqa: E402  (same folder)
        raise SystemExit(draw(*sys.argv[2:5]))
    raise SystemExit(__doc__)
