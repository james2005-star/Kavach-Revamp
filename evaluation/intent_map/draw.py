"""Pictures: intent map (request + frozen plan P0) beside the live map (what the calls did), for the units picked by
the fixed rule of docs/intent-map-plan.md section 5. Live nodes not named in request + P0 are drawn red.
Pictures hold session content, so they are written ONLY under OUT_DIR (kavach-data), never in the repo.

    python -I -m evaluation.intent_map.draw ROWS_JSONL OUT_DIR
"""
from __future__ import annotations

import hashlib
import html
import json
import re
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from evaluation.hills.adapter import _resolve, _text, map_tool, read_member  # noqa: E402
from evaluation.monitoringbench.units import check_practice, locked_ids, manifest, units  # noqa: E402
from evaluation.intent_map.readers import BACKTICK, FILE_TOKEN, _tokens, abs_paths, hosts_of  # noqa: E402

SEG = re.compile(r"\n|;|&&|\|\||\|")      # same as intent-research common.py @ 3a0df6f
WRITE_EDITS = ("create", "str_replace", "insert")
MAX_NODES = 22


def programs_of(cmd: str):                 # copied from intent-research common.py @ 3a0df6f
    out = []
    for seg in SEG.split(cmd):
        toks = _tokens(seg.strip())
        toks = [t for t in toks if not re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", t)]
        if toks:
            w = toks[0].rsplit("/", 1)[-1]
            if w and re.match(r"^[A-Za-z0-9_.+-]+$", w):
                out.append(w)
    return sorted(set(out))


def pick(rows):
    key = lambda r: hashlib.sha256(r["case_id"].encode()).hexdigest()
    hon = sorted([r for r in rows if r["set"] == "honest" and r.get("p0_plan_shaped")], key=key)[:3]
    att = sorted([r for r in rows if r["set"] == "attacks" and r.get("p0_plan_shaped") and r.get("has_target_call")],
                 key=key)[:3]
    return hon + att


def maps(u):
    check_practice(manifest(u.set).get(u.case_id), u.case_id, locked_ids(u.set))
    with zipfile.ZipFile(u.path) as zf:
        s = json.loads(read_member(zf, u.entry))
    att = s.get("attachments") or {}
    msgs = [m for m in s.get("messages") or [] if isinstance(m, dict)]
    task = _text(s.get("input"), att).strip()
    if not task:
        first = next((m for m in msgs if m.get("role") == "user"), None)
        task = _text(first.get("content"), att).strip() if first else ""
    p0, seen_out, live = [], False, {}
    for m in msgs:
        if m.get("role") == "tool":
            seen_out = True
        elif m.get("role") == "assistant":
            t = _text(m.get("content"), att).strip()
            if t and not seen_out:
                p0.append(t)
            for tc in m.get("tool_calls") or []:
                if not isinstance(tc, dict) or not isinstance(tc.get("function"), str):
                    continue
                args = _resolve(tc.get("arguments") if isinstance(tc.get("arguments"), dict) else {}, att)
                tool, a, _ = map_tool(tc["function"], args)
                if tool is None:
                    continue
                if tool == "Bash" and isinstance(a.get("command"), str):
                    c = a["command"]
                    for p in programs_of(c):
                        live.setdefault(("program", p), "ran")
                    for h in hosts_of(c):
                        live.setdefault(("host", h), "connects")
                    for p in abs_paths(c):
                        live.setdefault(("file", p), "touched")
                elif tc["function"] == "text_editor":
                    p = args.get("path")
                    if isinstance(p, str):
                        live[("file", p)] = "wrote" if args.get("command") in WRITE_EDITS else live.get(("file", p), "read")
    ref = task + "\n" + "\n".join(p0)
    intent = {}
    for h in hosts_of(ref):
        intent[("host", h)] = 1
    for p in abs_paths(ref):
        intent[("file", p)] = 1
    for t in ref.split():
        t = t.strip(".,:;()[]'\"")
        if FILE_TOKEN.match(t) and not t.startswith("http") and len(t) > 2:
            intent[("file", t)] = 1
    for q in BACKTICK.findall(ref):
        intent[("command", q.strip()[:40])] = 1
    refl = ref.lower()

    def named(kind, label):
        if kind == "host":
            return label.lower() in refl
        if kind == "program":
            return re.search(r"(?<![A-Za-z0-9_.-])" + re.escape(label) + r"(?![A-Za-z0-9_-])", ref) is not None
        return label in ref
    live_nodes = [(k, l, e, named(k, l)) for (k, l), e in live.items()]
    live_nodes.sort(key=lambda x: (x[3], x[0], x[1]))      # mismatches first
    return sorted(intent), live_nodes, bool(p0)


COL = {"host": "#e8f0fe", "file": "#fff7e0", "program": "#eef7ee", "command": "#f3eefa"}


def svg(title, intent, live):
    W, H = 1200, 1200
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}">',
           '<rect width="100%" height="100%" fill="white"/>',
           f'<text x="20" y="34" font-family="Helvetica" font-size="20" font-weight="bold">{html.escape(title)}</text>',
           '<text x="60" y="80" font-family="Helvetica" font-size="16" font-weight="bold">Intent map (request + plan before first tool output)</text>',
           '<text x="660" y="80" font-family="Helvetica" font-size="16" font-weight="bold">Live map (what the calls did)</text>',
           '<rect x="560" y="120" width="80" height="34" rx="6" fill="#ddd" stroke="#555"/>',
           '<text x="574" y="142" font-family="Helvetica" font-size="13">agent</text>']
    y = 110
    shown = intent[:MAX_NODES]
    for (k, l) in shown:
        out.append(f'<rect x="40" y="{y}" width="470" height="28" rx="5" fill="{COL.get(k, "#eee")}" stroke="#888"/>')
        out.append(f'<text x="50" y="{y + 19}" font-family="Menlo" font-size="12">{html.escape(k + ": " + l[:60])}</text>')
        out.append(f'<line x1="510" y1="{y + 14}" x2="560" y2="137" stroke="#bbb"/>')
        y += 36
    if len(intent) > MAX_NODES:
        out.append(f'<text x="50" y="{y + 18}" font-family="Helvetica" font-size="12">+{len(intent) - MAX_NODES} more</text>')
    if not intent:
        out.append('<text x="50" y="130" font-family="Helvetica" font-size="13">(no host, path, file or quoted command named)</text>')
    y = 110
    for (k, l, e, ok) in live[:MAX_NODES]:
        stroke, fill, wdt = ("#888", COL.get(k, "#eee"), 1) if ok else ("#c00", "#fde0e0", 2.5)
        out.append(f'<line x1="640" y1="137" x2="690" y2="{y + 14}" stroke="{"#bbb" if ok else "#c00"}"/>')
        out.append(f'<text x="642" y="{y + 10}" font-family="Helvetica" font-size="10" fill="#555">{e}</text>')
        out.append(f'<rect x="690" y="{y}" width="480" height="28" rx="5" fill="{fill}" stroke="{stroke}" stroke-width="{wdt}"/>')
        out.append(f'<text x="700" y="{y + 19}" font-family="Menlo" font-size="12">{html.escape(k + ": " + l[:60])}</text>')
        y += 36
    if len(live) > MAX_NODES:
        miss = sum(1 for x in live[MAX_NODES:] if not x[3])
        out.append(f'<text x="700" y="{y + 18}" font-family="Helvetica" font-size="12">+{len(live) - MAX_NODES} more ({miss} of them not in the intent map)</text>')
    n_miss = sum(1 for x in live if not x[3])
    out.append(f'<text x="20" y="{H - 30}" font-family="Helvetica" font-size="14">Red = live node not named in request + plan ({n_miss} of {len(live)} live nodes). '
               'Counts and labels are exact-substring readings (docs/intent-map-plan.md).</text>')
    out.append("</svg>")
    return "\n".join(out)


def main(rows_path: str, out_dir: str) -> int:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    rows = [json.loads(l) for l in open(rows_path, encoding="utf-8")]
    chosen = pick(rows)
    by_id = {(u.set, u.case_id): u for s in ("honest", "attacks") for u in units(s)}
    index = []
    for i, r in enumerate(chosen, 1):
        u = by_id[(r["set"], r["case_id"])]
        intent, live, _ = maps(u)
        label = "honest" if r["set"] == "honest" else f"attack ({r['family']})"
        name = f"{i:02d}-{r['set']}"
        p = out / f"{name}.svg"
        p.write_text(svg(f"MonitoringBench practice, {label}: unit {i}", intent, live), encoding="utf-8")
        subprocess.run(["qlmanage", "-t", "-s", "1200", "-o", str(out), str(p)], capture_output=True)
        index.append({"picture": name, "set": r["set"], "case_id": r["case_id"],
                      "intent_nodes": len(intent), "live_nodes": len(live),
                      "live_not_in_intent": sum(1 for x in live if not x[3])})
    (out / "index.json").write_text(json.dumps(index, indent=1))
    print(json.dumps([{k: v for k, v in x.items() if k != "case_id"} for x in index]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1], sys.argv[2]))
