"""Draw the exported slice (``kg_v2_slice.json``) as an SVG. Standard library only.

Every box, label and line comes from the slice file: step ids and techniques, the stated ``leads-to``
order, and the rule-cites-technique links. Only the layout (positions, colours) is chosen here; no
fact is added. Steps are listed top to bottom by their stated step id; ``leads-to`` lines are drawn as
stated, including ones that skip or go back.

Usage:
    python -I kavach_kg/tools/draw_slice_svg.py [--slice FILE] [--out FILE]
"""
from __future__ import annotations

import argparse
import json
from html import escape
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
SLICE = REPO / "kavach_kg" / "data" / "kg_v2_slice.json"
OUT = REPO / "docs" / "figures" / "kg-v2-slice.svg"

ROW, BOX_W, BOX_H, LEFT, TOP = 46, 430, 32, 90, 84
RULE_X, RULE_W = 640, 300


def draw(s: dict) -> str:
    steps = s["steps"]
    names = {t["id"]: t["name"] for t in s["techniques"]}
    cited = {c["technique"] for c in s["rule_cites_technique"]}
    y = {st["id"]: TOP + i * ROW for i, st in enumerate(steps)}
    rules = s["rules"]
    h = TOP + max(len(steps), len(rules)) * ROW + 60
    out = ['<svg xmlns="http://www.w3.org/2000/svg" width="980" height="%d" viewBox="0 0 980 %d" '
           'font-family="Helvetica, Arial, sans-serif" font-size="12">' % (h, h),
           '<rect width="100%" height="100%" fill="#ffffff"/>',
           '<defs><marker id="a" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" '
           'orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="#555"/></marker></defs>',
           '<text x="20" y="28" font-size="15" font-weight="bold">%s (%s)</text>'
           % (escape(s["chain"]["name"]), escape(s["chain"]["id"].split(":")[-1])),
           '<text x="20" y="48" fill="#444">Source: MITRE ATLAS 2026.11 case study (steps and leads-to as stated); '
           'rules: active rules of the Kavach rule registry that cite a step\'s technique.</text>',
           '<text x="20" y="64" fill="#444">k = %d of n = %d steps have at least one rule citing their technique. '
           'A count, not a verdict.</text>' % (s["k"], s["n"])]
    # stated order, drawn on the left of the step boxes
    for i, e in enumerate(s["leads_to"]):
        y1, y2 = y[e["from"]] + BOX_H / 2, y[e["to"]] + BOX_H / 2
        bend = LEFT - 14 - 10 * (abs(y2 - y1) / ROW - 1 if abs(y2 - y1) > ROW else 0)
        out.append('<path d="M%d,%d C%d,%d %d,%d %d,%d" fill="none" stroke="#555" stroke-width="1.2" '
                   'marker-end="url(#a)"/>' % (LEFT, y1, bend, y1, bend, y2, LEFT, y2))
    for st in steps:
        t = st["technique"]
        hit = t in cited
        label = "%s  %s  %s" % (st["id"].rsplit(":", 1)[1], t.split(":", 1)[1] if t else "(none)", names.get(t, ""))
        out.append('<rect x="%d" y="%d" width="%d" height="%d" rx="5" fill="%s" stroke="%s" stroke-width="%s"/>'
                   % (LEFT, y[st["id"]], BOX_W, BOX_H, "#e8f1fb" if hit else "#f4f4f4",
                      "#1f5fa8" if hit else "#999", "2" if hit else "1"))
        out.append('<text x="%d" y="%d">%s</text>' % (LEFT + 10, y[st["id"]] + 20, escape(label[:70])))
    ry = {r["id"]: TOP + i * ROW for i, r in enumerate(rules)}
    for c in s["rule_cites_technique"]:
        for st in steps:
            if st["technique"] == c["technique"]:
                out.append('<line x1="%d" y1="%d" x2="%d" y2="%d" stroke="#1f5fa8" stroke-width="1.2"/>'
                           % (RULE_X, ry[c["rule"]] + BOX_H / 2, LEFT + BOX_W, y[st["id"]] + BOX_H / 2))
    for r in rules:
        out.append('<rect x="%d" y="%d" width="%d" height="%d" rx="5" fill="#fff6e5" stroke="#b36b00"/>'
                   % (RULE_X, ry[r["id"]], RULE_W, BOX_H))
        out.append('<text x="%d" y="%d">%s</text>' % (RULE_X + 10, ry[r["id"]] + 20,
                                                       escape(r["id"][5:])))
    out.append('<text x="20" y="%d" fill="#444">Blue box: a step whose technique an active rule cites in '
               'standard_ids. Grey: no rule cites it. Arrows: stated leads-to.</text>' % (h - 20))
    out.append("</svg>")
    return "\n".join(out) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--slice", type=Path, default=SLICE)
    ap.add_argument("--out", type=Path, default=OUT)
    a = ap.parse_args(argv)
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text(draw(json.loads(a.slice.read_text(encoding="utf-8"))), encoding="utf-8")
    print(a.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
