"""Draw the REAL Kavach knowledge graph (version 2) as an overview: one circle per kind of node,
one line per kind of link, with the real counts read from kg_v2.json. Nothing is typed in by hand.
Usage: python3 draw_kg_overview.py kg_v2.json OUT.html
"""
import json, sys, math, collections
d = json.load(open(sys.argv[1]))
t = {n["id"]: n["kind"] for n in d["nodes"]}
nk = collections.Counter(t.values())
ek = collections.Counter()
for e in d["edges"]:
    a, b = t.get(e["source"]), t.get(e["target"])
    if a and b and a != b:
        ek[tuple(sorted((a, b)))] += 1
self_links = collections.Counter(t[e["source"]] for e in d["edges"] if t.get(e["source"]) == t.get(e["target"]))
NAME = {"sigma-rule": "Sigma rules", "step": "attack-chain steps", "atomic-test": "Atomic Red Team tests", "analytic": "MITRE analytics",
        "technique": "techniques", "weakness": "CWE weaknesses", "detection-strategy": "detection strategies", "attack-pattern": "CAPEC attack patterns",
        "rule": "Kavach rules", "chain": "attack chains", "data-component": "data components", "car-analytic": "MITRE CAR analytics",
        "mitigation": "ATLAS mitigations", "tactic": "tactics"}
W, H, cx, cy, R = 1920, 1080, 800, 590, 380
ring = [k for k in ["rule", "sigma-rule", "atomic-test", "car-analytic", "detection-strategy", "analytic", "data-component", "mitigation", "tactic", "attack-pattern", "weakness", "chain", "step"] if k in nk]
pos = {"technique": (cx, cy)}
for i, k in enumerate(ring):
    a = -math.pi / 2 + 2 * math.pi * i / len(ring)
    pos[k] = (cx + R * math.cos(a) * 1.45, cy + R * math.sin(a))
def rad(k): return 16 + 7 * math.log10(nk[k] + 1) * 2.2
o = [f'<!doctype html><meta charset="utf-8"><body style="margin:0;background:#fbfaf7"><svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" font-family="Helvetica Neue, Helvetica, Arial, sans-serif">',
     f'<rect width="{W}" height="{H}" fill="#fbfaf7"/>',
     '<text x="96" y="72" font-size="22" font-weight="700" letter-spacing="6" fill="#0f766e">KAVACH</text>',
     f'<text x="96" y="118" font-size="38" font-weight="700" fill="#14213d">The real knowledge graph: {len(d["nodes"]):,} nodes, {len(d["edges"]):,} links</text>']
mx = max(ek.values())
for (a, b), c in ek.items():
    if a in pos and b in pos:
        (x1, y1), (x2, y2) = pos[a], pos[b]
        col = "#b45309" if "rule" in (a, b) else "#9aa3ad"
        o.append(f'<line x1="{x1:.0f}" y1="{y1:.0f}" x2="{x2:.0f}" y2="{y2:.0f}" stroke="{col}" stroke-width="{1.5 + 9 * c / mx:.1f}" opacity="0.6"/>')
        mxp, myp = x1 + (x2 - x1) * 0.5, y1 + (y2 - y1) * 0.5
        o.append(f'<rect x="{mxp - 30:.0f}" y="{myp - 13:.0f}" width="60" height="22" rx="6" fill="#fbfaf7"/><text x="{mxp:.0f}" y="{myp + 4:.0f}" font-size="15" text-anchor="middle" fill="#5b6472">{c:,}</text>')
for k, (x, y) in pos.items():
    r = rad(k)
    fill = "#b45309" if k == "rule" else ("#14213d" if k == "technique" else "#0f766e")
    o.append(f'<circle cx="{x:.0f}" cy="{y:.0f}" r="{r:.0f}" fill="{fill}"/>')
    o.append(f'<text x="{x:.0f}" y="{y + 5:.0f}" font-size="15" font-weight="700" text-anchor="middle" fill="#ffffff">{nk[k]:,}</text>')
    ly = y + r + 22 if y >= cy else y - r - 10
    o.append(f'<text x="{x:.0f}" y="{ly:.0f}" font-size="19" font-weight="700" text-anchor="middle" fill="#14213d">{NAME.get(k, k)}</text>')
lx = 1500
o.append(f'<rect x="{lx - 24}" y="170" width="400" height="330" rx="14" fill="#ffffff" stroke="#d5dae1" stroke-width="2"/>')
for i, s in enumerate(["How to read this", "Each circle is one kind of node;", "the number inside is how many.", "Each line joins two kinds; the number", "on it is how many links.", "Orange: Kavach's own rules and the", "links from them into public data.", f"Links inside one kind (not drawn): {sum(self_links.values()):,}"]):
    o.append(f'<text x="{lx}" y="{212 + i * 34}" font-size="{20 if i == 0 else 18}" font-weight="{700 if i == 0 else 400}" fill="{"#14213d" if i == 0 else "#5b6472"}">{s}</text>')
o.append(f'<text x="96" y="{H - 34}" font-size="19" fill="#5b6472">Drawn by script from the built graph (kg_v2.json). Built only from published data: MITRE ATT&amp;CK 20.1, ATLAS, CAPEC, CWE, CAR, Sigma, Atomic Red Team, and the rule registry.</text>')
o.append("</svg></body>")
open(sys.argv[2], "w").write("\n".join(o))
print(nk.most_common(3), len(ek))
