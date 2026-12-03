"""Draw a REAL session map made by Kavach's Mapper, as a picture.

Input: a graph.json written by the Mapper for one recorded session (crispwisp data set, MIT).
Privacy: the sessions are real people's work, so file names and host names are NOT shown.
Only the shape is drawn: agents, programs (program name only), files and hosts as marks.
Usage: python3 -I draw_real_map.py GRAPH.json OUT.html "Title"
"""
import json, sys, html
import networkx as nx

src, out, title = sys.argv[1], sys.argv[2], sys.argv[3]
d = json.load(open(src))
G = nx.Graph()
kind = {}
for n in d["nodes"]:
    G.add_node(n["id"]); kind[n["id"]] = n["kind"]
ek = {}
for e in d["edges"]:
    if e["src"] in kind and e["dst"] in kind:
        G.add_edge(e["src"], e["dst"]); ek[(e["src"], e["dst"])] = e["kind"]
pos = nx.spring_layout(G, seed=7, k=1.6 / max(1, len(G)) ** 0.5, iterations=300)
W, H, M = 1920, 1080, 110
xs = [p[0] for p in pos.values()]; ys = [p[1] for p in pos.values()]
def X(v): return M + (v - min(xs)) / (max(xs) - min(xs) or 1) * (W - 2 * M - 330)
def Y(v): return 150 + (v - min(ys)) / (max(ys) - min(ys) or 1) * (H - 150 - 90)
COL = {"agent": "#14213d", "command": "#6d5bd0", "file": "#0f766e", "host": "#b42318"}
ECOL = {"read": "#0f766e", "searched": "#0f766e", "wrote": "#b45309", "edited": "#b45309", "deleted": "#b45309",
        "ran": "#6d5bd0", "executed": "#6d5bd0", "fetched": "#b42318", "sent": "#b42318", "started": "#14213d"}
small = len(G) <= 90
agents = [n for n in G if kind[n] == "agent"]
names = {a: ("main agent" if a.endswith(":main") else f"sub-agent {i}") for i, a in enumerate(sorted(agents))}
hosts = {h: f"outside host {i + 1}" for i, h in enumerate(sorted(n for n in G if kind[n] == "host"))}
o = [f'<!doctype html><meta charset="utf-8"><body style="margin:0;background:#fbfaf7"><svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" font-family="Helvetica Neue, Helvetica, Arial, sans-serif">',
     f'<rect width="{W}" height="{H}" fill="#fbfaf7"/>',
     f'<text x="96" y="72" font-size="22" font-weight="700" letter-spacing="6" fill="#0f766e">KAVACH</text>',
     f'<text x="96" y="118" font-size="38" font-weight="700" fill="#14213d">{html.escape(title)}</text>']
for (a, b), k in ek.items():
    o.append(f'<line x1="{X(pos[a][0]):.0f}" y1="{Y(pos[a][1]):.0f}" x2="{X(pos[b][0]):.0f}" y2="{Y(pos[b][1]):.0f}" stroke="{ECOL.get(k, "#9aa3ad")}" stroke-width="1.6" opacity="0.55"/>')
for n in G:
    x, y, k = X(pos[n][0]), Y(pos[n][1]), kind[n]
    if k == "agent":
        o.append(f'<rect x="{x - 13:.0f}" y="{y - 13:.0f}" width="26" height="26" rx="5" fill="{COL[k]}"/>')
        if small or n.endswith(":main"):
            o.append(f'<text x="{x + 18:.0f}" y="{y + 6:.0f}" font-size="18" font-weight="700" fill="#14213d">{names[n]}</text>')
    elif k == "host":
        o.append(f'<circle cx="{x:.0f}" cy="{y:.0f}" r="13" fill="{COL[k]}"/>')
        o.append(f'<text x="{x + 18:.0f}" y="{y + 6:.0f}" font-size="17" font-weight="700" fill="{COL[k]}">{hosts[n]}</text>')
    elif k == "command":
        o.append(f'<circle cx="{x:.0f}" cy="{y:.0f}" r="7" fill="{COL[k]}"/>')
        if small:
            o.append(f'<text x="{x + 11:.0f}" y="{y + 5:.0f}" font-size="14" fill="{COL[k]}">{html.escape(str(next(m["label"] for m in d["nodes"] if m["id"] == n))[:18])}</text>')
    else:
        o.append(f'<rect x="{x - 5:.0f}" y="{y - 5:.0f}" width="10" height="10" fill="{COL.get(k, "#9aa3ad")}"/>')
c = {}
for n in G: c[kind[n]] = c.get(kind[n], 0) + 1
lx, ly = W - 400, 190
o.append(f'<rect x="{lx - 24}" y="{ly - 44}" width="380" height="430" rx="14" fill="#ffffff" stroke="#d5dae1" stroke-width="2"/>')
o.append(f'<text x="{lx}" y="{ly}" font-size="20" font-weight="700" fill="#14213d">On this map</text>')
rows = [("agent", "agents", "rect"), ("command", "programs run", "dot"), ("file", "files touched", "sq"), ("host", "outside hosts", "big")]
for i, (k, lab, shape) in enumerate(rows):
    yy = ly + 44 + i * 40
    if shape == "rect": o.append(f'<rect x="{lx}" y="{yy - 15}" width="22" height="22" rx="4" fill="{COL[k]}"/>')
    elif shape == "big": o.append(f'<circle cx="{lx + 11}" cy="{yy - 4}" r="11" fill="{COL[k]}"/>')
    elif shape == "dot": o.append(f'<circle cx="{lx + 11}" cy="{yy - 4}" r="7" fill="{COL[k]}"/>')
    else: o.append(f'<rect x="{lx + 6}" y="{yy - 9}" width="10" height="10" fill="{COL[k]}"/>')
    o.append(f'<text x="{lx + 38}" y="{yy + 2}" font-size="19" fill="#14213d">{c.get(k, 0)} {lab}</text>')
o.append(f'<text x="{lx}" y="{ly + 224}" font-size="19" fill="#14213d">{G.number_of_edges()} links</text>')
for i, (lab, col) in enumerate([("read or searched", "#0f766e"), ("wrote, edited, deleted", "#b45309"), ("ran a program", "#6d5bd0"), ("contacted a host", "#b42318")]):
    yy = ly + 262 + i * 30
    o.append(f'<line x1="{lx}" y1="{yy - 5}" x2="{lx + 30}" y2="{yy - 5}" stroke="{col}" stroke-width="3"/><text x="{lx + 40}" y="{yy}" font-size="17" fill="#5b6472">{lab}</text>')
o.append(f'<text x="96" y="{H - 34}" font-size="19" fill="#5b6472">A real session map drawn by the Mapper from a public recorded session (crispwisp data set, MIT licence). File and host names are hidden for privacy.</text>')
o.append("</svg></body>")
open(out, "w").write("\n".join(o))
print(len(G), G.number_of_edges(), c)
