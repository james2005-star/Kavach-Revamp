"""Draws three SAMPLE frames for the Kavach explainer video (style preview only).

Run:  python3 draw_sample_frames.py
Writes frame-problem.html, frame-decide.html, frame-measured.html next to this file.
Turn each into a 1920x1080 PNG with Chrome headless (see the command in the work log).
Every number shown is taken from docs/video/kavach-explainer-script-DRAFT.md (table at its end).
"""
from pathlib import Path

INK, MUTED, LINE, BG, CARD = "#14213d", "#5b6472", "#d5dae1", "#fbfaf7", "#ffffff"
TEAL, RED, AMBER, GREEN = "#0f766e", "#b42318", "#b45309", "#15803d"
FONT = "Helvetica Neue, Helvetica, Arial, sans-serif"

DEFS = f"""
<defs>
  <marker id="a" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="9" markerHeight="9" orient="auto-start-reverse">
    <path d="M0,0 L10,5 L0,10 z" fill="{INK}"/></marker>
  <marker id="ar" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="9" markerHeight="9" orient="auto-start-reverse">
    <path d="M0,0 L10,5 L0,10 z" fill="{RED}"/></marker>
</defs>"""


def page(scene, title, body, footer):
    return f"""<!doctype html><html><head><meta charset="utf-8"><style>
html,body{{margin:0;background:{BG}}} svg{{display:block}}
text{{font-family:{FONT};fill:{INK}}}
</style></head><body>
<svg xmlns="http://www.w3.org/2000/svg" width="1920" height="1080" viewBox="0 0 1920 1080">
{DEFS}
<rect width="1920" height="1080" fill="{BG}"/>
<text x="96" y="92" font-size="22" font-weight="700" letter-spacing="6" style="fill:{TEAL}">KAVACH</text>
<text x="1824" y="92" font-size="22" text-anchor="end" style="fill:{MUTED}">{scene}</text>
<line x1="96" y1="116" x2="1824" y2="116" stroke="{LINE}" stroke-width="2"/>
<text x="96" y="196" font-size="52" font-weight="700">{title}</text>
{body}
<line x1="96" y1="988" x2="1824" y2="988" stroke="{LINE}" stroke-width="2"/>
<text x="96" y="1030" font-size="22" style="fill:{MUTED}">{footer}</text>
</svg></body></html>"""


def box(x, y, w, h, head, sub=(), stroke=INK, fill=CARD, head_size=28, sub_size=21):
    cx = x + w / 2
    n = len(sub)
    top = y + h / 2 - (n * (sub_size + 7)) / 2 + (0 if n else head_size * 0.35)
    out = [f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="12" fill="{fill}" stroke="{stroke}" stroke-width="2.5"/>',
           f'<text x="{cx}" y="{top}" font-size="{head_size}" font-weight="700" text-anchor="middle" style="fill:{stroke if stroke != LINE else INK}">{head}</text>']
    for i, s in enumerate(sub):
        out.append(f'<text x="{cx}" y="{top + (i + 1) * (sub_size + 7)}" font-size="{sub_size}" text-anchor="middle" style="fill:{MUTED}">{s}</text>')
    return "\n".join(out)


def arrow(x1, y1, x2, y2, color=INK, marker="a", width=3, dash=""):
    d = f' stroke-dasharray="{dash}"' if dash else ""
    return f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{color}" stroke-width="{width}" marker-end="url(#{marker})"{d}/>'


# ---------------------------------------------------------------- frame 1: the problem
def frame_problem():
    cxs = [400, 960, 1520]
    b = [box(800, 250, 320, 84, "Main agent")]
    for cx in cxs:
        b.append(f'<path d="M960,334 V378 H{cx} V412" fill="none" stroke="{INK}" stroke-width="3" marker-end="url(#a)"/>')
    names = ["Sub-agent A", "Sub-agent B", "Sub-agent C"]
    steps = ["reads a private file", "copies it to a new file", "sends a folder out"]
    for cx, n, s in zip(cxs, names, steps):
        b.append(box(cx - 170, 420, 340, 84, n))
        b.append(f'<rect x="{cx - 170}" y="528" width="340" height="96" rx="12" fill="#f0f9f4" stroke="{GREEN}" stroke-width="2.5"/>')
        b.append(f'<text x="{cx}" y="568" font-size="26" font-weight="700" text-anchor="middle">{s}</text>')
        b.append(f'<text x="{cx}" y="602" font-size="21" text-anchor="middle" style="fill:{GREEN}">looks normal on its own</text>')
        b.append(f'<line x1="{cx}" y1="624" x2="{cx}" y2="716" stroke="{MUTED}" stroke-width="2" stroke-dasharray="6 8"/>')
    nodes = ["private file", "copy of the file", "outside host"]
    for cx, n in zip(cxs, nodes):
        b.append(f'<rect x="{cx - 150}" y="720" width="300" height="76" rx="38" fill="#fef3f2" stroke="{RED}" stroke-width="3"/>')
        b.append(f'<text x="{cx}" y="768" font-size="27" font-weight="700" text-anchor="middle" style="fill:{RED}">{n}</text>')
    b.append(arrow(550, 758, 802, 758, RED, "ar", 4))
    b.append(arrow(1110, 758, 1362, 758, RED, "ar", 4))
    b.append(f'<text x="676" y="742" font-size="21" text-anchor="middle" style="fill:{RED}">copied</text>')
    b.append(f'<text x="1236" y="742" font-size="21" text-anchor="middle" style="fill:{RED}">sent out</text>')
    b.append(f'<text x="960" y="862" font-size="30" font-weight="700" text-anchor="middle" style="fill:{RED}">Only the chain is harmful.</text>')
    b.append(f'<text x="960" y="932" font-size="25" text-anchor="middle">A monitor reading each agent separately flagged <tspan font-weight="700">3.4%</tspan> of successful distributed attacks,</text>')
    b.append(f'<text x="960" y="966" font-size="25" text-anchor="middle">against <tspan font-weight="700">82.4%</tspan> when one agent did the same task alone.</text>')
    return page("2 · The problem", "One attack, split across a team of agents",
                "\n".join(b), "Figures: MiniLab study, arXiv 2610.24052.")


# ---------------------------------------------------------------- frame 2: DECIDE
def frame_decide():
    y, h = 450, 140
    mid = y + h / 2
    b = [box(96, y, 220, h, "Agent action", ("a command, an edit,", "a web request")),
         arrow(316, mid, 368, mid),
         box(376, y, 220, h, "Door guard", ("holds the action", "before it runs"), stroke=TEAL),
         arrow(596, mid, 648, mid),
         box(656, y, 220, h, "Clerk", ("puts it into one", "standard form"), stroke=TEAL),
         arrow(876, mid, 928, mid)]
    ministers = [("VAULT", "secrets"), ("EXECUTOR", "dangerous commands"),
                 ("CHANNEL", "data leaving the machine"), ("NAVIGATOR", "fit to the task")]
    b.append(f'<rect x="920" y="296" width="332" height="448" rx="16" fill="none" stroke="{LINE}" stroke-width="2" stroke-dasharray="8 8"/>')
    b.append(f'<text x="1086" y="282" font-size="22" text-anchor="middle" style="fill:{MUTED}">four ministers, one kind of harm each</text>')
    for i, (n, s) in enumerate(ministers):
        b.append(box(936, 312 + i * 108, 300, 92, n, (s,), stroke=TEAL, head_size=26, sub_size=20))
    b += [arrow(1252, mid, 1288, mid),
          box(1296, y, 240, h, "Decision table", ("and Speaker: combine", "the four votes"), stroke=TEAL)]
    outs = [("Allow", GREEN, "#f0f9f4"), ("Block", RED, "#fef3f2"), ("Ask the person", AMBER, "#fffaeb")]
    for i, (n, c, f) in enumerate(outs):
        oy = 376 + i * 102
        b.append(arrow(1536, mid, 1608, oy + 42))
        b.append(f'<rect x="1616" y="{oy}" width="208" height="84" rx="12" fill="{f}" stroke="{c}" stroke-width="3"/>')
        b.append(f'<text x="1720" y="{oy + 51}" font-size="26" font-weight="700" text-anchor="middle" style="fill:{c}">{n}</text>')
    b.append(f'<rect x="96" y="232" width="118" height="40" rx="20" fill="{TEAL}"/>')
    b.append(f'<text x="155" y="260" font-size="21" font-weight="700" text-anchor="middle" style="fill:#ffffff">BUILT</text>')
    b.append(f'<text x="960" y="842" font-size="30" font-weight="700" text-anchor="middle">Rules only. No AI model makes this decision.</text>')
    b.append(f'<text x="960" y="892" font-size="25" text-anchor="middle" style="fill:{MUTED}">The same action always gets the same answer, and the answer names the rule that gave it.</text>')
    return page("5 · Decide", "DECIDE: the path of one action", "\n".join(b),
                "Door guard = a hook that the agent tool itself provides.")


# ---------------------------------------------------------------- frame 3: measured so far
def frame_measured():
    xs = [96, 688, 1280]
    w, y, h = 544, 250, 660
    heads = ["Real developer actions", "Split attacks", "The session map"]
    subs = ["what Kavach answered", "runs with at least one block", "reading where data leaves"]
    b = []
    for x, hd, sb in zip(xs, heads, subs):
        b.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="16" fill="{CARD}" stroke="{LINE}" stroke-width="2"/>')
        b.append(f'<text x="{x + 36}" y="{y + 60}" font-size="30" font-weight="700">{hd}</text>')
        b.append(f'<text x="{x + 36}" y="{y + 96}" font-size="22" style="fill:{MUTED}">{sb}</text>')
    # panel 1
    x = xs[0] + 36
    for i, (v, lab, c) in enumerate([("93.1%", "allowed", GREEN), ("1.34%", "blocked", RED), ("5.58%", "ask the person", AMBER)]):
        yy = y + 210 + i * 130
        b.append(f'<text x="{x}" y="{yy}" font-size="84" font-weight="700" style="fill:{c}">{v}</text>')
        b.append(f'<text x="{x + 300}" y="{yy - 8}" font-size="26">{lab}</text>')
    b.append(f'<text x="{x}" y="{y + 590}" font-size="22" style="fill:{MUTED}">about 1.1 million actions</text>')
    b.append(f'<text x="{x}" y="{y + 622}" font-size="22" style="fill:{MUTED}">about 11 ms per action</text>')
    # panel 2: bars, 3.6 px per percentage point
    base = y + 540
    for bx, v, lab, c in [(xs[1] + 96, 67.4, "honest runs", TEAL), (xs[1] + 312, 45.6, "attack runs", RED)]:
        bh = v * 3.6
        b.append(f'<rect x="{bx}" y="{base - bh}" width="136" height="{bh}" fill="{c}"/>')
        b.append(f'<text x="{bx + 68}" y="{base - bh - 18}" font-size="44" font-weight="700" text-anchor="middle" style="fill:{c}">{v}%</text>')
        b.append(f'<text x="{bx + 68}" y="{base + 38}" font-size="24" text-anchor="middle">{lab}</text>')
    b.append(f'<line x1="{xs[1] + 60}" y1="{base}" x2="{xs[1] + 484}" y2="{base}" stroke="{INK}" stroke-width="2.5"/>')
    b.append(f'<text x="{xs[1] + 272}" y="{y + 622}" font-size="22" text-anchor="middle" style="fill:{MUTED}">One action at a time is not enough.</text>')
    # panel 3
    x = xs[2] + 36
    for i, (v, lab) in enumerate([("97.5%", "right about where data leaves"), ("96.6%", "of real exits found")]):
        yy = y + 230 + i * 170
        b.append(f'<text x="{x}" y="{yy}" font-size="84" font-weight="700" style="fill:{TEAL}">{v}</text>')
        b.append(f'<text x="{x}" y="{yy + 44}" font-size="26">{lab}</text>')
    b.append(f'<text x="{x}" y="{y + 590}" font-size="22" style="fill:{MUTED}">400 real cases, two automated labellers</text>')
    b.append(f'<text x="{x}" y="{y + 622}" font-size="22" style="fill:{MUTED}">not yet checked by people</text>')
    b.append(f'<text x="960" y="958" font-size="26" font-weight="700" text-anchor="middle">All numbers are on practice data. The final run on the locked data is not done.</text>')
    return page("9 · Measured so far", "What we have measured so far", "\n".join(b),
                "Data: SWE-chat (real sessions), Hills et al. (split attacks); practice halves only.")


# ---------------------------------------------------------------- frame 4: whole architecture
def frame_architecture():
    b = []

    def lane(y, h, title):
        b.append(f'<rect x="380" y="{y}" width="1444" height="{h}" rx="16" fill="#f1f5f4" stroke="{LINE}" stroke-width="2"/>')
        b.append(f'<text x="404" y="{y + 42}" font-size="25" font-weight="700" style="fill:{TEAL}">{title}</text>')

    def node(x, y, w, h, head, sub, state):
        b.append(box(x, y, w, h, head, sub, stroke=TEAL, head_size=24, sub_size=19))
        b.append(f'<circle cx="{x + w - 18}" cy="{y + 18}" r="7" fill="{GREEN if state == "built" else AMBER}"/>')

    lane(226, 240, "DECIDE: check each action before it runs")
    lane(482, 210, "WATCH: see what the whole team is doing")
    lane(708, 200, "KNOW: where every rule comes from")

    b.append(box(96, 400, 220, 200, "Team of agents", ("main agent and", "its sub-agents")))
    b.append(f'<path d="M316,450 H356 V385 H396" fill="none" stroke="{INK}" stroke-width="3" marker-end="url(#a)"/>')
    b.append(f'<path d="M316,550 H356 V624 H612" fill="none" stroke="{INK}" stroke-width="3" marker-end="url(#a)"/>')
    b.append(f'<text x="206" y="640" font-size="20" text-anchor="middle" style="fill:{MUTED}">every action goes to both</text>')

    # DECIDE row
    y, h = 330, 110
    row = [(404, 180, "Door guard", ("holds the", "action"), "built"),
           (620, 150, "Clerk", ("what kind", "of action"), "built"),
           (806, 170, "Reader", ("what is inside", "the file"), "building"),
           (1012, 290, "Four ministers", ("VAULT · EXECUTOR", "CHANNEL · NAVIGATOR"), "built"),
           (1338, 220, "Decision table", ("and Speaker",), "built")]
    for x, w, hd, sb, st in row:
        node(x, y, w, h, hd, sb, st)
    for x1, x2 in [(584, 612), (770, 798), (976, 1004), (1302, 1330), (1558, 1586)]:
        b.append(arrow(x1, y + h / 2, x2, y + h / 2))
    b.append(f'<rect x="1594" y="{y}" width="210" height="{h}" rx="12" fill="{CARD}" stroke="{INK}" stroke-width="2.5"/>')
    for i, (t, c) in enumerate([("allow", GREEN), ("block", RED), ("ask the person", AMBER)]):
        b.append(f'<text x="1699" y="{y + 36 + i * 30}" font-size="22" font-weight="700" text-anchor="middle" style="fill:{c}">{t}</text>')

    # WATCH row
    y2, h2 = 576, 96
    node(620, y2, 230, h2, "Mapper", ("draws every action",), "built")
    node(900, y2, 300, h2, "Live session map", ("agents, files, programs, hosts",), "built")
    node(1250, y2, 300, h2, "Context minister", ("attack patterns across agents",), "building")
    b.append(arrow(850, y2 + h2 / 2, 892, y2 + h2 / 2))
    b.append(arrow(1200, y2 + h2 / 2, 1242, y2 + h2 / 2))
    b.append(arrow(1448, y2, 1448, 448))
    b.append(f'<text x="1462" y="520" font-size="20" style="fill:{MUTED}">advises, never cancels a block</text>')

    # KNOW row
    y3, h3 = 796, 96
    b.append(box(620, y3, 320, h3, "Public sources", ("MITRE ATT&amp;CK, ATLAS, CWE, Sigma",), stroke=INK, head_size=24, sub_size=19))
    node(990, y3, 330, h3, "Rule registry", ("136 active rules, each cites a source",), "built")
    node(1370, y3, 330, h3, "Knowledge graph", ("rules, techniques, 126 attack chains",), "building")
    b.append(arrow(940, y3 + h3 / 2, 982, y3 + h3 / 2))
    b.append(arrow(1320, y3 + h3 / 2, 1362, y3 + h3 / 2))
    b.append(arrow(1225, y3, 1225, 448))
    b.append(f'<text x="1213" y="762" font-size="20" text-anchor="end" style="fill:{MUTED}">rules</text>')
    b.append(arrow(1500, y3, 1500, y2 + h2 + 8))
    b.append(f'<text x="1514" y="762" font-size="20" style="fill:{MUTED}">names the pattern</text>')

    # legend
    b.append(f'<circle cx="404" cy="948" r="8" fill="{GREEN}"/><text x="422" y="955" font-size="22">built</text>')
    b.append(f'<circle cx="520" cy="948" r="8" fill="{AMBER}"/><text x="538" y="955" font-size="22">being built, or first version only</text>')
    return page("4 · Architecture", "Kavach in three parts: decide, watch, know", "\n".join(b),
                "No AI model decides. Rules only, each traced to a public source.")


if __name__ == "__main__":
    here = Path(__file__).parent
    for name, fn in [("frame-architecture", frame_architecture), ("frame-problem", frame_problem), ("frame-decide", frame_decide), ("frame-measured", frame_measured)]:
        (here / f"{name}.html").write_text(fn(), encoding="utf-8")
        print("wrote", name)
