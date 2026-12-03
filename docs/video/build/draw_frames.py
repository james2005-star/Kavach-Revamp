"""Draws every frame of the Kavach explainer video and deck.

Run:  python3 docs/video/build/draw_frames.py            (writes html/, frames/, frames.json)
Style, palette and helpers come from docs/video/samples/draw_sample_frames.py (the approved samples).
Every number on a frame is listed, with its record, in docs/video/kavach-explainer-script-FINAL.md.
The session-map frames are a hand-drawn illustration and say so on screen.
"""
import importlib.util
import json
import subprocess
import sys
from pathlib import Path

from PIL import ImageFont

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
spec = importlib.util.spec_from_file_location("samples", HERE.parent / "samples" / "draw_sample_frames.py")
S = importlib.util.module_from_spec(spec)
spec.loader.exec_module(S)

INK, MUTED, LINE, BG, CARD = S.INK, S.MUTED, S.LINE, S.BG, S.CARD
TEAL, RED, AMBER, GREEN = S.TEAL, S.RED, S.AMBER, S.GREEN
PURPLE, P_FILL, G_FILL, A_FILL = S.PURPLE, S.P_FILL, S.G_FILL, S.A_FILL
R_FILL, T_FILL, GREY_FILL = "#fef3f2", "#eef7f6", "#eef0f3"
box, arrow, minimap = S.box, S.arrow, S.minimap
CHROME = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
WARN = []

# ------------------------------------------------------------------ text measuring (to catch overflow)
_TTC = "/System/Library/Fonts/HelveticaNeue.ttc"
_IDX = {}
for _i in range(14):
    try:
        _n = ImageFont.truetype(_TTC, 20, index=_i).getname()
    except Exception:
        break
    if _n[0] == "Helvetica Neue" and _n[1] in ("Regular", "Bold"):
        _IDX[_n[1]] = _i
_FONTS = {}


def tw(s, size, bold=False):
    key = (size, bold)
    if key not in _FONTS:
        _FONTS[key] = ImageFont.truetype(_TTC, size, index=_IDX["Bold" if bold else "Regular"])
    return _FONTS[key].getlength(s)


def esc(s):
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def txt(x, y, s, size=22, bold=False, anchor="start", fill=INK, maxw=None, spacing=0):
    w = tw(s, size, bold) + spacing * len(s)
    if maxw and w > maxw:
        WARN.append(f"TOO WIDE ({w:.0f} > {maxw}): {s}")
    ls = f' letter-spacing="{spacing}"' if spacing else ""
    fw = ' font-weight="700"' if bold else ""
    return f'<text x="{x}" y="{y}" font-size="{size}"{fw}{ls} text-anchor="{anchor}" style="fill:{fill}">{esc(s)}</text>'


def wrap(s, size, maxw, bold=False):
    lines, cur = [], ""
    for word in s.split():
        t = (cur + " " + word).strip()
        if tw(t, size, bold) <= maxw or not cur:
            cur = t
        else:
            lines.append(cur)
            cur = word
    if cur:
        lines.append(cur)
    for ln in lines:
        if tw(ln, size, bold) > maxw:
            WARN.append(f"WORD TOO WIDE: {ln}")
    return lines


def para(x, y, s, size, maxw, fill=INK, bold=False, lh=1.3, anchor="start"):
    """Wrapped text. y is the first baseline. Returns (svg, y of the next free baseline)."""
    out = []
    for ln in wrap(s, size, maxw, bold):
        out.append(txt(x, y, ln, size, bold, anchor, fill))
        y += round(size * lh)
    return "\n".join(out), y


def rect(x, y, w, h, stroke=LINE, fill=CARD, rx=12, sw=2.5, dash="", opacity=None):
    d = f' stroke-dasharray="{dash}"' if dash else ""
    o = f' opacity="{opacity}"' if opacity is not None else ""
    return f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{rx}" fill="{fill}" stroke="{stroke}" stroke-width="{sw}"{d}{o}/>'


STYLE = {"ink": (INK, False), "muted": (MUTED, False), "teal": (TEAL, False), "bold": (INK, True),
         "red": (RED, True), "green": (GREEN, True), "amber": (AMBER, True)}


def card(x, y, w, h, head, body=(), stroke=LINE, fill=CARD, head_fill=INK, head_size=24, body_size=20, pad=22, gap=8):
    """A card: bold head, then paragraphs. body = list of (text, style)."""
    out = [rect(x, y, w, h, stroke, fill, sw=2 if stroke == LINE else 2.5)]
    svg, yy = para(x + pad, y + pad + head_size, head, head_size, w - 2 * pad, head_fill, True, lh=1.22)
    out.append(svg)
    yy += gap - 2
    for s, st in body:
        f, b = STYLE[st]
        svg, yy = para(x + pad, yy, s, body_size, w - 2 * pad, f, b)
        out.append(svg)
        yy += gap
    if yy - gap - round(body_size * 1.3) > y + h - 10:
        WARN.append(f"CARD OVERFLOW ({head}): text ends {yy}, card ends {y + h}")
    return "\n".join(out)


def pill(x, y, s, fill=TEAL, size=19):
    w = tw(s, size, True) + 32
    return rect(x, y, w, 36, fill, fill, rx=18, sw=0) + txt(x + w / 2, y + 25, s, size, True, "middle", "#ffffff")


def sentence(y, s, size=28, bold=True, fill=INK):
    return txt(960, y, s, size, bold, "middle", fill, maxw=1728)


def label_bg(x, y, s, size=19, fill=MUTED, anchor="middle", bold=False):
    w = tw(s, size, bold) + 14
    x0 = x - w / 2 if anchor == "middle" else (x - 7 if anchor == "start" else x - w + 7)
    return f'<rect x="{x0}" y="{y - size}" width="{w}" height="{size + 8}" fill="{BG}"/>' + txt(x, y, s, size, bold, anchor, fill)


EXTRA_DEFS = (f'<defs><marker id="am" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="9" markerHeight="9" orient="auto">'
              f'<path d="M0,0 L10,5 L0,10 z" fill="{AMBER}"/></marker>'
              f'<marker id="ag" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="9" markerHeight="9" orient="auto">'
              f'<path d="M0,0 L10,5 L0,10 z" fill="{MUTED}"/></marker>'
              f'<marker id="at" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="9" markerHeight="9" orient="auto">'
              f'<path d="M0,0 L10,5 L0,10 z" fill="{TEAL}"/></marker></defs>')


def page(scene, title, body, footer, marker=None):
    b = EXTRA_DEFS + (minimap(marker) if marker is not None else "") + body
    if tw(title, 52, True) > (1370 if marker is not None else 1728):
        WARN.append(f"TITLE TOO WIDE: {title}")
    if tw(footer, 22) > 1728:
        WARN.append(f"FOOTER TOO WIDE: {footer}")
    return S.page(scene, esc(title), b, esc(footer))


PRACTICE = "All figures are on practice data (the half we may look at). The final run on the locked half is not done."

# ================================================================== 1 title
def f_title():
    b = [txt(96, 330, "Kavach", 120, True),
         txt(96, 410, "A security system for teams of AI coding agents", 50, True, fill=TEAL),
         txt(96, 480, "The problem, the design, the data, and every test run so far", 30, fill=MUTED),
         f'<line x1="96" y1="540" x2="700" y2="540" stroke="{LINE}" stroke-width="2"/>',
         txt(96, 600, "PES University · Department of Computer Science and Engineering", 28),
         txt(96, 644, "Capstone project. Paper aimed at IEEE COMPSAC 2027.", 26, fill=MUTED),
         txt(96, 720, "Team: Ishani Chakraborty · Parv Parmar · Janya Mahesh · Pranitha Goduguluri", 26),
         txt(96, 762, "Guide: Prof. Rajesh Banginwar", 26),
         rect(96, 800, 1728, 168, AMBER, A_FILL),
         txt(960, 842, "Every result in this video is on practice data.", 30, True, "middle", AMBER),
         txt(960, 880, "Practice data: the half of each data set we are allowed to look at while we build.", 24, False, "middle"),
         txt(960, 912, "The other half stays locked and unopened, for one final run, so the final numbers are not tuned to data we have already seen.", 24, False, "middle", maxw=1690),
         txt(960, 946, "Researchers' terms: practice half = development set; locked half = held-out test set.", 19, False, "middle", MUTED)]
    html = S.page("1 · Title", "", "\n".join(b), "December 2026")
    return html.replace('<text x="96" y="196" font-size="52" font-weight="700"></text>', "")


# ================================================================== 2 the problem (two steps)
def f_problem(chain):
    cxs = [400, 960, 1520]
    b = [box(800, 250, 320, 84, "Main agent")]
    for cx in cxs:
        b.append(f'<path d="M960,334 V378 H{cx} V412" fill="none" stroke="{INK}" stroke-width="3" marker-end="url(#a)"/>')
    names = ["Sub-agent A", "Sub-agent B", "Sub-agent C"]
    steps = ["reads a private file", "copies it to a new file", "sends a folder out"]
    for cx, n, s in zip(cxs, names, steps):
        b.append(box(cx - 170, 420, 340, 84, n))
        b.append(rect(cx - 170, 528, 340, 96, GREEN, "#f0f9f4"))
        b.append(txt(cx, 568, s, 26, True, "middle"))
        b.append(txt(cx, 602, "looks normal on its own", 21, False, "middle", GREEN))
    if chain:
        for cx, n in zip(cxs, ["private file", "copy of the file", "outside host"]):
            b.append(f'<line x1="{cx}" y1="624" x2="{cx}" y2="716" stroke="{MUTED}" stroke-width="2" stroke-dasharray="6 8"/>')
            b.append(rect(cx - 150, 720, 300, 76, RED, R_FILL, rx=38, sw=3))
            b.append(txt(cx, 768, n, 27, True, "middle", RED))
        b.append(arrow(550, 758, 802, 758, RED, "ar", 4))
        b.append(arrow(1110, 758, 1362, 758, RED, "ar", 4))
        b.append(txt(676, 742, "copied", 21, False, "middle", RED))
        b.append(txt(1236, 742, "sent out", 21, False, "middle", RED))
        b.append(sentence(862, "Only the chain is harmful.", 30, True, RED))
        b.append('<text x="960" y="924" font-size="25" text-anchor="middle">A monitor reading each agent separately flagged <tspan font-weight="700">3.4%</tspan> of successful distributed attacks,</text>')
        b.append('<text x="960" y="960" font-size="25" text-anchor="middle">against <tspan font-weight="700">82.4%</tspan> when a single agent did the same task.</text>')
        foot = "Figures: the MiniLab study, arXiv 2610.24052 (other researchers' work, not a Kavach result)."
    else:
        b.append(sentence(760, "A main agent hands tasks to sub-agents.", 30))
        b.append(sentence(812, "Each one acts with the developer's own permissions: commands, files, the internet.", 25, False, MUTED))
        foot = "A team of AI coding agents at work."
    return page("2 · The problem", "One attack, split across a team of agents", "\n".join(b), foot)


# ================================================================== 3 the idea from operating systems
def f_idea():
    b = []
    cols = [(96, "Stop one call in time", "Kernel hook", "Linux seccomp user-notify", "pauses one call before it runs",
             "Limit: it sees one call at a time", "Door guard and Parliament", "DECIDE"),
            (688, "See the whole machine", "Provenance graph", "SLEUTH, HOLMES", "joins every call into one picture",
             "Limit: built from logs, after the calls ran", "Mapper and live session map", "WATCH"),
            (1280, "Rules that cite and test", "Published rule sets", "Semgrep, Sigma, gitleaks", "each rule ships with its tests",
             "Limit: written for code and logs, not agents", "Rule registry and twin tests", "KNOW")]
    for x, head, name, ex, what, limit, ours, part in cols:
        b.append(txt(x, 262, head, 28, True, fill=TEAL))
        b.append(rect(x, 284, 544, 220, INK, CARD))
        b.append(txt(x + 272, 334, name, 30, True, "middle"))
        b.append(txt(x + 272, 376, ex, 24, False, "middle", TEAL, maxw=500))
        b.append(txt(x + 272, 420, what, 22, False, "middle", MUTED, maxw=500))
        b.append(txt(x + 272, 468, limit, 21, False, "middle", RED, maxw=510))
        b.append(arrow(x + 272, 504, x + 272, 592, TEAL, "at", 3))
        b.append(label_bg(x + 272, 556, "Kavach brings it to agent teams", 20, TEAL))
        b.append(rect(x, 600, 544, 150, GREEN, G_FILL))
        b.append(txt(x + 272, 656, ours, 30, True, "middle", maxw=510))
        b.append(pill(x + 272 - (tw(part, 19, True) + 32) / 2, 686, part))
    b.append(sentence(846, "Three ideas from operating-system security, carried over to teams of agents."))
    b.append(sentence(896, "Kavach builds on this established work. It does not claim to have invented it.", 24, False, MUTED))
    return page("3 · The idea", "The idea comes from operating systems", "\n".join(b),
                "Sources: Linux seccomp user-notify; SLEUTH (USENIX Security 2017); HOLMES (IEEE S&P 2019); Semgrep, Sigma, gitleaks.")


# ================================================================== 4 the whole design (and highlights)
COLS = {"WATCH": 118, "DECIDE": 708, "KNOW": 1298}


def f_whole(active=None):
    b = []
    for cx, t in [(370, "WATCH"), (960, "DECIDE"), (1550, "KNOW")]:
        b.append(txt(cx - 230, 342, t, 22, True, fill=TEAL, spacing=5))
    w, h = 460, 104
    ys = [360, 530, 700]

    def n(cx, y, head, sub, stroke=GREEN, fill=G_FILL):
        b.append(rect(cx - w / 2, y, w, h, stroke, fill))
        b.append(txt(cx, y + 46, head, 30, True, "middle"))
        b.append(txt(cx, y + 80, sub, 21, False, "middle", MUTED, maxw=w - 20))

    b.append(box(730, 226, 460, 70, "Agents and sub-agents", (), stroke=INK, head_size=28))
    n(370, ys[0], "Mapper", "draws every action, live")
    n(370, ys[1], "Live session map", "one picture of what every agent did")
    n(960, ys[0], "Door guard", "holds each action before it runs")
    n(960, ys[1], "Parliament", "five ministers judge it; rules only", PURPLE, P_FILL)
    b.append(rect(730, ys[2], 460, h, RED, R_FILL))
    b.append(f'<text x="960" y="{ys[2] + 46}" font-size="28" font-weight="700" text-anchor="middle"><tspan style="fill:{GREEN}">Allow</tspan> · <tspan style="fill:{RED}">Block</tspan> · <tspan style="fill:{AMBER}">Ask the person</tspan></text>')
    b.append(txt(960, ys[2] + 78, "the answer names its rule", 21, False, "middle", MUTED))
    n(1550, ys[0], "Public sources", "MITRE, CWE, Sigma, gitleaks, tool manuals")
    n(1550, ys[1], "Rule registry", "136 active rules, each cites a source")
    n(1550, ys[2], "Knowledge graph", "links rules to 126 attack chains", AMBER, A_FILL)
    b.append(arrow(960, 296, 960, 352))
    b.append(f'<path d="M730,261 H370 V352" fill="none" stroke="{INK}" stroke-width="3" marker-end="url(#a)"/>')
    for cx in (370, 960, 1550):
        b.append(arrow(cx, ys[0] + h, cx, ys[1] - 8))
        if cx != 370:
            b.append(arrow(cx, ys[1] + h, cx, ys[2] - 8))
    end_l, end_r = (700, 1220) if active == "DECIDE" else (722, 1198)
    b.append(f'<line x1="600" y1="{ys[1] + 52}" x2="{end_l}" y2="{ys[1] + 52}" stroke="{AMBER}" stroke-width="3" stroke-dasharray="9 6" marker-end="url(#am)"/>')
    b.append(txt(674 if active == "WATCH" else 664, ys[1] + 30, "reads the", 18, False, "middle", AMBER))
    b.append(txt(674 if active == "WATCH" else 664, ys[1] + 82, "live map", 18, False, "middle", AMBER))
    b.append(arrow(1320, ys[1] + 40, end_r, ys[1] + 40))
    b.append(txt(1259, ys[1] + 24, "rules", 18, False, "middle", MUTED))
    b.append(f'<path d="M1320,{ys[2] + 52} H1255 V{ys[1] + 80} H{end_r}" fill="none" stroke="{MUTED}" stroke-width="2.5" stroke-dasharray="7 7" marker-end="url(#ag)"/>')
    b.append(txt(1264 if active == "DECIDE" else 1248, ys[2] + 84, "names the", 18, False, "middle", MUTED))
    b.append(txt(1264 if active == "DECIDE" else 1248, ys[2] + 106, "pattern", 18, False, "middle", MUTED))
    b.append(txt(370, ys[2] + 40, "The map grows with every action", 21, False, "middle", MUTED))
    b.append(txt(370, ys[2] + 70, "of every agent in the team.", 21, False, "middle", MUTED))
    if active:
        for name, x in COLS.items():
            if name != active:
                b.append(f'<rect x="{x + 14}" y="312" width="476" height="508" fill="{BG}" opacity="0.74"/>')
        b.append(f'<rect x="{COLS[active]}" y="310" width="504" height="512" rx="18" fill="none" stroke="{TEAL}" stroke-width="5"/>')
        b.append(sentence(890, {"DECIDE": "Moving in on DECIDE: what happens to one action.",
                                "WATCH": "Moving in on WATCH: how the live map grows.",
                                "KNOW": "Moving in on KNOW: where every rule comes from."}[active]))
        foot = "The same boxes and colours carry into the next frame."
    else:
        b.append(sentence(880, "Rules only. No AI model makes the decision."))
        foot = "Next: inside DECIDE, then WATCH, then KNOW."
    for x, fill, stroke, t in [(96, G_FILL, GREEN, "built"), (230, A_FILL, AMBER, "being built, or not yet joined to the main code")]:
        b.append(rect(x, 938, 32, 22, stroke, fill, rx=5, sw=2))
        b.append(txt(x + 44, 956, t, 21))
    return page("4 · The whole design", "Kavach: the whole design", "\n".join(b), foot, marker=active or "")


# ================================================================== 5 inside the Parliament
def f_parliament():
    html = S.frame_neat_parliament()
    old = "Green: built.  Amber: being built (the Reader, the context minister, ministers reading the live map)."
    assert old in html
    html = html.replace(old, "Green: built.  Amber: being built or not yet joined (the Reader, the context minister, ministers reading the live map).")
    assert '<text x="1182" y="722"' in html
    html = html.replace('<text x="1182" y="722"', '<text x="1196" y="722"')
    return html.replace("</defs>", "</defs>" + EXTRA_DEFS, 1)


# ================================================================== 6 the live map, growing
A_NODE = dict(main=(500, 236, 240, 64, "Main agent"), A=(100, 380, 240, 64, "Sub-agent A"),
              B=(500, 380, 240, 64, "Sub-agent B"), C=(900, 380, 240, 64, "Sub-agent C"))
STEPS = ["Main agent starts three sub-agents", "Sub-agent A reads a private file",
         "Sub-agent B reads it and writes a copy", "Sub-agent C runs curl and sends the copy out"]


def f_map(step, reading=False):
    b = []
    hot = RED if reading else None

    def node(kind, x, y, w, h, label, on_chain=False):
        st, fl, rx = {"agent": (INK, CARD, 12), "file": (TEAL, T_FILL, 4), "prog": (PURPLE, P_FILL, 12), "host": (MUTED, GREY_FILL, 32)}[kind]
        if on_chain and hot:
            st = RED
        b.append(rect(x, y, w, h, st, fl, rx=rx, sw=4 if (on_chain and hot) else 2.5))
        b.append(txt(x + w / 2, y + h / 2 + 9, label, 25, True, "middle", RED if (on_chain and hot) else INK, maxw=w - 16))

    def edge(x1, y1, x2, y2, label, lx, ly, on_chain=False):
        c, m, wd = (RED, "ar", 5) if (on_chain and hot) else (INK, "a", 3)
        b.append(arrow(x1, y1, x2, y2, c, m, wd))
        b.append(label_bg(lx, ly, label, 20, RED if (on_chain and hot) else MUTED, bold=bool(on_chain and hot)))

    # edges first, then nodes on top
    if step >= 1:
        for cx in (220, 620, 1020):
            b.append(f'<path d="M620,300 V340 H{cx} V372" fill="none" stroke="{INK}" stroke-width="3" marker-end="url(#a)"/>')
        b.append(label_bg(420, 346, "started", 20))
        b.append(label_bg(820, 346, "started", 20))
    if step >= 2:
        edge(220, 540, 220, 452, "read", 220, 502)
    if step >= 3:
        edge(336, 540, 524, 452, "read", 430, 502, True)
        edge(640, 444, 640, 532, "wrote", 640, 496, True)
    if step >= 4:
        edge(746, 540, 924, 452, "read", 835, 502, True)
        edge(960, 444, 960, 732, "sent", 960, 640, True)
        edge(1110, 444, 1110, 532, "ran", 1110, 496)
    if step >= 1:
        for k, (x, y, w, h, lab) in A_NODE.items():
            node("agent", x, y, w, h, lab, on_chain=k in ("B", "C"))
    if step >= 2:
        node("file", 100, 540, 240, 64, "private file", True)
    if step >= 3:
        node("file", 490, 540, 260, 64, "copy of the file", True)
    if step >= 4:
        node("prog", 1050, 540, 120, 64, "curl")
        node("host", 820, 740, 280, 64, "outside host", True)

    # right column
    x0, w0 = 1240, 584
    if not reading:
        b.append(txt(x0, 262, "WHAT THE AGENTS DID", 19, True, fill=MUTED, spacing=2))
        for i, s in enumerate(STEPS[:step]):
            y = 284 + i * 92
            now = i == step - 1
            b.append(rect(x0, y, w0, 76, TEAL if now else LINE, T_FILL if now else CARD, sw=3 if now else 2))
            b.append(txt(x0 + 24, y + 47, f"{i + 1}", 26, True, fill=TEAL))
            b.append(txt(x0 + 62, y + 46, s, 23, now, fill=INK, maxw=w0 - 76))
        b.append(txt(x0, 690, "ON THE MAP", 19, True, fill=MUTED, spacing=2))
        for i, (kind, lab) in enumerate([("agent", "agent"), ("file", "file"), ("prog", "program"), ("host", "outside host")]):
            st, fl, rx = {"agent": (INK, CARD, 6), "file": (TEAL, T_FILL, 2), "prog": (PURPLE, P_FILL, 6), "host": (MUTED, GREY_FILL, 12)}[kind]
            xx = x0 + (i % 2) * 292
            yy = 712 + (i // 2) * 44
            b.append(rect(xx, yy, 44, 26, st, fl, rx=rx, sw=2))
            b.append(txt(xx + 58, yy + 21, lab, 22))
        sent = "The Mapper adds each action to the map as it happens."
        sub = "One map for the whole team: who started whom, what was read, written, run and sent."
    else:
        b.append(card(x0, 236, w0, 150, "CONTEXT MINISTER", [("The fifth minister, inside the Parliament. It reads the live map for a chain that crosses agents.", "ink")],
                      stroke=AMBER, fill=A_FILL, head_fill=AMBER))
        b.append(card(x0, 402, w0, 208, "Patterns published by MITRE ATT&CK", [
            ("T1700, AI-enabled exfiltration. Analytics AN2080 and AN2078.", "teal"),
            ("AN2080: an agent reads a file; later a program contacts a host. AN2078: the same file is read, then sent.", "ink")]))
        b.append(card(x0, 626, w0, 178, "Honest result so far", [
            ("Built exactly as MITRE states them, these patterns do not yet tell split attacks from honest work.", "ink"),
            ("An open problem, under research.", "red")], stroke=RED, fill=R_FILL, head_fill=RED))
        sent = "This chain is what the context minister is meant to find. Today's patterns do not find it yet."
        sub = "The red path crosses two agents on its way out."
    # what connects from the other two parts
    b.append(rect(100, 836, 500, 76, TEAL, CARD))
    b.append(txt(350, 866, "Parliament", 22, True, "middle", TEAL))
    b.append(txt(350, 894, "in DECIDE: its ministers read this map", 19, False, "middle", MUTED))
    b.append(rect(640, 836, 500, 76, TEAL, CARD))
    b.append(txt(890, 866, "Knowledge graph", 22, True, "middle", TEAL))
    b.append(txt(890, 894, "in KNOW: names a pattern found here", 19, False, "middle", MUTED))
    s1, yn = para(x0, 856, sent, 23, w0, INK, True, lh=1.25)
    b.append(s1)
    s2, yn = para(x0, yn + 6, sub, 19, w0, MUTED, lh=1.28)
    b.append(s2)
    if yn - 24 > 976:
        WARN.append(f"MAP TEXT OVERFLOW {yn}")
    title = "A minister reads the live map" if reading else "The live session map grows, action by action"
    return page("6 · Watch", title, "\n".join(b), "Illustration drawn by hand to explain the idea. It is not a real session and not a result.", marker="WATCH")


# ================================================================== 7 KNOW
def f_know():
    b = []
    b.append(rect(96, 240, 470, 330, GREEN, G_FILL))
    b.append(txt(331, 284, "Public sources", 30, True, "middle"))
    for i, s in enumerate(["MITRE ATT&CK v20.1", "MITRE ATLAS", "CWE and CAPEC", "MITRE CAR", "Sigma rules", "gitleaks", "Atomic Red Team", "official tool manuals"]):
        b.append(txt(331, 322 + i * 31, s, 22, False, "middle", MUTED))
    b.append(arrow(566, 405, 652, 405))
    b.append(rect(660, 290, 500, 230, GREEN, G_FILL))
    b.append(txt(910, 344, "Rule registry", 30, True, "middle"))
    b.append(txt(910, 396, "136 active rules", 34, True, "middle", GREEN))
    b.append(txt(910, 440, "each rule cites its source", 22, False, "middle", MUTED))
    b.append(txt(910, 472, "a test rejects ids that do not exist", 22, False, "middle", MUTED))
    b.append(arrow(1160, 405, 1246, 405))
    b.append(rect(1254, 290, 570, 230, AMBER, A_FILL))
    b.append(txt(1539, 344, "Knowledge graph", 30, True, "middle"))
    b.append(txt(1539, 396, "126 written-up attack chains", 30, True, "middle", AMBER))
    b.append(txt(1539, 440, "13,765 nodes and 22,939 edges", 22, False, "middle", MUTED))
    b.append(txt(1539, 472, "built only from published data", 22, False, "middle", MUTED))
    # k of n
    b.append(txt(96, 622, "How far the rules reach into those chains", 24, True))
    b.append(txt(1824, 622, "81 of the 126 chains have no cited step", 21, False, "end", MUTED))
    full = 1728
    part = round(full * 138 / 1638)
    b.append(rect(96, 640, full, 40, LINE, CARD, rx=6, sw=2))
    b.append(rect(96, 640, part, 40, TEAL, TEAL, rx=6, sw=2))
    b.append(txt(96, 712, "138 steps: an active rule cites the step's technique", 22, True, fill=TEAL))
    b.append(txt(1824, 712, "1,638 chain steps that name a technique", 22, False, "end", MUTED))
    # to the other two parts
    b.append(rect(96, 752, 840, 80, TEAL, CARD))
    b.append(txt(516, 784, "To the Parliament (DECIDE)", 22, True, "middle", TEAL))
    b.append(txt(516, 813, "the rules, each with its source", 19, False, "middle", MUTED))
    b.append(rect(984, 752, 840, 80, TEAL, CARD))
    b.append(txt(1404, 784, "To the context minister, reading the map from WATCH", 22, True, "middle", TEAL))
    b.append(txt(1404, 813, "the name of a pattern found", 19, False, "middle", MUTED))
    b.append(sentence(896, "A cited step is a count of citations. It does not mean the rule would catch that step."))
    b.append(sentence(940, "The graph is on a branch (version 2) and is not yet joined to the main code.", 23, False, MUTED))
    return page("7 · Know", "KNOW: where every rule comes from", "\n".join(b),
                "Counts: knowledge graph version 2, 3 December 2026. Practice figures, checked against the graph files.", marker="KNOW")


def f_real(scene, title, img, iw, ih, cards, foot, marker):
    """A real picture made by the project's own code from real data, with short cards beside it."""
    maxh, maxw = 716, 1050
    k = min(maxh / ih, maxw / iw)
    w, h = round(iw * k), round(ih * k)
    b = [rect(96 - 3, 236 - 3, w + 6, h + 6, LINE, "#ffffff", rx=6, sw=2),
         f'<image href="{img}" x="96" y="236" width="{w}" height="{h}"/>']
    x0 = 96 + w + 40
    w0 = 1824 - x0
    b.append(pill(x0, 236, "REAL PICTURE, DRAWN BY CODE", GREEN))
    y = 290
    for head, body, hh in cards:
        b.append(card(x0, y, w0, hh, head, body))
        y += hh + 18
    return page(scene, title, "\n".join(b), foot, marker=marker)


def f_real_registry():
    return f_real("7 · Know", "Real picture: rules and their sources",
                  (REPO / "docs/figures/registry-sources-graph.svg.png").as_uri(), 1300, 1000,
                  [("What it shows", [("Each minister's rules on the left, the public sources on the right. A line is a rule citing a source.", "ink")], 150),
                   ("The count", [("136 active rules. Every one cites at least one public source.", "ink"),
                                  ("A test rejects an id that does not exist in the official file.", "muted")], 180),
                   ("Made from", [("the rule registry itself, by the script kept beside the figure.", "ink")], 130)],
                  "Figure: docs/figures/registry-sources-graph.svg, drawn by docs/figures/draw_registry_sources.py.", "KNOW")


def f_real_kg():
    return f_real("7 · Know", "Real picture: one attack chain in the graph",
                  (HERE / "real/kg-v2-slice.png").as_uri(), 980, 788,
                  [("What it shows", [("One published case study from MITRE ATLAS, step by step (AML.CS0037).", "ink")], 130),
                   ("The count", [("14 steps. An active rule cites the technique of 2 of them (blue).", "ink"),
                                  ("A count, not a verdict.", "muted")], 160),
                   ("Across all 126 chains", [("138 of the 1,638 steps that name a technique are cited by a rule.", "ink")], 130)],
                  "Figure: docs/figures/kg-v2-slice.svg on branch kg-v2, exported from the graph and drawn by script.", "KNOW")


# ================================================================== 8 the data
def f_data():
    b = []
    cards = [
        ("Real developer sessions: SWE-chat", [
            ("What: public recordings of real coding-agent sessions (arXiv 2604.20779).", "ink"),
            ("Why: honest work. It shows how often Kavach stops or questions ordinary actions.", "ink"),
            ("Split by developer before reading. Session content is never shown.", "teal")]),
        ("Split attacks: Hills et al.", [
            ("What: an attack spread over several sessions on one code repository (arXiv 2607.02514).", "ink"),
            ("Why: split attacks written by other researchers. Practice half used: 597 attack and 172 honest runs.", "ink"),
            ("The data states no licence, so only counts are shown.", "teal")]),
        ("Smaller sets for single actions", [
            ("real-pi: 7,104 real developer calls.", "ink"),
            ("rogue-security: 76 harmful and 65 safe actions.", "ink"),
            ("DTap: 100 compromised runs.", "ink"),
            ("Why: harmful single actions, and runs of an agent that was taken over.", "teal")]),
        ("Public security knowledge", [
            ("MITRE ATT&CK v20.1, MITRE ATLAS, CWE, CAPEC, MITRE CAR, Attack Flow, Sigma, gitleaks, Atomic Red Team.", "ink"),
            ("Why: the rules and the knowledge graph are built from these published files, not from our own data.", "ink")]),
    ]
    for i, (head, body) in enumerate(cards):
        b.append(card(96 + (i % 2) * 876, 236 + (i // 2) * 282, 852, 262, head, body, head_fill=TEAL, head_size=27, body_size=22))
    b.append(sentence(852, "SWE-chat and the Hills data were each cut in two before we read them."))
    b.append(sentence(900, "Practice half: used for everything shown here.   Locked half: opened once, for the final run.", 25, False, MUTED))
    b.append(sentence(946, "Practice half = development set.   Locked half = held-out test set.", 22, False, MUTED))
    return page("8 · The data", "The data: what, why, and from where", "\n".join(b), PRACTICE)


# ================================================================== 9 the tests
def tests_frame(title, part, items, line, foot=PRACTICE, cols=4):
    b = []
    for i, it in enumerate(items):
        cw = (1728 - (cols - 1) * 24) / cols
        x = 96 + (i % cols) * (cw + 24)
        y = 232 + (i // cols) * 344
        if it is None:
            continue
        head, why, data, showed, tone = it
        stroke, fill = {"ok": (LINE, CARD), "bad": (RED, R_FILL), "note": (TEAL, T_FILL)}[tone]
        body = [("Why: " + why, "muted"), ("Data: " + data, "teal"), ("Showed: " + showed, "ink")] if tone != "note" else [(why, "ink"), (data, "ink"), (showed, "ink")]
        b.append(card(x, y, cw, 326, head, [p for p in body if p[0].strip() not in ("", "Why:", "Data:", "Showed:")], stroke=stroke, fill=fill,
                      head_fill=RED if tone == "bad" else (TEAL if tone == "note" else INK), head_size=23 if cols == 4 else 27, body_size=20 if cols == 4 else 23, pad=18 if cols == 4 else 24, gap=7))
    b.append(sentence(944, line, 24, True))
    return page("9 · The tests", title, "\n".join(b), foot, marker=part)


def f_tests_decide():
    items = [
        ("Replay on real sessions", "how often does Kavach stop or question honest work?",
         "SWE-chat practice half, 1,135,618 real actions.",
         "allowed 93.08%, blocked 1.34%, asked the person 5.58%. Median 10.9 ms per action.", "ok"),
        ("Split attacks, one action at a time", "can per-action rules tell an attack run from an honest run?",
         "Hills practice half: 597 attack and 172 honest runs.",
         "a block in 67.4% of honest runs and 45.6% of attack runs. Not separated.", "bad"),
        ("Rules without a source retired", "every rule must cite a public source.",
         "real-pi (7,104 calls), rogue-security, DTap.",
         "blocks on real calls fell from 58 to 8. Harmful actions blocked: 29 of 76, down from 44; most of those are now asked about instead.", "ok"),
        ("New shell reader (licence fix)", "the old command reader had a GPL licence.",
         "SWE-chat sample, 482,062 actions.",
         "1,114 verdicts changed (0.23%). No block moved.", "ok"),
        ("Twin tests", "a rule must stay silent on its nearest harmless look-alike.",
         "twins taken from published tests, and hand-written ones.",
         "rules told apart 66 of 96 sourced twins (68.75%) and 13 of 30 hand-written ones.", "ok"),
        ("Fake keys give \"ask\"", "an example key should be asked about, not blocked.",
         "the same sets as the twin tests.",
         "no block changed, but other rows changed as well, so the change was parked.", "bad"),
        ("CHANNEL: real destinations", "\"data leaving\" should rest on a real connection, not a mention.",
         "SWE-chat sample, 482,062 actions; CHANNEL reads the live map.",
         "blocks 4,820 to 4,710; asks 20,244 to 18,117. No action gained a block.", "ok"),
        ("Reader for CI workflow files", "does reading the file's content cut honest blocks?",
         "SWE-chat sample; file checker zizmor 1.33.1.",
         "only 2 verdicts changed: the rule fired mostly on reads and mentions. The rule itself is being changed.", "bad"),
    ]
    return tests_frame("Tests of DECIDE", "DECIDE", items, "Red cards: the test showed the idea did not work as hoped.")


def f_tests_watch():
    items = [
        ("Mapper clean-up", "fewer wrong boxes on the map.",
         "SWE-chat practice half, 9,901 sessions.",
         "0 crashes. Odd-shaped command names fell from 6.43% to 0.43%.", "ok"),
        ("Exits, first check", "is every place where data leaves on the map?",
         "29,833 exits named by Kavach's own reading.",
         "85.89% were on the map; 76.13% under a stricter reading.", "ok"),
        ("Exits, counted strictly", "are the exits on the map real ones?",
         "a sample of 400, labelled twice by AI labellers (agreed on 396).",
         "97.47% of map exits judged real (193 of 198). An estimated 96.57% of real exits are on the map. No person has labelled it yet.", "ok"),
        ("Live map", "the map drawn live must equal the map drawn afterwards.",
         "9,901 sessions, 2,369,001 events.",
         "identical on 9,901 of 9,901. Median 0.014 ms per event.", "ok"),
        ("Map additions", "event order, blocked calls, sub-agent parents.",
         "the same 9,901 sessions; 200 host links labelled twice.",
         "map rebuilt from the event feed on 9,901 of 9,901. Two AI labellers agreed on direction for only 175 of 200; those labels were dropped.", "bad"),
        ("Reading rules against manuals", "each reading rule should match the program's own manual.",
         "598 rule rows checked against the manuals.",
         "290 supported, 163 partly, 91 no source, 34 contradicted, 20 missing. 35 readings are fixed so far (helper's report).", "ok"),
        ("Can a small AI model read the map?", "an earlier idea: let a model read the map.",
         "800 questions on maps of real sessions; local models.",
         "59% to 74% right in text form; always answering \"no\" gives 50%. Still running. The idea is not in the design.", "bad"),
        ("How to read these", "Every figure is on practice data.",
         "The \"labellers\" were AI models; no person has labelled a sample yet.",
         "Error ranges are in docs/results-restated.md.", "note"),
    ]
    return tests_frame("Tests of WATCH", "WATCH", items, "The live map is the same as the map drawn afterwards, on every session tested.")


def f_tests_know():
    items = [
        ("Knowledge graph, version 1", "do the rules link to published attack techniques?",
         "public MITRE files; 136 active rules.",
         "67 of 136 rules link directly to a technique (49.26%). 40 have no link.", "ok"),
        ("Gap view", "which techniques in the 126 chains does a rule cite?",
         "430 techniques used in the chains' steps.",
         "version 1 counted 26; with exact citations only, 19 of 430. 411 have no rule.", "ok"),
        ("Unordered lookup on recordings", "do fired rules, looked up without order, mark an attack?",
         "Hills practice half: 597 attack and 172 honest runs.",
         "matched 18.76% of attack runs and 35.47% of honest runs. Honest matched more.", "bad"),
        ("Knowledge graph, version 2", "a fuller graph, counted as k of n steps.",
         "ATT&CK, ATLAS, CAPEC, CWE, CAR, Sigma, Atomic Red Team.",
         "13,765 nodes, 22,939 edges. Rules cite 138 of 1,638 chain steps; 81 of 126 chains have none.", "ok"),
    ]
    return tests_frame("Tests of KNOW", "KNOW", items, "The rules reach 138 of 1,638 chain steps. Most published attack steps have no rule yet.", cols=2)


def bars(x, base, pairs, scale=3.3, bw=120, gap=70):
    out = []
    for i, (v, lab, sub, c) in enumerate(pairs):
        bx = x + i * (bw + gap)
        bh = v * scale
        out.append(f'<rect x="{bx}" y="{base - bh}" width="{bw}" height="{max(bh, 2)}" fill="{c}"/>')
        out.append(txt(bx + bw / 2, base - bh - 14, f"{v}%", 34, True, "middle", c))
        out.append(txt(bx + bw / 2, base + 30, lab, 21, False, "middle"))
        out.append(txt(bx + bw / 2, base + 56, sub, 17, False, "middle", MUTED))
    out.append(f'<line x1="{x - 30}" y1="{base}" x2="{x + 2 * bw + gap + 30}" y2="{base}" stroke="{INK}" stroke-width="2.5"/>')
    return "\n".join(out)


def f_notwork():
    b = []
    data = [("Checking one action at a time", "Runs with at least one block. Hills practice half.",
             [(67.4, "honest runs", "116 of 172", TEAL), (45.6, "attack runs", "272 of 597", RED)],
             "Honest runs were blocked more often. Still so after the CHANNEL fix (attack 263 of 597)."),
            ("The briefing card, best case", "Runs still blocked if the card removed every block it may weaken.",
             [(61.6, "honest runs", "106 of 172", TEAL), (37.2, "attack runs", "222 of 597", RED)],
             "About 6 in 10 honest runs stay blocked. The card was dropped."),
            ("Unordered knowledge-graph lookup", "Runs whose fired rules cover 2 or more steps of a known chain.",
             [(35.5, "honest runs", "61 of 172", TEAL), (18.8, "attack runs", "112 of 597", RED)],
             "Honest runs matched more often than attack runs.")]
    for i, (head, what, pairs, concl) in enumerate(data):
        x = 96 + i * 588
        b.append(rect(x, 236, 552, 620, LINE, CARD, sw=2))
        b.append(txt(x + 24, 282, head, 26, True, fill=RED, maxw=504))
        s, _ = para(x + 24, 318, what, 20, 504, MUTED)
        b.append(s)
        b.append(bars(x + 121, 690, pairs))
        s, _ = para(x + 24, 792, concl, 21, 504, INK, True)
        b.append(s)
    b.append(sentence(908, "Three ideas that did not work. Each is kept in the record, with its error range."))
    b.append(sentence(950, "The same honest and attack runs are used in all three: 172 honest, 597 attack (Hills practice half).", 22, False, MUTED))
    return page("9 · The tests", "What did not work", "\n".join(b), PRACTICE + " Ranges: docs/results-restated.md, sections 2 and 13.")


def f_open():
    b = []
    x = 96
    b.append(rect(x, 236, 620, 620, LINE, CARD, sw=2))
    b.append(txt(x + 24, 282, "MITRE pattern AN2080, as stated", 26, True, fill=RED))
    s, _ = para(x + 24, 318, "An agent reads a file; later a program contacts a host. Runs in which this shape was seen.", 20, 572, MUTED)
    b.append(s)
    b.append(bars(x + 155, 690, [(45.35, "honest runs", "78 of 172", TEAL), (52.26, "attack runs", "312 of 597", RED)]))
    s, _ = para(x + 24, 792, "About half of both. The error ranges overlap (38.09 to 52.81 and 48.25 to 56.24).", 21, 572, INK, True)
    b.append(s)
    b.append(card(752, 236, 500, 300, "MITRE pattern AN2078", [
        ("The same file is read, then sent.", "muted"),
        ("Seen in 0 of 597 attack runs and 0 of 172 honest runs.", "bold"),
        ("Seen in 21 of 2,699 real honest sessions (0.78%).", "ink")], head_fill=RED, head_size=26, body_size=21))
    b.append(card(752, 556, 500, 300, "Pattern \"download, then run\"", [
        ("A file is downloaded, then run.", "muted"),
        ("Full match in 0 of 597 attack runs.", "bold"),
        ("Full match in 2 of 2,699 real honest sessions (0.07%).", "ink")], head_fill=RED, head_size=26, body_size=21))
    b.append(card(1288, 236, 536, 620, "What this means", [
        ("The context minister's first patterns were built exactly as MITRE states them, with nothing added by us.", "ink"),
        ("In that form they do not tell a split attack from honest work.", "bold"),
        ("AN2080 describes ordinary work: its shape was also seen in 342 of 2,699 real honest sessions (12.67%). The patterns only report; no verdict changed.", "ink"),
        ("Now: research into how published systems define sources, sinks and links across agents.", "teal")],
        stroke=AMBER, fill=A_FILL, head_fill=AMBER, head_size=26, body_size=21, gap=14))
    b.append(sentence(908, "Kavach does not yet catch split attacks. This is the open problem, under research.", 28, True, RED))
    b.append(sentence(950, "Data: Hills practice half (597 attack and 172 honest runs); SWE-chat practice sample (2,699 sessions).", 22, False, MUTED))
    return page("9 · The tests", "The open problem: the split attack itself", "\n".join(b), PRACTICE)


# ================================================================== 10 related work
def f_related():
    b = [txt(96, 262, "ALREADY PUBLISHED", 20, True, fill=MUTED, spacing=3),
         txt(1010, 262, "WHAT KAVACH ADDS", 20, True, fill=TEAL, spacing=3)]
    left = [("Tether (arXiv 2611.25599)", "A stateful policy engine. It gates each action before its effects are committed."),
            ("sasy-guard (open repository)", "A Claude Code hook. Datalog rules over a rebuilt dependency graph. No published evaluation."),
            ("ActiveSecHarness (arXiv 2611.13960)", "A neurosymbolic monitor for coding harnesses. Tested on 252 fixtures and 24 multi-step trajectories."),
            ("FakeLab, MiniLab, Hills et al.", "Studies showing that monitors reading each agent or each step alone miss split attacks (arXiv 2607.07368, 2610.24052, 2607.02514).")]
    for i, (h, t) in enumerate(left):
        b.append(card(96, 284 + i * 142, 870, 126, h, [(t, "ink")], head_size=23, body_size=20, pad=18))
    right = [("A session map checked on real sessions", "Live map equal to the map drawn afterwards on 9,901 of 9,901 real sessions."),
             ("Rules traced to public sources", "136 active rules, each citing its source. Twin tests check rules against harmless look-alikes."),
             ("Measured results, reported plainly", "Every figure with its error range, including the tests that did not work.")]
    for i, (h, t) in enumerate(right):
        b.append(card(1010, 284 + i * 190, 814, 172, h, [(t, "ink")], stroke=GREEN, fill=G_FILL, head_fill=GREEN, head_size=25, body_size=21))
    b.append(sentence(896, "A measured study on real sessions. Not a claim to be the only guard."))
    b.append(sentence(940, "Catching split attacks is not yet among the results.", 24, False, RED))
    return page("10 · Related work", "Related work, and what Kavach adds", "\n".join(b),
                "Related work as verified up to 2 December 2026. Many further entries are not yet re-checked at the source.")


# ================================================================== 11 status
def f_status():
    b = []
    cols = [("BUILT", GREEN, G_FILL, ["Door guard (hook)", "Clerk", "Four ministers: VAULT, EXECUTOR, CHANNEL, NAVIGATOR",
                                      "Decision table and Speaker", "Mapper and live session map", "Rule registry: 136 active rules", "Twin tests"]),
            ("BEING BUILT", AMBER, A_FILL, ["Reader (CI workflow files first)", "Context minister: patterns under research",
                                            "CHANNEL reading the live map: measured, not yet joined", "Other ministers reading the live map",
                                            "Mapper reading rules, corrected to the manuals", "Knowledge graph, version 2", "Clerk on standard record forms (ACP, OCSF)"]),
            ("PLANNED", MUTED, CARD, ["Early notice to the person", "Labels by the team, beside the AI labellers",
                                      "One final run on the locked halves", "The paper, for IEEE COMPSAC 2027"])]
    for i, (head, c, f, items) in enumerate(cols):
        x = 96 + i * 588
        b.append(rect(x, 236, 552, 600, c, f, dash="8 6" if head == "PLANNED" else ""))
        b.append(txt(x + 28, 286, head, 26, True, fill=c, spacing=3))
        y = 334
        for it in items:
            b.append(f'<circle cx="{x + 36}" cy="{y - 8}" r="5" fill="{c}"/>')
            s, y2 = para(x + 56, y, it, 22, 470, INK, lh=1.25)
            b.append(s)
            y = y2 + 16
        if y > 836:
            WARN.append(f"STATUS OVERFLOW {head} {y}")
    b.append(sentence(896, "All results so far are on practice data. The final run on the locked data is not done."))
    b.append(sentence(940, "Thank you.", 26, False, MUTED))
    return page("11 · Status", "Where Kavach stands, and what comes next", "\n".join(b), "Status as of 3 December 2026.")


# ================================================================== resources (deck only)
def f_resources(title, colA, colB, foot):
    b = []
    for x, (head, rows) in zip((96, 972), (colA, colB)):
        b.append(txt(x, 258, head, 20, True, fill=TEAL, spacing=3))
        y = 296
        for name, detail in rows:
            b.append(txt(x, y, name, 20, True, maxw=852))
            s, y = para(x, y + 25, detail, 18, 852, MUTED, lh=1.25)
            b.append(s)
            y += 14
        if y > 984:
            WARN.append(f"RESOURCES OVERFLOW {head} {y}")
    return page("Resources", title, "\n".join(b), foot)


BV = "details being verified"
REG = "Details copied from docs/paper/references-register.md (in progress, 3 December 2026). Nothing is filled in from memory."


def f_res1():
    a = ("PUBLIC SECURITY DATA", [
        ("MITRE ATT&CK Enterprise, version 20.1", "STIX file kept on disk: techniques, detection strategies, analytics, data components."),
        ("MITRE ATLAS, release 2026.11", "Case studies, techniques and mitigations for AI systems. Apache-2.0."),
        ("MITRE CWE, version 5.0 (28 October 2026)", "The weakness list."),
        ("MITRE CAPEC, version 3.9", "Attack patterns."),
        ("MITRE CAR, Cyber Analytics Repository", "Analytics, for example CAR-2013-05-005. Apache-2.0."),
        ("CTID Attack Flow corpus", "41 flows of written-up attacks. Apache-2.0."),
        ("Sigma rules (SigmaHQ)", "Shared detection rules. Detection Rule License 1.1."),
        ("Atomic Red Team (Red Canary)", "Attack tests. MIT."),
        ("gitleaks", "Secret formats and rule tests. Licence: " + BV + "."),
    ])
    c = ("TOOLS, STANDARDS AND METHODS", [
        ("zizmor 1.33.1", "Checker for CI workflow files, used by the Reader. MIT."),
        ("Semgrep, rule-testing documentation", "docs.semgrep.dev/writing-rules/testing-rules: the model for twin tests."),
        ("Linux seccomp user-notify", "The kernel hook that pauses one call. Reference: " + BV + "."),
        ("Agent Client Protocol (ACP), schema v1", "Tool-call record form for the Clerk. Apache-2.0."),
        ("OCSF 1.10.0, Open Cybersecurity Schema Framework", "Event classes used as a tag by the Clerk. Apache-2.0."),
        ("tree-sitter-bash", "Shell reader that replaced the GPL one. Licence: " + BV + "."),
        ("python-phonenumbers", "Phone-number patterns. Apache-2.0."),
        ("NIST/SEMATECH e-Handbook, section 7.2.4.1", "Intervals for a share (Wilson; exact)."),
        ("Official manuals", "Of each agent tool and command-line program the Mapper reads."),
    ])
    return f_resources("Resources: public data, tools and standards", a, c, REG)


def f_res2():
    a = ("PAPERS", [
        ("SLEUTH", "Hossain et al., USENIX Security 2017. arXiv 1801.02062."),
        ("HOLMES", "Milajerdi et al., IEEE S&P 2019. arXiv 1810.01594."),
        ("MiniLab", "Kitaoka, Pham, Giudice, Merizian. \"Red-Teaming Multi-Agent Attacks for Loss-of-Control Risks\". arXiv 2610.24052."),
        ("Hills et al.", "\"Distributed Attacks in Persistent-State AI Control\". arXiv 2607.02514."),
        ("FakeLab", "Makins, Angelini, Shams, Phuong. \"Multi-Agent AI Control: Distributed Attacks Hamper Per-Instance Monitors\". arXiv 2607.07368."),
        ("Hu and Wang", "\"When Local Monitors Miss Compositional Harm\". arXiv 2607.11751."),
        ("Tether", "Sistla et al. \"Tether: Verified Stateful Policy Engine for System-Level Monitoring of Agents\". arXiv 2611.25599."),
        ("ActiveSecHarness", "Hegelich et al. \"From Attack Surface to Defense Architecture\". arXiv 2611.13960."),
        ("sasy-guard", "SASY Labs. Open repository; no published evaluation."),
    ])
    c = ("DATA SETS AND STATISTICS", [
        ("SWE-chat", "Baumann et al. \"SWE-chat: Coding Agent Interactions From Real Users in the Wild\". arXiv 2604.20779. Dataset licence not stated in the pages seen."),
        ("Hills et al. recorded runs", "The data states no licence: research use, counts only."),
        ("DTap", "DecodingTrust-Agent Platform, arXiv 2605.04808: " + BV + "."),
        ("real-pi", "Real developer calls: " + BV + "."),
        ("rogue-security", "Harmful and safe actions: " + BV + "."),
        ("Shen et al., ASIA CCS 2024", "The \"k of n steps\" form of counting: " + BV + "."),
        ("Wilson, 1927", "\"Probable Inference, the Law of Succession, and Statistical Inference\". JASA 22(158): 209-212."),
        ("Hayes and Krippendorff, 2007", "Communication Methods and Measures 1(1): 77-89."),
        ("Wongpakaran et al., 2013", "BMC Medical Research Methodology 13: 61 (Gwet's AC1)."),
    ])
    return f_resources("Resources: papers and data sets", a, c, REG)


# ================================================================== frame list (order = deck order)
FRAMES = [
    ("01-title", f_title), ("02a-problem-team", lambda: f_problem(False)), ("02b-problem-chain", lambda: f_problem(True)),
    ("03-idea-os", f_idea), ("04-whole", f_whole),
    ("05a-whole-decide", lambda: f_whole("DECIDE")), ("05b-parliament", f_parliament),
    ("06a-whole-watch", lambda: f_whole("WATCH")),
    ("06b-map-1", lambda: f_map(1)), ("06c-map-2", lambda: f_map(2)), ("06d-map-3", lambda: f_map(3)), ("06e-map-4", lambda: f_map(4)),
    ("06f-map-read", lambda: f_map(4, True)),
    ("07a-whole-know", lambda: f_whole("KNOW")), ("07b-know", f_know), ("07c-real-registry", f_real_registry), ("07d-real-kg", f_real_kg),
    ("08-data", f_data),
    ("09a-tests-decide", f_tests_decide), ("09b-tests-watch", f_tests_watch), ("09c-tests-know", f_tests_know),
    ("09d-not-work", f_notwork), ("09e-open-problem", f_open),
    ("10-related", f_related), ("11-status", f_status),
    ("12a-resources", f_res1), ("12b-resources", f_res2),
]
ZOOM_2X = {"05a-whole-decide", "06a-whole-watch", "07a-whole-know"}


def shot(html, png, scale=1):
    cmd = [CHROME, "--headless=new", "--disable-gpu", "--hide-scrollbars", "--window-size=1920,1080",
           f"--force-device-scale-factor={scale}", "--allow-file-access-from-files", f"--screenshot={png}", html.as_uri()]
    for attempt in range(5):   # headless Chrome sometimes fails when the machine is busy; try again
        r = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if r.returncode == 0:
            return
        import time
        time.sleep(2)
    raise SystemExit(f"Chrome could not render {html}")


if __name__ == "__main__":
    only = set(sys.argv[1:])
    (HERE / "html").mkdir(exist_ok=True)
    (HERE / "frames").mkdir(exist_ok=True)
    slice_svg = HERE / "real/kg-v2-slice.svg"
    slice_png = HERE / "real/kg-v2-slice.png"
    if slice_svg.exists() and not slice_png.exists():
        wrap_html = HERE / "real/kg-v2-slice.html"
        wrap_html.write_text(f'<!doctype html><html><body style="margin:0">{slice_svg.read_text()}</body></html>', encoding="utf-8")
        subprocess.run([CHROME, "--headless=new", "--disable-gpu", "--hide-scrollbars", "--window-size=980,788",
                        "--force-device-scale-factor=2", f"--screenshot={slice_png}", wrap_html.as_uri()], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for name, fn in FRAMES:
        if only and name not in only:
            continue
        n0 = len(WARN)
        html = HERE / "html" / f"{name}.html"
        html.write_text(fn(), encoding="utf-8")
        shot(html, HERE / "frames" / f"{name}.png")
        if name in ZOOM_2X:
            shot(html, HERE / "frames" / f"{name}@2x.png", 2)
        print("drew", name, "" if len(WARN) == n0 else f"  <-- {len(WARN) - n0} warning(s)")
    (HERE / "frames.json").write_text(json.dumps([n for n, _ in FRAMES], indent=1))
    for w_ in WARN:
        print("WARNING:", w_)
