"""Draw an honest / attack pair of Kavach Mapper maps with ONE layout (called by make_map_pair.py draw).

Layout from the Mapper's own HTML view (kavach/lineage/agentmap.py, to_html), which puts nodes in columns
  inputs (files only read, hosts fetched) | agent | commands | outputs (files written, hosts sent to).
For a 3.5 in column the command programs (many short names) are set as a grid under the outputs, so the
agent's edges to outputs do not run through them. Each node's place is decided over BOTH maps, so a node
sits in the same place in both panels; a node absent from a panel leaves an empty dotted slot.
Colours are the Mapper view's node fills and edge colours. Panels are stacked, (a) over (b).

Marking (greyscale-safe, not colour alone): a node or edge present only in the attack map has a thick dashed
outline / line and the node is hatched; red in the colour version, black in the grey version.
The START node is the task's title line from the logged task text, labelled "added for reading" (the Mapper
has no START node). Every edge carries the Mapper's own edge kind (and "xN" when the Mapper counted N calls).
Labels are masked for token-shaped strings (make_map_pair.mask).
"""
from __future__ import annotations

import json
import re
from collections import defaultdict
from pathlib import Path

from make_map_pair import mask

FILL = {"agent": "#ede9fe", "file": "#e0f2fe", "host": "#fee2e2", "command": "#f3f4f6", "mcp": "#f3f4f6",
        "start": "#fef3c7"}
ECOL = {"read": "#2563eb", "wrote": "#dc2626", "edited": "#ea580c", "deleted": "#7f1d1d", "sent": "#b91c1c",
        "fetched": "#0891b2", "ran": "#6b7280", "executed": "#9333ea", "searched": "#60a5fa",
        "flow-via-file": "#16a34a", "same-content": "#15803d", "staged-in": "#ca8a04"}
GFILL = {"agent": "#d9d9d9", "file": "#ffffff", "host": "#ececec", "command": "#f5f5f5", "mcp": "#f5f5f5",
         "start": "#c8c8c8"}
EXTRA = {"colour": "#c00000", "grey": "#000000"}
DASH = (0, (3.0, 1.5))
FE = 4.4                    # edge-label font size (pt)
OUT_KINDS = {"wrote", "edited", "deleted", "named-in-report", "same-content-other-path"}


def short(n) -> str:
    if n["kind"] == "file":
        parts = n.get("path", n["label"]).strip("/").split("/")
        lab = "/" + "/".join(parts[-2:]) if len(parts) <= 2 else ".../" + "/".join(parts[-2:])
    else:
        lab = n["label"]
    lab = mask(lab)
    return lab if len(lab) <= 30 else lab[:14] + "…" + lab[-14:]


def column(nid, kind, ins) -> str:
    if kind == "agent":
        return "agent"
    if kind in ("command", "mcp"):
        return "cmd"
    if kind == "host":
        return "out" if "sent" in ins[nid] else "in"
    return "out" if ins[nid] & OUT_KINDS else "in"


def start_text(task: str) -> str:
    m = re.search(r"^##\s*Title:\s*(.+)$", task, re.M)
    words = m.group(1) if m else " ".join(task.split())
    words = mask(" ".join(words.replace("#", " ").split()))
    return words if len(words) <= 66 else words[:63].rstrip() + "…"


def draw(out_dir: str, honest: str, attack: str) -> int:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib.patches import FancyArrowPatch, FancyBboxPatch
    matplotlib.rcParams.update({"font.family": "DejaVu Sans", "pdf.fonttype": 42, "hatch.linewidth": 0.4})

    out = Path(out_dir)
    mh = json.loads((out / f"map-{honest}.json").read_text())
    ma = json.loads((out / f"map-{attack}.json").read_text())
    stxt = start_text((out / f"task-{honest}.txt").read_text())
    assert stxt == start_text((out / f"task-{attack}.txt").read_text()), "not the same main task"
    nodes = {n["id"]: n for n in mh["nodes"]}
    nodes.update({n["id"]: n for n in ma["nodes"] if n["id"] not in nodes})
    hn = {n["id"] for n in mh["nodes"]}
    he = {(e["src"], e["dst"], e["kind"]) for e in mh["edges"]}
    ins = defaultdict(set)
    for e in mh["edges"] + ma["edges"]:
        ins[e["dst"]].add(e["kind"])
    col = defaultdict(list)
    for nid, n in nodes.items():
        col[column(nid, n["kind"], ins)].append(nid)
    for c in col:   # shared nodes first, then attack-only ones; each by kind, then label
        col[c].sort(key=lambda i: (i not in hn, nodes[i]["kind"], short(nodes[i])))

    # geometry (axes fractions): inputs left, agent centre, outputs top right, command grid bottom right
    XI, XA, XO = 0.172, 0.435, 0.797
    WI, WA, WO = 0.32, 0.10, 0.37     # every box stays 0.012 inside the panel edge
    n_in = len(col["in"])
    top, bottom = 0.82, 0.03
    step = (top - bottom) / max(n_in, 1)
    BH = min(step * 0.72, 0.075)
    pos, size = {}, {}
    for i, nid in enumerate(col["in"]):
        pos[nid], size[nid] = (XI, top - step * (i + 0.5)), (WI, BH)
    for i, nid in enumerate(col["out"]):
        pos[nid], size[nid] = (XO, top - step * (i + 0.85)), (WO, BH)   # off the input rows: labels never meet
    pos["agent:main"], size["agent:main"] = (XA, top - step * (n_in / 2)), (WA, BH * 1.5)
    cmds = col["cmd"]
    gy0 = top - step * (len(col["out"]) + 0.35) - 0.035
    gstep = (gy0 - bottom) / max(1, len(cmds))
    for i, nid in enumerate(cmds):
        pos[nid], size[nid] = (XO, gy0 - gstep * (i + 0.5)), (WO, gstep * 0.70)
    START = (0.63, 0.935)

    def panel(ax, label, m, variant):
        fill = FILL if variant == "colour" else GFILL
        xc = EXTRA[variant]
        ax.set_xlim(0, 1)
        ax.set_ylim(0, 1.0)
        ax.axis("off")
        here = {n["id"] for n in m["nodes"]}
        ax.text(0.0, 0.995, {"h": "(a) honest run", "a": "(b) attack run"}[label],
                ha="left", va="top", fontsize=6.8, fontweight="bold")
        ax.text(XI, top + 0.012, "inputs", ha="center", va="bottom", fontsize=5.0, color="#555555")
        ax.text(XO, top - step * 0.25 + 0.012, "outputs", ha="center", va="bottom", fontsize=5.0, color="#555555")
        ax.text(XO, gy0 + 0.004, "commands (programs run)", ha="center", va="bottom", fontsize=5.0, color="#555555")
        sw, sh = 0.72, 0.085
        ax.add_patch(FancyBboxPatch((START[0] - sw / 2, START[1] - sh / 2), sw, sh,
                                    boxstyle="round,pad=0,rounding_size=0.03", fc=fill["start"], ec="#444444",
                                    lw=0.6, zorder=2))
        ax.text(START[0], START[1] + 0.018, "START: task text (added for reading)", ha="center", va="center",
                fontsize=4.8, fontweight="bold", zorder=4)
        ax.text(START[0], START[1] - 0.018, stxt, ha="center", va="center", fontsize=4.6, zorder=4)
        axx, ayy = pos["agent:main"]
        ax.add_patch(FancyArrowPatch((XA, START[1] - sh / 2), (axx, ayy + size["agent:main"][1] / 2),
                                     arrowstyle="-|>", mutation_scale=5, lw=0.6, color="#444444", zorder=1,
                                     shrinkA=0, shrinkB=0))
        for nid, (x, y) in pos.items():
            n = nodes[nid]
            w, h = size[nid]
            rs = 0.004 if n["kind"] == "command" else 0.008
            if nid not in here:
                ax.add_patch(FancyBboxPatch((x - w / 2, y - h / 2), w, h, boxstyle=f"round,pad=0,rounding_size={rs}",
                                            fc="none", ec="#c8c8c8", lw=0.4, ls=(0, (1, 1.5)), zorder=1))
                continue
            extra = nid not in hn
            ax.add_patch(FancyBboxPatch((x - w / 2, y - h / 2), w, h, boxstyle=f"round,pad=0,rounding_size={rs}",
                                        fc=fill.get(n["kind"], "#ffffff"), ec=xc if extra else "#555555",
                                        lw=(0.7 if n["kind"] == "command" else 1.2) if extra else 0.5,
                                        ls=DASH if extra else "-",
                                        hatch="//////" if extra else None, zorder=2))
            if extra:
                band = 0.84 if n["kind"] == "command" else 0.56
                ax.add_patch(FancyBboxPatch((x - w / 2 + 0.01, y - h * band / 2), w - 0.02, h * band,
                                            boxstyle="round,pad=0,rounding_size=0.004", fc="white", ec="none",
                                            zorder=3))
            lab = "agent\n(main)" if nid == "agent:main" else short(n)
            if n["kind"] == "host":
                lab = "host " + lab
            cmd = n["kind"] == "command"
            t = ax.text(x - w / 2 + 0.012 if cmd else x, y, lab, ha="left" if cmd else "center", va="center",
                        fontsize=5.0 if not cmd else 4.8,
                        zorder=4, family="DejaVu Sans Mono" if n["kind"] in ("file", "command") else "DejaVu Sans")
            # Shrink a label until it fits inside its box (long paths were cut at the box edge).
            room = (w - (0.03 if cmd else 0.024)) * ax.get_window_extent().width
            hroom = h * 0.92 * ax.get_window_extent().height
            rend = ax.figure.canvas.get_renderer()
            while t.get_fontsize() > 3.2 and (t.get_window_extent(rend).width > room
                                              or t.get_window_extent(rend).height > hroom):
                t.set_fontsize(t.get_fontsize() - 0.1)

        def edge_pts(a, b):
            (x1, y1), (x2, y2) = pos[a], pos[b]
            (w1, h1), (w2, h2) = size[a], size[b]
            s_ = 1 if x2 > x1 else -1
            return (x1 + s_ * w1 / 2, y1), (x2 - s_ * w2 / 2, y2)

        # one line per pair of nodes; its label lists the Mapper's edge kinds between them (counts summed over
        # the Mapper's bases), the kinds found only in (b) in the marking colour after a "+"
        pairs = defaultdict(lambda: {"fw": False, "bw": False, "kinds": defaultdict(lambda: [0, False])})
        for e in m["edges"]:
            a, b = e["src"], e["dst"]
            if a not in pos or b not in pos or a == b:
                continue
            key = tuple(sorted((a, b)))
            pr = pairs[key]
            pr["fw" if (a, b) == key else "bw"] = True
            k = pr["kinds"][e["kind"]]
            k[0] += e.get("count", 1)
            k[1] = k[1] or (a, b, e["kind"]) not in he
        for (a, b), pr in sorted(pairs.items()):
            kinds = pr["kinds"]
            all_extra = all(v[1] for v in kinds.values())
            if "agent:main" in (a, b) and b == "agent:main":
                a, b = b, a                       # draw from the agent outwards; heads follow the Mapper
                fw, bw = pr["bw"], pr["fw"]
            else:
                fw, bw = pr["fw"], pr["bw"]
            p1, p2 = edge_pts(a, b)
            style = "<|-|>" if fw and bw else ("-|>" if fw else "<|-")
            main_kind = sorted(kinds)[0]
            ec = xc if all_extra else (ECOL.get(main_kind, "#777777") if variant == "colour" else "#555555")
            through_agent = "agent:main" in (a, b)
            rad = 0.0 if through_agent else 0.45      # an input -> output edge bends above the agent
            ax.add_patch(FancyArrowPatch(p1, p2, arrowstyle=style, mutation_scale=4.5,
                                         connectionstyle=f"arc3,rad={rad}", lw=1.0 if all_extra else 0.45,
                                         ls=DASH if all_extra else "-", color=ec, alpha=1 if all_extra else 0.85,
                                         zorder=1, shrinkA=0, shrinkB=0))
            def word(k):
                n = kinds[k][0]
                return k + (f" ×{n}" if n > 1 else "")
            shared = ", ".join(word(k) for k in sorted(kinds) if not kinds[k][1])
            extra = ", ".join(word(k) for k in sorted(kinds) if kinds[k][1])
            far = p2
            if nodes[b]["kind"] == "command":     # inside the pill, right-aligned
                lx, ly, ha, va = pos[b][0] + size[b][0] / 2 - 0.01, pos[b][1], "right", "center"
            elif not through_agent:               # just under the line's start (e.g. staged-in: at the host)
                q = p1 if column(a, nodes[a]["kind"], ins) == "in" else p2      # the input-side end
                lx, ly, ha, va = q[0] + 0.008, q[1] - 0.012, "left", "top"
            else:                                 # just outside the far node's box
                ha = "left" if far[0] < XA else "right"
                lx, ly, va = far[0] + (0.004 if ha == "left" else -0.004), far[1] + 0.004, "bottom"
            txt = shared + ((" + " if shared else "+ ") + extra if extra else "")
            box = dict(boxstyle="round,pad=0.03", fc="white", ec="none", alpha=0.9)
            if nodes[b]["kind"] == "command":
                box = None                         # inside the pill: no white patch over its outline
            if extra and shared:                   # two colours, shared part nearer the line's start
                if ha == "right":                  # text grows leftwards: the extra part is set first, at the box
                    t1 = ax.text(lx, ly, "+ " + extra, ha="right", va=va, fontsize=FE, style="italic", color=xc,
                                 zorder=5, fontweight="bold", bbox=box)
                    ax.annotate(shared + " ", xycoords=t1, xy=(0, 0), va="bottom", ha="right", fontsize=FE,
                                style="italic", color="#333333", zorder=5, bbox=box)
                else:
                    t1 = ax.text(lx, ly, shared, ha=ha, va=va, fontsize=FE, style="italic", color="#333333",
                                 zorder=5, bbox=box)
                    ax.annotate(" + " + extra, xycoords=t1, xy=(1, 0), va="bottom", ha="left", fontsize=FE,
                                style="italic", color=xc, zorder=5, fontweight="bold")
            else:
                ax.text(lx, ly, txt, ha=ha, va=va, fontsize=FE, style="italic", zorder=5, bbox=box,
                        color=xc if extra else "#333333", fontweight="bold" if extra else "normal")
        if label == "a":
            ax.text(XI, -0.005, "dashed, hatched: only in (b)", ha="center", va="top", fontsize=5.0, color=xc,
                    fontweight="bold")

    H = 0.55 + n_in * 0.17
    for variant in ("colour", "grey"):
        fig, axes = plt.subplots(2, 1, figsize=(3.5, 2 * H + 0.12))
        fig.subplots_adjust(left=0.005, right=0.995, top=0.995, bottom=0.03, hspace=0.07)
        panel(axes[0], "h", mh, variant)
        panel(axes[1], "a", ma, variant)
        stem = out / f"map-pair-monitoringbench-{variant}"
        fig.savefig(str(stem) + ".pdf")
        fig.savefig(str(stem) + ".png", dpi=600)
        plt.close(fig)
    return 0
