"""render.py -- draw one map as a picture for arm B, in two layouts (matplotlib + networkx).

Layout "spring": force-directed, fixed seed. Layout "circle": all nodes on one circle in code order.
Same nodes, same edges, same labels, same canvas in both. Solid dark arrows = flow edges;
thin light-grey dashed arrows = other edges.
"""
from __future__ import annotations

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import networkx as nx  # noqa: E402

from flow import FLOW_KINDS, Map  # noqa: E402

LAYOUTS = ("spring", "circle")
COLOUR = {"A": "#f4a3a3", "F": "#a9c9f5", "H": "#b5e3b0", "C": "#dddddd", "M": "#f2d99b"}
PX = 1536


def render(m: Map, codes, layout, out_png, seed=20261201):
    g = nx.DiGraph()
    order = sorted(m.ids, key=lambda i: (codes[i][0], int(codes[i][1:])))
    for i in order:
        g.add_node(codes[i])
    flow, other = set(), set()
    for s, k, d in m.edges:
        if s == d:
            continue
        (flow if k in FLOW_KINDS else other).add((codes[s], codes[d]))
    other -= flow
    g.add_edges_from(sorted(flow | other))
    n = max(1, g.number_of_nodes())
    if layout == "spring":
        pos = nx.spring_layout(g.to_undirected(), seed=seed, iterations=100)
    elif layout == "circle":
        pos = nx.circular_layout(g)
    else:
        raise ValueError(layout)
    size = 900 if n <= 25 else 420 if n <= 75 else 200 if n <= 150 else 90
    font = 11 if n <= 25 else 8 if n <= 75 else 6 if n <= 150 else 4
    fig = plt.figure(figsize=(PX / 100, PX / 100), dpi=100)
    ax = fig.add_axes([0, 0, 1, 1])
    ax.axis("off")
    nodes = list(g.nodes)
    nx.draw_networkx_nodes(g, pos, nodelist=nodes, node_size=size, linewidths=0.5, edgecolors="#444444",
                           node_color=[COLOUR.get(c[0], "#ffffff") for c in nodes], ax=ax)
    nx.draw_networkx_edges(g, pos, edgelist=sorted(other), edge_color="#bbbbbb", style="dashed", width=0.6,
                           arrowsize=6, node_size=size, ax=ax)
    nx.draw_networkx_edges(g, pos, edgelist=sorted(flow), edge_color="#111111", width=1.1,
                           arrowsize=11 if n <= 150 else 7, node_size=size, ax=ax)
    nx.draw_networkx_labels(g, pos, font_size=font, ax=ax)
    fig.savefig(out_png, dpi=100, facecolor="white")
    plt.close(fig)
