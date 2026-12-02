"""Labeller agreement for the two tests that have two per-item labellings.

Reads label files under kavach-data (read only). Prints counts only, no item content.
Statistics: percent agreement; Krippendorff's alpha (nominal) via the `krippendorff` package;
Gwet's AC1 via the `irrCAC` package. Bootstrap: resample items with replacement.
"""
import json
import sys
from collections import Counter

import krippendorff
import numpy as np
import pandas as pd
from irrCAC.raw import CAC
import irrCAC

SEED = 20261202
B = 2000
D = "/Users/ishani/Desktop/kavach-data/agentmap-runs/"

SETS = {
    "mapper-exits-strict (final sample, 400 items)": (
        D + "mapper-exits-strict/labels_first_PRIVATE.json",
        D + "mapper-exits-strict/second-labelling/labels_second_PRIVATE.json",
    ),
    "mapper-additions A3 direction (200 items)": (
        D + "mapper-additions/a3-labels_first_PRIVATE.json",
        D + "mapper-additions/second-labelling/labels_second_PRIVATE.json",
    ),
}


def stats(a, b):
    n = len(a)
    pa = sum(x == y for x, y in zip(a, b)) / n
    cats = sorted(set(a) | set(b))
    code = {c: i for i, c in enumerate(cats)}
    data = np.array([[code[x] for x in a], [code[y] for y in b]], dtype=float)
    try:
        alpha = krippendorff.alpha(reliability_data=data, level_of_measurement="nominal")
    except Exception:
        alpha = float("nan")
    df = pd.DataFrame({"r1": a, "r2": b})
    ac1 = CAC(df).gwet()["est"]["coefficient_value"]
    return pa, alpha, ac1


def main():
    out = {}
    for name, (fa, fb) in SETS.items():
        la, lb = json.load(open(fa)), json.load(open(fb))
        ids = sorted(la)
        assert set(ids) == set(lb), "item sets differ"
        a = [la[i] for i in ids]
        b = [lb[i] for i in ids]
        pa, alpha, ac1 = stats(a, b)
        rng = np.random.default_rng(SEED)
        n = len(ids)
        boot = {"pa": [], "alpha": [], "ac1": []}
        undefined = 0
        for _ in range(B):
            idx = rng.integers(0, n, n)
            ra = [a[i] for i in idx]
            rb = [b[i] for i in idx]
            p, al, g = stats(ra, rb)
            boot["pa"].append(p)
            if np.isnan(al):
                undefined += 1
            else:
                boot["alpha"].append(al)
            boot["ac1"].append(g)
        ci = {k: [float(np.percentile(v, 2.5)), float(np.percentile(v, 97.5))] for k, v in boot.items()}
        pairs = Counter(zip(a, b))
        out[name] = {
            "items": n,
            "same": sum(x == y for x, y in zip(a, b)),
            "first_counts": dict(Counter(a)),
            "second_counts": dict(Counter(b)),
            "disagreement_pairs": {f"{x}|{y}": c for (x, y), c in pairs.items() if x != y},
            "percent_agreement": pa,
            "krippendorff_alpha_nominal": alpha,
            "gwet_ac1": ac1,
            "bootstrap_95": ci,
            "bootstrap_resamples": B,
            "bootstrap_seed": SEED,
            "alpha_undefined_resamples": undefined,
        }
    out["_packages"] = {
        "krippendorff": krippendorff.__version__ if hasattr(krippendorff, "__version__") else "see pip",
        "irrCAC": getattr(irrCAC, "__version__", "see pip"),
        "numpy": np.__version__,
        "python": sys.version.split()[0],
    }
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
