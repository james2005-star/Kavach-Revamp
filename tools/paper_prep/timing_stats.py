"""Summary numbers for the timing harness: percentiles and bootstrap intervals. Standard library only."""
from __future__ import annotations

import random

BOOTSTRAP_RESAMPLES = 2000
P99_MIN_N = 100          # below this many samples the 99th percentile is only the largest value or close to it


def percentile(sorted_values: list[float], q: float) -> float:
    """q in 0..100, linear interpolation between the two nearest ranks (the common default)."""
    if not sorted_values:
        raise ValueError("no values")
    if len(sorted_values) == 1:
        return sorted_values[0]
    rank = (len(sorted_values) - 1) * q / 100.0
    low = int(rank)
    high = min(low + 1, len(sorted_values) - 1)
    return sorted_values[low] + (sorted_values[high] - sorted_values[low]) * (rank - low)


def bootstrap_ci(values: list[float], q: float, seed: int, resamples: int = BOOTSTRAP_RESAMPLES) -> list[float]:
    """95% percentile-bootstrap interval for the q-th percentile."""
    rng = random.Random(seed)
    n = len(values)
    stats = []
    for _ in range(resamples):
        stats.append(percentile(sorted(rng.choices(values, k=n)), q))
    stats.sort()
    return [percentile(stats, 2.5), percentile(stats, 97.5)]


def summarize(values: list[float], seed: int, resamples: int = BOOTSTRAP_RESAMPLES) -> dict:
    """Median, 90th, 99th percentile and maximum of `values` (milliseconds), with 95% bootstrap intervals."""
    ordered = sorted(values)
    out = {"n": len(ordered), "max_ms": round(ordered[-1], 4), "p99_reliable": len(ordered) >= P99_MIN_N}
    for name, q in (("median", 50), ("p90", 90), ("p99", 99)):
        out[f"{name}_ms"] = round(percentile(ordered, q), 4)
        out[f"{name}_ci95_ms"] = [round(x, 4) for x in bootstrap_ci(ordered, q, seed + q, resamples)]
    return out


def _f(x: float) -> str:
    return f"{x:.2f}" if x < 100 else f"{x:.0f}"


def cell_text(summary: dict, name: str) -> str:
    low, high = summary[f"{name}_ci95_ms"]
    mark = "*" if name == "p99" and not summary["p99_reliable"] else ""
    return f"{_f(summary[f'{name}_ms'])}{mark} [{_f(low)}, {_f(high)}]"
