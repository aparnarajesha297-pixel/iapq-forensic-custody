"""Paired difference between Random Forest and rule, and the recall expected from the generator.
Usage: python riskengine/checks.py results"""
import math
import sys

import pandas as pd
from scipy import stats

d = pd.read_csv(sys.argv[1] + "/per_seed.csv")
p = d[d.group == "model"].pivot(index="seed", columns="model", values="std_recall")
x = 100 * (p["Random Forest"] - p["Rule"])
lo, hi = stats.t.interval(0.95, len(x) - 1, x.mean(), stats.sem(x))
print(f"RF minus rule: {x.mean():.2f} points, 95% t interval [{lo:.2f}, {hi:.2f}], {len(x)} seeds")


def miss(rate):
    """No hash flag, no order flag, at most 5 transfers and at most 2 re-uploads."""
    return sum(math.exp(-rate) * rate**k / math.factorial(k) for k in range(6)) * 0.98 * (1 - 0.2**3)


print(f"expected recall of the rule: {100 * (1 - miss(8.5) / 4):.2f}% standard, {100 * (1 - miss(5)):.2f}% Mode C")
