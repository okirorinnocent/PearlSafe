"""Risk score: deliberately simple so you can explain it to a customer."""
from __future__ import annotations

from .models import SEVERITY_ORDER

# (points lost per finding, maximum points lost by that severity)
PENALTY = {"Critical": (25, 75), "High": (12, 48), "Medium": (5, 25), "Low": (1.5, 6)}


def compute(findings):
    """Return (score 0-100 where 100 is best, overall rating = worst finding)."""
    lost = 0.0
    counts = {s: 0 for s in SEVERITY_ORDER}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    for sev, (per, cap) in PENALTY.items():
        lost += min(counts[sev] * per, cap)
    score = max(0, int(round(100 - lost)))
    rating = "Low"
    for sev in ("Critical", "High", "Medium"):
        if counts[sev]:
            rating = sev
            break
    return score, rating, counts


def sort_findings(findings):
    order = {s: i for i, s in enumerate(SEVERITY_ORDER)}
    effort_rank = lambda f: 0 if f.effort.lower().startswith("easy") else 1
    return sorted(findings, key=lambda f: (order.get(f.severity, 9), effort_rank(f), f.title))
