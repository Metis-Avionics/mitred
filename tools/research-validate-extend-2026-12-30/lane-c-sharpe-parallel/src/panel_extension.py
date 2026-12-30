"""Extension (Sharpe sub-lane): Tail Concentration Ratio (TCR) as third panel
member. Motivated by the exact adversarial pair in validate_sharpe.py:
ALE, CVaR95, CVaR99, BCRS and tail-adjusted BCRS are all identical (0.0
relative difference) for two portfolios whose deepest tail differs 1.7x.
Standardised skew does NOT fix this (only 1.10x apart on that pair), so the
added member is a tail-depth ratio, not a skew stat.

TCR = CVaR99.9 / CVaR99.  =1.0 when the top 1% is internally flat;
>1 when losses concentrate further inside the top 1%.
Policy flag threshold 1.25 is an UNCALIBRATED policy choice, recorded as such.
Convergence warning: CVaR99.9 at 200k paths rests on ~200 paths; at 100k on
~100. Report TCR with its path count, escalate to 1M paths before board use
(same mitred million-path rule as CVaR99).
"""
import sys
sys.path.insert(0, "/home/hatch/workspace/metis/finish/cyber-risk-sharpe-2026-12-26/src")
from cyber_sharpe import cvar, CAL

TCR_FLAG_THRESHOLD = 1.25  # policy choice, UNCALIBRATED_SYNTHETIC

def tail_concentration_ratio(xs):
    c99 = cvar(xs, 0.99)
    if c99 <= 0:
        raise ValueError("CVaR99 non-positive: TCR refused")
    return cvar(xs, 0.999) / c99

def panel_v2_flags(xs):
    tcr = tail_concentration_ratio(xs)
    return {"tcr": tcr, "n_paths": len(xs),
            "tail_paths_999": max(1, round(len(xs) * 0.001)),
            "tail_concentrated_flag": tcr > TCR_FLAG_THRESHOLD,
            "calibration": CAL}
