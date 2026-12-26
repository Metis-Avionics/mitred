"""Cyber Risk Sharpe prototype: BCRS / CRRR on Monte Carlo ALE distributions.

Synthetic fixture only. Every quantity carries a calibration label; nothing
here is calibrated against settled outcomes.
"""
from __future__ import annotations
import math, random, statistics
from dataclasses import dataclass, field

CAL = "UNCALIBRATED_SYNTHETIC"

@dataclass(frozen=True)
class Scenario:
    name: str
    sector: str
    size_band: str
    lam: float            # expected events / year (Poisson frequency)
    sev_mu: float         # lognormal mu of severity (EUR log)
    sev_sigma: float      # lognormal sigma
    common_shock: float = 0.0   # dependency: shared lognormal factor sigma
    spend_eur: float = 0.0
    provenance: str = "synthetic fixture"

    def validate(self):
        if self.lam < 0 or self.sev_sigma < 0 or self.common_shock < 0:
            raise ValueError(f"{self.name}: negative parameter refused")
        if not self.sector or not self.size_band:
            raise ValueError(f"{self.name}: sector/size reference required, refused")

def _poisson(rng, lam):
    if lam == 0: return 0
    if lam > 60:  # normal approx, labelled in pack
        return max(0, round(rng.gauss(lam, math.sqrt(lam))))
    limit, k, p = math.exp(-lam), 0, 1.0
    while True:
        p *= rng.random()
        if p <= limit: return k
        k += 1

def simulate(sc: Scenario, n=200_000, seed=20261226, paired_uniforms=None):
    """Annual aggregate losses. Antithetic severity pairs (z, -z)."""
    sc.validate()
    rng = random.Random(seed)
    out = []
    for i in range(n):
        shock = math.exp(rng.gauss(0, sc.common_shock)) if sc.common_shock else 1.0
        total = 0.0
        for _ in range(_poisson(rng, sc.lam)):
            z = rng.gauss(0, 1)
            if i % 2 == 1: z = -z  # antithetic partner path
            total += math.exp(sc.sev_mu + sc.sev_sigma * z) * shock
        out.append(total)
    return out

def simulate_paired(before: Scenario, after: Scenario, n=200_000, seed=20261226):
    """Common random numbers: same event counts/shocks/z, intervention scales
    frequency and severity. Delta distribution is then intervention-driven,
    not sampling noise."""
    before.validate(); after.validate()
    rng = random.Random(seed)
    lb, la = [], []
    freq_ratio = (after.lam / before.lam) if before.lam else 1.0
    for _ in range(n):
        shock = math.exp(rng.gauss(0, before.common_shock)) if before.common_shock else 1.0
        tb = ta = 0.0
        for _ in range(_poisson(rng, before.lam)):
            z = rng.gauss(0, 1)
            tb += math.exp(before.sev_mu + before.sev_sigma * z) * shock
            if rng.random() < freq_ratio:  # event survives intervention
                ta += math.exp(after.sev_mu + after.sev_sigma * z) * shock
        lb.append(tb); la.append(ta)
    return lb, la

def quantile(xs, q):
    s = sorted(xs); i = min(len(s) - 1, max(0, int(q * len(s))))
    return s[i]

def cvar(xs, q=0.95):
    t = quantile(xs, q); tail = [x for x in xs if x >= t]
    return statistics.fmean(tail)

@dataclass
class Metrics:
    name: str; ale: float; sd: float; var95: float; cvar95: float
    var99: float; cvar99: float; ale_mc_se: float; calibration: str = CAL
    def as_dict(self): return {k: (round(v, 2) if isinstance(v, float) else v)
                               for k, v in self.__dict__.items()}

def metrics(name, xs):
    sd = statistics.pstdev(xs)
    return Metrics(name, statistics.fmean(xs), sd, quantile(xs, .95),
                   cvar(xs, .95), quantile(xs, .99), cvar(xs, .99),
                   sd / math.sqrt(len(xs)))

def bcrs(ref: Metrics, org: Metrics):
    """Baseline Cyber Risk Sharpe: relative posture vs sector reference.
    Denominator is reference sd (comparability); org tail reported separately
    because BCRS alone is blind to it."""
    if ref.sd <= 0: raise ValueError("reference sd zero: BCRS refused")
    return (ref.ale - org.ale) / ref.sd

def crrr(before_xs, after_xs, sd_floor_frac=0.01):
    """Cyber Risk Reduction Ratio on paired deltas. sd floor prevents a
    near-deterministic small reduction gaming an unbounded ratio."""
    if len(before_xs) != len(after_xs): raise ValueError("paired lengths differ")
    d = [b - a for b, a in zip(before_xs, after_xs)]
    sd_d, sd_b = statistics.pstdev(d), statistics.pstdev(before_xs)
    floored = max(sd_d, sd_floor_frac * sd_b)
    return {"crrr": statistics.fmean(d) / floored, "delta_ale": statistics.fmean(d),
            "sd_delta": sd_d, "sd_floor_applied": floored > sd_d,
            "p_reduction": sum(1 for x in d if x > 0) / len(d),
            "calibration": CAL}

# Synthetic sector references (size band: mid). NOT empirical.
SECTORS = {
    "finance":    Scenario("ref-finance-mid", "finance", "mid", 2.2, 13.2, 1.15, 0.35),
    "energy":     Scenario("ref-energy-mid", "energy", "mid", 1.4, 13.8, 1.30, 0.50),
    "healthcare": Scenario("ref-health-mid", "healthcare", "mid", 2.8, 12.6, 1.05, 0.25),
    "retail":     Scenario("ref-retail-mid", "retail", "mid", 3.5, 11.9, 0.95, 0.20),
}

def reference_for(sector, size_band):
    if size_band != "mid":
        raise ValueError(f"no {size_band} reference built: refuse, do not borrow mid")
    if sector not in SECTORS:
        raise ValueError(f"unknown sector {sector}: reference refused")
    return SECTORS[sector]

def spend_efficiency(delta_ale, spend_eur):
    if spend_eur <= 0: raise ValueError("spend must be positive")
    return {"delta_ale_per_eur": delta_ale / spend_eur,
            "payback_years": spend_eur / delta_ale if delta_ale > 0 else None,
            "calibration": CAL}

def bcrs_tail_adjusted(ref: Metrics, org: Metrics):
    """Sortino-flavoured variant: denominator is the org's own tail excess
    (CVaR95 - ALE), so a same-ALE catastrophic-tail org scores far worse.
    Trade-off: less cross-org comparability than reference-sd BCRS; report both."""
    denom = org.cvar95 - org.ale
    if denom <= 0: raise ValueError("org tail excess non-positive: refused")
    return (ref.ale - org.ale) / denom
