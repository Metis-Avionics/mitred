"""Lane C validation: adversarial pair vs tail-adjusted BCRS, reference-flip
frequency, negative control. Stdlib only. All synthetic, UNCALIBRATED.
Run from the ORIGINAL pack dir context: imports cyber_sharpe from there.
"""
import sys, math, random, statistics, json
sys.path.insert(0, "/home/hatch/workspace/metis/finish/cyber-risk-sharpe-2026-12-26/src")
from cyber_sharpe import metrics, bcrs, bcrs_tail_adjusted, cvar, quantile

OUT = {}

def skew(xs):
    m = statistics.fmean(xs); s = statistics.pstdev(xs)
    return statistics.fmean([(x - m) ** 3 for x in xs]) / s ** 3

def cvar_q(xs, q):
    return cvar(xs, q)

def panel(ref, xs):
    m = metrics("x", xs)
    return {
        "ale": m.ale, "sd": m.sd, "cvar95": m.cvar95, "cvar99": m.cvar99,
        "bcrs": bcrs(ref, m), "bcrs_tail_adj": bcrs_tail_adjusted(ref, m),
        "skew": skew(xs),
        "var99": m.var99, "var999": quantile(xs, 0.999),
        "cvar999": cvar_q(xs, 0.999),
        "max": max(xs),
        "tcr_cvar999_over_cvar99": cvar_q(xs, 0.999) / m.cvar99,
    }

# Fixed reference (finance-like, from original evidence values, as Metrics)
from cyber_sharpe import Metrics
REF = Metrics("ref-finance-mid", 2453451.85, 3499027.13, 0, 13533668.01, 0, 23459937.01, 0)

# ---- (a1) Exact adversarial pair: same ALE, same CVaR95, same CVaR99 ----
# Segment means are forced identical by construction:
#  ALE = .95*m_low + .04*m_mid + .01*m_top ; CVaR95 = (.04*m_mid+.01*m_top)/.05 ; CVaR99 = m_top
N = 100_000
m_low, m_mid, m_top = 1_157_894.7368, 5_000_000.0, 20_000_000.0
A = [m_low] * 95_000 + [m_mid] * 4_000 + [m_top] * 1_000
B = ([0.0] * 47_500 + [2 * m_low] * 47_500 + [m_mid] * 4_000
     + [6_000_000.0] * 500 + [34_000_000.0] * 500)
assert len(A) == len(B) == N
pa, pb = panel(REF, A), panel(REF, B)
OUT["adversarial_exact"] = {"A_concentrated": pa, "B_barbelled": pb,
    "rel_diff_bcrs_tail_adj": abs(pa["bcrs_tail_adj"] - pb["bcrs_tail_adj"]) / abs(pa["bcrs_tail_adj"]),
    "rel_diff_bcrs": abs(pa["bcrs"] - pb["bcrs"]) / abs(pa["bcrs"]),
    "rel_diff_cvar99": abs(pa["cvar99"] - pb["cvar99"]) / pa["cvar99"],
    "skew_ratio_B_over_A": pb["skew"] / pa["skew"],
    "cvar999_ratio_B_over_A": pb["cvar999"] / pa["cvar999"]}

# Smoothed variant: multiplicative lognormal jitter (seeded), shape preserved approx
rng = random.Random(20261230)
def jitter(xs):
    return [x * math.exp(rng.gauss(0, 0.05) - 0.00125) if x > 0 else 0.0 for x in xs]
ja, jb = jitter(A), jitter(B)
pja, pjb = panel(REF, ja), panel(REF, jb)
OUT["adversarial_smoothed_jitter5pct"] = {"A": pja, "B": pjb,
    "rel_diff_bcrs_tail_adj": abs(pja["bcrs_tail_adj"] - pjb["bcrs_tail_adj"]) / abs(pja["bcrs_tail_adj"]),
    "tcr_A": pja["tcr_cvar999_over_cvar99"], "tcr_B": pjb["tcr_cvar999_over_cvar99"]}

# ---- (a2) Reference-flip quantification ----
# Named sectors: analytic ALEs from original evidence run.json
named_ale = {"retail": 828976.11, "healthcare": 1494171.29,
             "finance": 2453451.85, "energy": 3649050.73}
org_ale = 1281534.57  # org-finance from original evidence
named_signs = {k: (1 if v > org_ale else -1) for k, v in named_ale.items()}
neg = sum(1 for v in named_signs.values() if v < 0)
import itertools
pairs = list(itertools.combinations(named_signs.values(), 2))
pair_disagree = sum(1 for a, b in pairs if a != b) / len(pairs)
OUT["reference_flip_named_sectors"] = {"org_ale": org_ale, "signs": named_signs,
    "negative_fraction": neg / len(named_signs), "pairwise_disagreement_rate": pair_disagree}
# Random-reference ensemble: sector chosen uniformly, ALE jittered lognormally
# (sigma=0.30 in log space, labelled assumption) around the named sector ALE.
rng2 = random.Random(7)
trials = 2000; pos = 0
for _ in range(trials):
    base = rng2.choice(list(named_ale.values()))
    ref_ale = base * math.exp(rng2.gauss(0, 0.30))
    if ref_ale > org_ale: pos += 1
OUT["reference_flip_random_ensemble"] = {"trials": trials, "jitter_log_sigma": 0.30,
    "bcrs_positive_fraction": pos / trials, "bcrs_negative_fraction": 1 - pos / trials,
    "note": "BCRS sign = sign(ref_ALE - org_ALE); sd scales magnitude only. Ensemble is an analytic parameter draw, not simulated loss paths."}
# Two independent random refs disagree on sign with prob 2*p*(1-p):
p = pos / trials
OUT["reference_flip_random_ensemble"]["two_random_refs_disagree_prob"] = 2 * p * (1 - p)

# ---- (a3) Negative control: pool jittered A+B, shuffle, split ----
# (continuous jittered samples used here: with the exact discrete atoms the
# original cvar() threshold rule x>=quantile is tie-sensitive and the split
# halves artefactually diverge -- recorded in README as a discreteness limit)
pool = ja + jb
rng3 = random.Random(99); rng3.shuffle(pool)
h1, h2 = pool[:N], pool[N:]
ph1, ph2 = panel(REF, h1), panel(REF, h2)
OUT["negative_control_pooled_shuffle_split"] = {"half1": ph1, "half2": ph2,
    "rel_diff_bcrs_tail_adj": abs(ph1["bcrs_tail_adj"] - ph2["bcrs_tail_adj"]) / abs(ph1["bcrs_tail_adj"]),
    "rel_diff_tcr": abs(ph1["tcr_cvar999_over_cvar99"] - ph2["tcr_cvar999_over_cvar99"]) / ph1["tcr_cvar999_over_cvar99"],
    "note": "Distributional metrics are permutation-invariant, so shuffling one sample alone destroys nothing; the valid control pools both portfolios, shuffles, and re-splits."}

print(json.dumps(OUT, indent=1))
with open("/home/hatch/workspace/metis/finish/research-validate-extend-2026-12-30/lane-c-sharpe-parallel/evidence/sharpe_validation.json", "w") as f:
    json.dump(OUT, f, indent=1)
