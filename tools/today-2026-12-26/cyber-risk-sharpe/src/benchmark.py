import json, sys, math
sys.path.insert(0, "src")
from cyber_sharpe import *

N = 200_000
out = {}

# 1. Same ALE, radically different tail (the toothpick's trap, measured)
# frequent-small vs rare-catastrophic, tuned to similar ALE
freq = Scenario("frequent-small", "finance", "mid", 20.0, 11.0, 0.6, 0.1)
rare = Scenario("rare-catastrophic", "finance", "mid", 0.35, 14.0, 1.5, 0.4)
mf = metrics(freq.name, simulate(freq, N, seed=1))
mr = metrics(rare.name, simulate(rare, N, seed=1))
ref = metrics("ref-finance-mid", simulate(reference_for("finance", "mid"), N, seed=2))
out["same_ale_diff_tail"] = {"frequent": mf.as_dict(), "rare": mr.as_dict(),
    "bcrs_frequent": round(bcrs(ref, mf), 4), "bcrs_rare": round(bcrs(ref, mr), 4),
    "note": "BCRS similar if ALE similar; CVaR99 separates them"}

# 2. Sector references + org posture
out["sector_refs"] = {}
for s in SECTORS:
    m = metrics(s, simulate(reference_for(s, "mid"), N, seed=3))
    out["sector_refs"][s] = m.as_dict()
org = Scenario("org-finance", "finance", "mid", 1.6, 13.0, 1.05, 0.3)
mo = metrics(org.name, simulate(org, N, seed=4))
out["org_vs_finance_ref"] = {"org": mo.as_dict(), "ref": ref.as_dict(),
                             "bcrs": round(bcrs(ref, mo), 4)}
# sector mismatch trap: same org scored against retail reference
retail_ref = metrics("ref-retail", simulate(reference_for("retail", "mid"), N, seed=3))
out["sector_mismatch_trap"] = {"bcrs_vs_finance": round(bcrs(ref, mo), 4),
                               "bcrs_vs_retail": round(bcrs(retail_ref, mo), 4)}

# 3. Intervention: paired CRRR, consistent vs volatile reduction, same delta ALE-ish
before = Scenario("before", "finance", "mid", 2.2, 13.2, 1.15, 0.35)
after_consistent = Scenario("after-consistent", "finance", "mid", 1.5, 12.9, 1.0, 0.3, spend_eur=800_000)
after_volatile = Scenario("after-volatile", "finance", "mid", 0.9, 13.6, 1.45, 0.55, spend_eur=800_000)
for label, after in [("consistent", after_consistent), ("volatile", after_volatile)]:
    lb, la = simulate_paired(before, after, N, seed=5)
    r = crrr(lb, la)
    out[f"intervention_{label}"] = {
        "before": metrics("before", lb).as_dict(), "after": metrics(label, la).as_dict(),
        "crrr_block": {k: (round(v, 4) if isinstance(v, float) else v) for k, v in r.items()},
        "spend": spend_efficiency(r["delta_ale"], after.spend_eur)}

# 4. Gaming check: tiny deterministic reduction -> raw ratio explodes, floor binds
lb = simulate(before, 50_000, seed=6)
la = [x - 1000.0 for x in lb]
out["gaming_tiny_deterministic"] = crrr(lb, la)

# 5. MC convergence: ALE standard error vs paths
conv = {}
for n in (10_000, 100_000, 1_000_000):
    m = metrics("conv", simulate(before, n, seed=7))
    conv[str(n)] = {"ale": round(m.ale), "mc_se": round(m.ale_mc_se),
                    "rel_se_pct": round(100 * m.ale_mc_se / m.ale, 3)}
out["convergence"] = conv

print(json.dumps(out, indent=1))
with open("evidence/run.json", "w") as f: json.dump(out, f, indent=1)
