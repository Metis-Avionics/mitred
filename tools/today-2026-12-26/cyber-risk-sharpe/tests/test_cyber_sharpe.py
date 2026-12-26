import sys, math
sys.path.insert(0, "src")
from cyber_sharpe import *

def approx(a, b, tol): assert abs(a - b) < tol, (a, b)

def test_bcrs_dimensionless_and_sign():
    ref = Metrics("r", 2_000_000, 1_000_000, 0, 0, 0, 0, 0)
    org = Metrics("o", 1_500_000, 900_000, 0, 0, 0, 0, 0)
    approx(bcrs(ref, org), 0.5, 1e-9)
    assert bcrs(ref, Metrics("w", 2_500_000, 1, 0,0,0,0,0)) < 0

def test_same_ale_bcrs_blind_cvar_separates():
    freq = Scenario("f", "finance", "mid", 20.0, 11.0, 0.6, 0.1)
    rare = Scenario("r", "finance", "mid", 0.35, 14.0, 1.5, 0.4)
    ref = metrics("ref", simulate(reference_for("finance", "mid"), 100_000, seed=2))
    mf = metrics("f", simulate(freq, 100_000, seed=1))
    mr = metrics("r", simulate(rare, 100_000, seed=1))
    assert abs(mf.ale - mr.ale) / mf.ale < 0.05
    assert abs(bcrs(ref, mf) - bcrs(ref, mr)) < 0.05   # BCRS blind
    assert mr.cvar99 > 10 * mf.cvar99                    # CVaR sees it

def test_crrr_paired_consistent_beats_volatile():
    before = Scenario("b", "finance", "mid", 2.2, 13.2, 1.15, 0.35)
    cons = Scenario("c", "finance", "mid", 1.5, 12.9, 1.0, 0.3)
    vol = Scenario("v", "finance", "mid", 0.9, 13.6, 1.45, 0.55)
    lb, la = simulate_paired(before, cons, 100_000, seed=5)
    _, lv = simulate_paired(before, vol, 100_000, seed=5)
    assert crrr(lb, la)["crrr"] > 5 * crrr(lb, lv)["crrr"]

def test_crrr_gaming_floor():
    lb = simulate(Scenario("b", "finance", "mid", 2.2, 13.2, 1.15, 0.35), 20_000, seed=6)
    r = crrr(lb, [x - 1000.0 for x in lb])
    assert r["sd_floor_applied"] and r["crrr"] < 0.1  # not unbounded

def test_sector_reference_refusals():
    for bad in [("unknown", "mid"), ("finance", "large")]:
        try:
            reference_for(*bad); assert False
        except ValueError: pass

def test_sector_mismatch_flips_sign():
    org = metrics("o", simulate(Scenario("o", "finance", "mid", 1.6, 13.0, 1.05, 0.3), 100_000, seed=4))
    fin = metrics("f", simulate(reference_for("finance", "mid"), 100_000, seed=3))
    ret = metrics("r", simulate(reference_for("retail", "mid"), 100_000, seed=3))
    assert bcrs(fin, org) > 0 > bcrs(ret, org)

def test_determinism_and_calibration_label():
    sc = Scenario("b", "finance", "mid", 2.2, 13.2, 1.15, 0.35)
    a, b = simulate(sc, 10_000, seed=9), simulate(sc, 10_000, seed=9)
    assert a == b and metrics("m", a).calibration == "UNCALIBRATED_SYNTHETIC"

def test_spend_efficiency():
    r = spend_efficiency(1_000_000, 500_000)
    approx(r["delta_ale_per_eur"], 2.0, 1e-9); approx(r["payback_years"], 0.5, 1e-9)

if __name__ == "__main__":
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for f in fns: f(); print("ok", f.__name__)
    print(f"{len(fns)}/{len(fns)} passed")
