import sys, math, random
sys.path.insert(0, "src")
sys.path.insert(0, "/home/hatch/workspace/metis/finish/research-validate-extend-2026-12-30/lane-c-sharpe-parallel/src")
from panel_extension import tail_concentration_ratio, panel_v2_flags

N = 100_000
m_low, m_mid, m_top = 1_157_894.7368, 5_000_000.0, 20_000_000.0
A = [m_low] * 95_000 + [m_mid] * 4_000 + [m_top] * 1_000
B = ([0.0] * 47_500 + [2 * m_low] * 47_500 + [m_mid] * 4_000
     + [6_000_000.0] * 500 + [34_000_000.0] * 500)

def test_tcr_exact_pair_separates():
    assert abs(tail_concentration_ratio(A) - 1.0) < 1e-9
    assert abs(tail_concentration_ratio(B) - 1.7) < 1e-9
    assert panel_v2_flags(B)["tail_concentrated_flag"]
    assert not panel_v2_flags(A)["tail_concentrated_flag"]

def test_tcr_jittered_pair_still_separates():
    rng = random.Random(20261230)
    def jitter(xs):
        return [x * math.exp(rng.gauss(0, 0.05) - 0.00125) if x > 0 else 0.0 for x in xs]
    ja, jb = jitter(A), jitter(B)
    assert tail_concentration_ratio(jb) > 1.4 * tail_concentration_ratio(ja)

def test_tcr_negative_control_pooled():
    rng = random.Random(20261230)
    def jitter(xs):
        return [x * math.exp(rng.gauss(0, 0.05) - 0.00125) if x > 0 else 0.0 for x in xs]
    pool = jitter(A) + jitter(B)
    random.Random(99).shuffle(pool)
    h1, h2 = pool[:N], pool[N:]
    assert abs(tail_concentration_ratio(h1) - tail_concentration_ratio(h2)) / tail_concentration_ratio(h1) < 0.05

def test_tcr_refuses_nonpositive():
    try:
        tail_concentration_ratio([0.0] * 1000); assert False
    except ValueError: pass

if __name__ == "__main__":
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for f in fns: f(); print("ok", f.__name__)
    print(f"{len(fns)}/{len(fns)} passed")
