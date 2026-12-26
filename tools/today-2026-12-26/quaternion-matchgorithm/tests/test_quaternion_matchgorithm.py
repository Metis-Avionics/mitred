import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from quaternion_matchgorithm import run_scenario, select_exact, SUPPRESSION_ALLOWED

_cache = {}
def scenario(matters):
    if matters not in _cache:
        _cache[matters] = run_scenario(matters)
    return _cache[matters]

def test_quaternion_features_help_when_orientation_matters():
    r = scenario(True)
    inc, quat = r["incumbent"], r["incumbent+quaternion-ekf"]
    assert quat["softmax"]["nll"] < inc["softmax"]["nll"]
    assert quat["softmax"]["auc"] > inc["softmax"]["auc"]
    # gbdt stump ensemble barely extracts it -- measured, not asserted as a win
    assert quat["gbdt"]["nll"] < inc["gbdt"]["nll"] + 0.005

def test_shuffled_control_does_not_match_real_features():
    r = scenario(True)
    assert r["incumbent+shuffled-control"]["softmax"]["nll"] > \
        r["incumbent+quaternion-ekf"]["softmax"]["nll"]

def test_no_large_gain_when_orientation_irrelevant():
    r = scenario(False)
    inc, quat = r["incumbent"], r["incumbent+quaternion-ekf"]
    # honest bound: extra features must not manufacture a big win from noise
    assert quat["softmax"]["nll"] > inc["softmax"]["nll"] - 0.03

def test_selection_respects_hard_constraints():
    items = [dict(id=i, utility=1.0 - i * 0.01, cost=3, group=i % 3, y=1) for i in range(20)]
    sel = select_exact(items, budget=12, max_card=3)
    assert len(sel["sel"]) <= 3
    assert sum(it["cost"] for it in sel["sel"]) <= 12
    assert len({it["group"] for it in sel["sel"]}) == len(sel["sel"])

def test_suppression_never_allowed():
    assert SUPPRESSION_ALLOWED is False
    for matters in (True, False):
        for cfg in scenario(matters).values():
            assert cfg["suppression_allowed"] is False

def test_deterministic():
    a = run_scenario(True, seed=7)
    b = run_scenario(True, seed=7)
    assert a == b

if __name__ == "__main__":
    for name, fn in sorted({k: v for k, v in globals().items() if k.startswith("test_")}.items()):
        fn(); print("ok", name)
    print("all passed")
