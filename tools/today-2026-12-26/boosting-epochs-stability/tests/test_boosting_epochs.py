import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from boosting_epochs import HistGBDT, split_data, summarise_curve, SUPPRESSION_ALLOWED

def small_curve(depth=2, lr=0.01, epochs=200):
    _, _, _, Ctr, Cva, Cte, ytr, yva, yte = split_data(20261226, n=2400)
    return HistGBDT(depth=depth, lr=lr).fit_curve(
        Ctr, ytr, {"val": (Cva, yva), "test": (Cte, yte)},
        epochs, [10, 50, 100, 200])

def test_curve_improves_and_checkpoints():
    rows = small_curve()
    assert [r["epoch"] for r in rows] == [10, 50, 100, 200]
    assert rows[-1]["val"]["nll"] < rows[0]["val"]["nll"]

def test_nominal_corrections_shrink():
    rows = small_curve(lr=0.01)
    assert rows[-1]["correction_rms"] < rows[0]["correction_rms"]

def test_smaller_lr_smaller_corrections():
    slow = small_curve(lr=0.003, epochs=50)
    fast = small_curve(lr=0.1, epochs=50)
    assert slow[0]["correction_rms"] < fast[0]["correction_rms"]

def test_depth_builds():
    for d in (1, 2, 3):
        rows = small_curve(depth=d, epochs=50)
        assert rows[-1]["val"]["auc"] > 0.55

def test_summary_plateau_and_optimum():
    rows = small_curve()
    s = summarise_curve(rows)
    assert s["best_epoch_val"] in [r["epoch"] for r in rows]
    assert s["plateau_epochs_within_0.002"]
    assert s["post_optimum_val_degradation"] >= 0

def test_suppression_never_allowed():
    assert SUPPRESSION_ALLOWED is False

if __name__ == "__main__":
    for name, fn in sorted(dict(globals()).items()):
        if name.startswith("test_"):
            fn(); print("ok", name)
    print("6/6 passed")
