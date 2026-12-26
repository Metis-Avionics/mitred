"""Nominal-correction gradient boosting: epochs x shrinkage x depth.

Question (Leo): gradient boosting is nominal corrections over several
hundred or thousand epochs before it maps the point of least resistance
and stability. Previous pack ran 160 stumps at lr=0.15 -- that regime
was never tested. This sweeps lr {0.003..0.1} x depth {1,2,3} to
thousands of trees on the same quaternion-EKF synthetic mechanism,
with held-out NLL/ECE/AUC curves, early stopping on validation,
correction-magnitude decay, prediction churn, and multi-seed stability
of the optimum. Softmax GD epoch curve is the comparator.

UNCALIBRATED synthetic fixture; suppression_allowed=false; learner
remains parked behind corpus gate. Local only.
"""
import json, math, sys, time
from pathlib import Path
import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[2] /
                       "quaternion-matchgorithm-2026-12-26" / "src"))
from quaternion_matchgorithm import gen, feats, INCUMBENT, QUAT

def metrics(p, y):
    p = np.asarray(p, float); y = np.asarray(y, float); n = len(y)
    eps = 1e-12
    nll = -np.mean(y * np.log(np.maximum(p, eps)) +
                   (1 - y) * np.log(np.maximum(1 - p, eps)))
    brier = np.mean((p - y) ** 2)
    order = np.argsort(p); ranks = np.empty(n); ranks[order] = np.arange(1, n + 1)
    # average ranks for ties
    sp = p[order]; i = 0
    r_sorted = ranks[order]
    while i < n:
        j = i
        while j + 1 < n and sp[j + 1] == sp[i]:
            j += 1
        if j > i:
            r_sorted[i:j + 1] = r_sorted[i:j + 1].mean()
        i = j + 1
    ranks[order] = r_sorted
    npos, nneg = y.sum(), n - y.sum()
    auc = (ranks[y == 1].sum() - npos * (npos + 1) / 2) / (npos * nneg)
    bins = np.minimum((p * 10).astype(int), 9)
    ece = 0.0
    for b in range(10):
        m = bins == b
        if m.any():
            ece += m.mean() * abs(p[m].mean() - y[m].mean())
    return dict(nll=round(float(nll), 4), brier=round(float(brier), 4),
                auc=round(float(auc), 4), ece=round(float(ece), 4))

SUPPRESSION_ALLOWED = False
CHECKPOINTS = [10, 25, 50, 100, 200, 300, 500, 750, 1000, 1500, 2000,
               3000, 4000, 5000]
MAX_EPOCHS = {0.003: 5000, 0.01: 3000, 0.03: 1500, 0.1: 500}

def matrix(rows, names):
    return np.array([feats(r, names) for r in rows], dtype=np.float64)

def bin_codes(Xtr, X, bins=16):
    edges = []
    codes = []
    for j in range(Xtr.shape[1]):
        e = np.unique(np.quantile(Xtr[:, j], np.linspace(0, 1, bins + 1)[1:-1]))
        edges.append(e)
        codes.append(np.searchsorted(e, X[:, j]))
    return np.array(codes, dtype=np.int64).T, edges  # n x d, values 0..bins-1

class HistGBDT:
    """Newton-leaf histogram GBDT, log-loss, lambda leaf shrinkage."""
    def __init__(self, depth=2, lr=0.01, lam=1.0, min_leaf=20, bins=16):
        self.depth, self.lr, self.lam = depth, lr, lam
        self.min_leaf, self.bins = min_leaf, bins

    def _split(self, C, idx, g, h):
        d = C.shape[1]; B = self.bins
        codes = (C[idx] + np.arange(d) * B).ravel()
        gw = np.repeat(g[idx], d); hw = np.repeat(h[idx], d)
        G = np.bincount(codes, weights=gw, minlength=d * B).reshape(d, B)
        H = np.bincount(codes, weights=hw, minlength=d * B).reshape(d, B)
        N = np.bincount(codes, minlength=d * B).reshape(d, B)
        GL = np.cumsum(G, axis=1)[:, :-1]; HL = np.cumsum(H, axis=1)[:, :-1]
        NL = np.cumsum(N, axis=1)[:, :-1]
        GT, HT, NT = G.sum(1, keepdims=True), H.sum(1, keepdims=True), N.sum(1, keepdims=True)
        GR, HR, NR = GT - GL, HT - HL, NT - NL
        with np.errstate(divide="ignore", invalid="ignore"):
            gain = GL**2 / (HL + self.lam) + GR**2 / (HR + self.lam) \
                   - GT**2 / (HT + self.lam)
        gain[(NL < self.min_leaf) | (NR < self.min_leaf)] = -np.inf
        flat = int(np.argmax(gain))
        if not np.isfinite(gain.flat[flat]) or gain.flat[flat] <= 0:
            return None
        j, t = divmod(flat, B - 1)
        return j, t  # left: code <= t

    def _build(self, C, idx, g, h, depth):
        leaf = -g[idx].sum() / (h[idx].sum() + self.lam)
        if depth == 0 or len(idx) < 2 * self.min_leaf:
            return ("leaf", leaf)
        s = self._split(C, idx, g, h)
        if s is None:
            return ("leaf", leaf)
        j, t = s
        left = idx[C[idx, j] <= t]; right = idx[C[idx, j] > t]
        if len(left) == 0 or len(right) == 0:
            return ("leaf", leaf)
        return ("node", j, t,
                self._build(C, left, g, h, depth - 1),
                self._build(C, right, g, h, depth - 1))

    def _apply(self, tree, C, idx, out):
        if tree[0] == "leaf":
            out[idx] = tree[1]; return
        _, j, t, l, r = tree
        m = C[idx, j] <= t
        self._apply(l, C, idx[m], out)
        self._apply(r, C, idx[~m], out)

    def fit_curve(self, Ctr, ytr, eval_sets, max_epochs, checkpoints):
        """eval_sets: dict name -> (C, y). Returns curve rows at checkpoints."""
        base = math.log((ytr.sum() + 1) / (len(ytr) - ytr.sum() + 1))
        Ftr = np.full(len(ytr), base)
        Fev = {k: np.full(len(y), base) for k, (C, y) in eval_sets.items()}
        prev_p = {k: None for k in eval_sets}
        rows = []
        ck = set(c for c in checkpoints if c <= max_epochs)
        corr_rms_window = []
        for epoch in range(1, max_epochs + 1):
            p = 1 / (1 + np.exp(-Ftr))
            g = p - ytr; h = np.maximum(p * (1 - p), 1e-4)
            tree = self._build(Ctr, np.arange(len(ytr)), g, h, self.depth)
            upd = np.zeros(len(ytr)); self._apply(tree, Ctr, np.arange(len(ytr)), upd)
            Ftr += self.lr * upd
            corr_rms_window.append(float(np.sqrt(np.mean((self.lr * upd) ** 2))))
            for k, (C, y) in eval_sets.items():
                u = np.zeros(len(y)); self._apply(tree, C, np.arange(len(y)), u)
                Fev[k] += self.lr * u
            if epoch in ck:
                row = {"epoch": epoch,
                       "correction_rms": round(float(np.mean(corr_rms_window)), 6),
                       "grad_rms": round(float(np.sqrt(np.mean(g ** 2))), 6)}
                corr_rms_window = []
                for k, (C, y) in eval_sets.items():
                    p_ev = 1 / (1 + np.exp(-Fev[k]))
                    m = metrics(p_ev.tolist(), y.tolist())
                    row[k] = m
                    if prev_p[k] is not None:
                        row[k + "_churn"] = round(float(np.mean(np.abs(p_ev - prev_p[k]))), 6)
                    prev_p[k] = p_ev
                rows.append(row)
        return rows

def softmax_curve(Xtr, ytr, Xva, yva, Xte, yte, epochs=3000):
    mu, sd = Xtr.mean(0), np.maximum(Xtr.std(0), 1e-9)
    Ztr, Zva, Zte = (Xtr - mu) / sd, (Xva - mu) / sd, (Xte - mu) / sd
    w = np.zeros(Xtr.shape[1]); b = 0.0; rows = []
    ck = set(CHECKPOINTS)
    for ep in range(1, epochs + 1):
        p = 1 / (1 + np.exp(-(Ztr @ w + b))); e = p - ytr
        step = 0.5 / (1 + ep * 0.01)
        w -= step * (Ztr.T @ e / len(ytr) + 1e-3 * w); b -= step * e.mean()
        if ep in ck:
            rows.append({"epoch": ep,
                         "val": metrics((1/(1+np.exp(-(Zva@w+b)))).tolist(), yva.tolist()),
                         "test": metrics((1/(1+np.exp(-(Zte@w+b)))).tolist(), yte.tolist())})
    return rows

def split_data(seed, n=6000):
    rows = gen(n, seed, True)
    a, b = int(n * 0.6), int(n * 0.6) + int(n / 6)
    tr, va, te = rows[:a], rows[a:b], rows[b:]
    names = INCUMBENT + QUAT
    Xtr, Xva, Xte = matrix(tr, names), matrix(va, names), matrix(te, names)
    ytr = np.array([r["y"] for r in tr], float)
    yva = np.array([r["y"] for r in va], float)
    yte = np.array([r["y"] for r in te], float)
    Ctr, _ = bin_codes(Xtr, Xtr); Cva, _ = bin_codes(Xtr, Xva); Cte, _ = bin_codes(Xtr, Xte)
    return (Xtr, Xva, Xte, Ctr, Cva, Cte, ytr, yva, yte)

def summarise_curve(rows):
    val = [(r["epoch"], r["val"]["nll"]) for r in rows]
    best_ep, best_nll = min(val, key=lambda t: t[1])
    last = rows[-1]
    plateau = [e for e, n in val if n <= best_nll + 0.002]
    # least-resistance point: first epoch after which val gain per
    # doubling of epochs stays below 0.001 NLL
    lr_point = None
    for i in range(len(val) - 1):
        if val[i][1] - val[i + 1][1] < 0.001 and val[i][0] >= 100:
            lr_point = val[i][0]; break
    best_row = next(r for r in rows if r["epoch"] == best_ep)
    return {"best_epoch_val": best_ep, "best_val_nll": best_nll,
            "test_at_best": best_row["test"], "val_at_best": best_row["val"],
            "final_epoch": last["epoch"], "final_val_nll": last["val"]["nll"],
            "final_test": last["test"],
            "post_optimum_val_degradation": round(last["val"]["nll"] - best_nll, 4),
            "plateau_epochs_within_0.002": plateau,
            "least_resistance_epoch": lr_point,
            "correction_rms_first": rows[0]["correction_rms"],
            "correction_rms_last": last["correction_rms"]}

def main():
    t0 = time.time()
    Xtr, Xva, Xte, Ctr, Cva, Cte, ytr, yva, yte = split_data(20261226)
    eval_sets = {"val": (Cva, yva), "test": (Cte, yte)}
    sweep = {}
    for depth in (1, 2, 3):
        for lr, max_ep in MAX_EPOCHS.items():
            model = HistGBDT(depth=depth, lr=lr)
            rows = model.fit_curve(Ctr, ytr, eval_sets, max_ep, CHECKPOINTS)
            sweep[f"depth{depth}_lr{lr}"] = {"summary": summarise_curve(rows),
                                             "curve": rows}
            print(f"depth{depth} lr{lr}: {sweep[f'depth{depth}_lr{lr}']['summary']}",
                  flush=True)
    sm = softmax_curve(Xtr, ytr, Xva, yva, Xte, yte)
    print("softmax", sm[-1], flush=True)

    # multi-seed stability: nominal (depth2 lr0.01), slow (depth2 lr0.003),
    # aggressive (depth3 lr0.1), previous-pack shape (depth1 lr0.1 ~ stumps)
    stability = {}
    for label, depth, lr in [("nominal_d2_lr0.01", 2, 0.01),
                             ("slow_d2_lr0.003", 2, 0.003),
                             ("aggressive_d3_lr0.1", 3, 0.1),
                             ("stump_d1_lr0.1", 1, 0.1)]:
        per_seed = []
        for seed in (20261226, 7, 99, 12345, 555):
            _, _, _, sCtr, sCva, sCte, sytr, syva, syte = split_data(seed)
            rows = HistGBDT(depth=depth, lr=lr).fit_curve(
                sCtr, sytr, {"val": (sCva, syva), "test": (sCte, syte)},
                MAX_EPOCHS[lr], CHECKPOINTS)
            per_seed.append(summarise_curve(rows))
        best_eps = [s["best_epoch_val"] for s in per_seed]
        stability[label] = {
            "best_epochs": best_eps,
            "best_epoch_median": float(np.median(best_eps)),
            "test_nll_at_best_mean": round(float(np.mean(
                [s["test_at_best"]["nll"] for s in per_seed])), 4),
            "test_nll_at_best_sd": round(float(np.std(
                [s["test_at_best"]["nll"] for s in per_seed])), 4),
            "test_ece_at_best_mean": round(float(np.mean(
                [s["test_at_best"]["ece"] for s in per_seed])), 4),
            "post_optimum_degradation_mean": round(float(np.mean(
                [s["post_optimum_val_degradation"] for s in per_seed])), 4),
            "per_seed": per_seed}
        print(label, stability[label]["best_epochs"],
              stability[label]["test_nll_at_best_mean"], flush=True)

    result = {"sweep": sweep, "softmax_curve": sm, "stability": stability,
              "data": {"train": 3600, "val": 1000, "test": 1400,
                       "features": "incumbent+quaternion-ekf (10)"},
              "calibration_state": "UNCALIBRATED_SYNTHETIC_FIXTURE",
              "suppression_allowed": SUPPRESSION_ALLOWED,
              "wall_seconds": round(time.time() - t0, 1)}
    out = Path(__file__).resolve().parents[1] / "evidence" / "run.json"
    out.write_text(json.dumps(result, indent=2))
    print("wrote", out, "wall", result["wall_seconds"])

if __name__ == "__main__":
    main()
