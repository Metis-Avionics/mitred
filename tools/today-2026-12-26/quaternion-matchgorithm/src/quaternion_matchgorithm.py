"""Quaternion-EKF canonical features inside mitred-matchgorithm (prototype).

Question: do orientation/uncertainty features from the quaternion EKF
canonicalisation layer (frame-alignment residual, orientation covariance
trace, geodesic drift from reference frame, anchor count) improve the
matchgorithm stack -- softmax (gradient descent), gradient boosting,
CP-SAT-shaped exact selection -- over the incumbent feature set, on
held-out synthetic candidates, with calibration measured not assumed?

Synthetic ground truth: a candidate is a true positive with probability
depending on incumbent signals AND on frame alignment quality: coupling
evidence gathered in a badly aligned facet frame is corrupted, so the
same observed coupling means less. That is the mechanism the EKF features
are supposed to expose. A shuffled-feature control and an
orientation-irrelevant scenario guard against dimension-count gains and
overclaiming. Suppression is never an output: scores rank and select
for verification, they do not suppress findings.
"""
import json, math, random, itertools

SUPPRESSION_ALLOWED = False

# ---------- data ----------
def gen(n, seed, orientation_matters=True):
    rng = random.Random(seed)
    rows = []
    for i in range(n):
        severity = rng.random()
        privilege = rng.choice([0.0, 0.5, 1.0])      # anon / non-admin / admin
        evidence = rng.random()
        # EKF canonicalisation outputs
        residual = abs(rng.gauss(0, 0.55))           # alignment residual (rad-ish)
        cov_trace = abs(rng.gauss(0.02, 0.03))       # orientation uncertainty
        drift = abs(rng.gauss(0, 0.5))               # geodesic drift from ref frame
        anchors = rng.randint(2, 9)
        align_quality = math.exp(-2.5 * residual) * math.exp(-8 * cov_trace)
        true_coupling = rng.random()
        # observed coupling is corrupted by misalignment: pulled toward noise
        observed_coupling = align_quality * true_coupling + (1 - align_quality) * rng.random()
        if orientation_matters:
            logit = (-2.2 + 2.4 * severity + 2.6 * true_coupling
                     - 1.1 * privilege + 1.3 * evidence)
        else:
            logit = (-2.2 + 2.4 * severity + 2.6 * observed_coupling
                     - 1.1 * privilege + 1.3 * evidence)
        p = 1 / (1 + math.exp(-logit))
        y = 1 if rng.random() < p else 0
        rows.append(dict(id=i, y=y, severity=severity, privilege=privilege,
                         evidence=evidence, coupling=observed_coupling,
                         residual=residual, cov_trace=cov_trace, drift=drift,
                         anchors=anchors, cost=1 + int(4 * rng.random()),
                         group=rng.randint(0, 11)))
    return rows

INCUMBENT = ["severity", "coupling", "privilege", "evidence"]
QUAT = ["residual", "cov_trace", "drift", "anchors"]
# interaction the EKF layer makes available: coupling discounted by alignment
def feats(row, names):
    out = [row[k] for k in names]
    if "residual" in names:
        # EKF decontamination: observed = a*true + (1-a)*noise, noise mean 0.5,
        # so the canonical layer hands over the corrected coupling estimate
        # and its uncertainty, not just raw residuals.
        a = max(0.05, math.exp(-2.5 * row["residual"]) * math.exp(-8 * row["cov_trace"]))
        out.append(min(1.5, max(-0.5, (row["coupling"] - (1 - a) * 0.5) / a)))
        out.append(row["coupling"] * row["cov_trace"])
    return out

def standardise(train, rows, names):
    Xtr = [feats(r, names) for r in train]
    d = len(Xtr[0])
    mu = [sum(x[j] for x in Xtr) / len(Xtr) for j in range(d)]
    sd = [max(1e-9, math.sqrt(sum((x[j] - mu[j]) ** 2 for x in Xtr) / len(Xtr))) for j in range(d)]
    return [[(x[j] - mu[j]) / sd[j] for j in range(d)] for x in (feats(r, names) for r in rows)]

# ---------- softmax (binary) by full-batch gradient descent ----------
def train_softmax(X, y, epochs=300, lr=0.5, l2=1e-3):
    d = len(X[0]); w = [0.0] * d; b = 0.0; n = len(X)
    for ep in range(epochs):
        gw = [0.0] * d; gb = 0.0
        for x, yi in zip(X, y):
            z = b + sum(wj * xj for wj, xj in zip(w, x))
            p = 1 / (1 + math.exp(-z)); e = p - yi
            for j in range(d): gw[j] += e * x[j]
            gb += e
        step = lr / (1 + ep * 0.01)
        for j in range(d): w[j] -= step * (gw[j] / n + l2 * w[j])
        b -= step * gb / n
    return w, b

def predict_softmax(model, X, temp=1.0):
    w, b = model
    return [1 / (1 + math.exp(-(b + sum(wj * xj for wj, xj in zip(w, x))) / temp)) for x in X]

# ---------- gradient boosting of decision stumps ----------
def train_gbdt(X, y, rounds=160, lr=0.15):
    d = len(X[0]); base = math.log((sum(y) + 1) / (len(y) - sum(y) + 1))
    F = [base] * len(X); stumps = []
    # candidate thresholds: deciles per feature
    thresholds = []
    for j in range(d):
        vals = sorted(x[j] for x in X)
        thresholds.append([vals[int(q * (len(vals) - 1))] for q in (0.25, 0.5, 0.75)])
    for _ in range(rounds):
        resid = [yi - 1 / (1 + math.exp(-f)) for yi, f in zip(y, F)]
        best = None
        for j in range(d):
            for t in thresholds[j]:
                for sgn in (1, -1):
                    # leaf values: mean residual each side (Newton-ish, damped)
                    num_l = den_l = num_r = den_r = 0.0
                    for x, r, f in zip(X, resid, F):
                        p = 1 / (1 + math.exp(-f)); h = max(p * (1 - p), 1e-3)
                        if sgn * x[j] <= sgn * t: num_l += r; den_l += h
                        else: num_r += r; den_r += h
                    if den_l == 0 or den_r == 0: continue
                    vl, vr = num_l / (den_l + 1.0), num_r / (den_r + 1.0)
                    gain = num_l * vl + num_r * vr
                    if best is None or gain > best[0]:
                        best = (gain, j, t, sgn, vl, vr)
        _, j, t, sgn, vl, vr = best
        stumps.append((j, t, sgn, vl, vr))
        for i, x in enumerate(X):
            F[i] += lr * (vl if sgn * x[j] <= sgn * t else vr)
    return base, stumps, lr

def predict_gbdt(model, X):
    base, stumps, lr = model; out = []
    for x in X:
        f = base + lr * sum(vl if sgn * x[j] <= sgn * t else vr for j, t, sgn, vl, vr in stumps)
        out.append(1 / (1 + math.exp(-f)))
    return out

# ---------- metrics / calibration ----------
def metrics(p, y):
    n = len(y); eps = 1e-12
    nll = -sum(yi * math.log(max(pi, eps)) + (1 - yi) * math.log(max(1 - pi, eps))
               for pi, yi in zip(p, y)) / n
    brier = sum((pi - yi) ** 2 for pi, yi in zip(p, y)) / n
    # AUC
    pos = [pi for pi, yi in zip(p, y) if yi]; neg = [pi for pi, yi in zip(p, y) if not yi]
    auc = sum(1.0 if a > b else 0.5 if a == b else 0.0 for a in pos for b in neg) / (len(pos) * len(neg))
    # ECE, 10 bins
    ece = 0.0
    for b in range(10):
        idx = [i for i, pi in enumerate(p) if b / 10 <= pi < (b + 1) / 10 or (b == 9 and pi == 1.0)]
        if idx:
            ece += len(idx) / n * abs(sum(p[i] for i in idx) / len(idx)
                                       - sum(y[i] for i in idx) / len(idx))
    return dict(nll=round(nll, 4), brier=round(brier, 4), auc=round(auc, 4), ece=round(ece, 4))

def fit_temperature(p_logits, y):
    best = min((0.3, 0.5, 0.7, 0.85, 1.0, 1.2, 1.5, 2.0, 3.0),
               key=lambda t: metrics([1 / (1 + math.exp(-z / t)) for z in p_logits], y)["nll"])
    return best

# ---------- CP-SAT-shaped exact selection ----------
def select_exact(items, budget, max_card):
    """Maximise sum predicted utility s.t. cost<=budget, cardinality,
    at most one per group (pairwise exclusion). Exact branch and bound --
    the shape CP-SAT would solve; hard constraints never traded for score."""
    items = sorted(items, key=lambda it: -it["utility"] / it["cost"])
    best = {"utility": -1, "sel": []}
    suffix = [0.0] * (len(items) + 1)
    for i in range(len(items) - 1, -1, -1):
        suffix[i] = suffix[i + 1] + max(0.0, items[i]["utility"])
    def rec(i, cost, sel, util, groups):
        if util + suffix[i] <= best["utility"]: return
        if i == len(items):
            if util > best["utility"]: best.update(utility=util, sel=list(sel))
            return
        it = items[i]
        if cost + it["cost"] <= budget and len(sel) < max_card and it["group"] not in groups:
            sel.append(it); groups.add(it["group"])
            rec(i + 1, cost + it["cost"], sel, util + it["utility"], groups)
            sel.pop(); groups.discard(it["group"])
        rec(i + 1, cost, sel, util, groups)
    rec(0, 0, [], 0.0, set())
    return best

def run_scenario(orientation_matters, seed=20261226):
    rows = gen(2400, seed, orientation_matters)
    train, val, test = rows[:1200], rows[1200:1600], rows[1600:]
    ytr = [r["y"] for r in train]; yva = [r["y"] for r in val]; yte = [r["y"] for r in test]
    # shuffled control: quaternion features permuted across rows (same dims, no signal)
    rng = random.Random(seed + 1)
    shuffled = [dict(r) for r in rows]
    for k in QUAT:
        vals = [r[k] for r in rows]; rng.shuffle(vals)
        for r, v in zip(shuffled, vals): r[k] = v
    sh_train, sh_val, sh_test = shuffled[:1200], shuffled[1200:1600], shuffled[1600:]

    configs = {
        "incumbent": (INCUMBENT, train, val, test),
        "incumbent+quaternion-ekf": (INCUMBENT + QUAT, train, val, test),
        "incumbent+shuffled-control": (INCUMBENT + QUAT, sh_train, sh_val, sh_test),
    }
    out = {}
    for name, (names, tr, va, te) in configs.items():
        Xtr = standardise(tr, tr, names); Xva = standardise(tr, va, names); Xte = standardise(tr, te, names)
        sm = train_softmax(Xtr, ytr)
        w, b = sm
        logits_va = [b + sum(wj * xj for wj, xj in zip(w, x)) for x in Xva]
        temp = fit_temperature(logits_va, yva)
        p_sm = predict_softmax(sm, Xte, temp)
        gb = train_gbdt(Xtr, ytr)
        p_gb = predict_gbdt(gb, Xte)
        # exact selection on a bounded candidate pool from test, utility = p,
        # realised value = y; budget/cardinality/group-exclusion hard
        # bounded exact-solver grammar (as in valley.rs), many pools aggregated
        agg = dict(predicted_utility=0.0, realised_tp=0, selected=0, cost=0, pools=0)
        for start in range(0, len(test) - 27, 28):
            pool = test[start:start + 28]
            items = [dict(id=r["id"], utility=p, cost=r["cost"], group=r["group"], y=r["y"])
                     for r, p in zip(pool, p_sm[start:start + 28])]
            sel = select_exact(items, budget=25, max_card=10)
            agg["predicted_utility"] += sel["utility"]
            agg["realised_tp"] += sum(it["y"] for it in sel["sel"])
            agg["selected"] += len(sel["sel"])
            agg["cost"] += sum(it["cost"] for it in sel["sel"])
            agg["pools"] += 1
        sel = agg
        out[name] = dict(
            softmax=metrics(p_sm, yte), temperature=temp,
            gbdt=metrics(p_gb, yte),
            selection=dict(predicted_utility=round(sel["predicted_utility"], 3),
                           realised_tp=sel["realised_tp"],
                           selected=sel["selected"], cost=sel["cost"],
                           pools=sel["pools"]),
            suppression_allowed=SUPPRESSION_ALLOWED)
    return out

if __name__ == "__main__":
    result = {
        "orientation_matters": run_scenario(True),
        "orientation_irrelevant": run_scenario(False),
        "calibration_state": "UNCALIBRATED_SYNTHETIC_FIXTURE",
        "suppression_allowed": SUPPRESSION_ALLOWED,
    }
    print(json.dumps(result, indent=2))
