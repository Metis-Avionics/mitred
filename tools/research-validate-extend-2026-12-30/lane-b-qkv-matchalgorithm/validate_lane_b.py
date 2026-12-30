"""Lane B new validation — stdlib only (math, random, json, time).

A. QKV harder drift: 4 heads, angles 2.2-2.8 rad, anchor noise 0.04,
   12 anchors/head; shuffled-anchor negative control must be refused by
   held-out residual gate; cost = fold vs naive full-cache rewrite.
   Extension: per-head residual gating vs global gate.
B. Matchgorithm larger fixture (n=6000): softmax incumbent vs +EKF vs
   +shuffled control vs +uncertainty-weighted extension; exact
   (CP-SAT-shaped B&B) vs greedy selection.
C. Boosting (stdlib histogram stumps, depth-1): lr x epochs budget
   invariance at new points, a break point, and a plateau early-stop
   extension.

UNCALIBRATED synthetic fixtures; suppression_allowed=False.
"""
import json, math, random, time
from pathlib import Path

SUPPRESSION_ALLOWED = False
OUT = Path(__file__).resolve().parent

# ============================== A. QKV ==============================
def qmul(a, b):
    aw, ax, ay, az = a; bw, bx, by, bz = b
    return (aw*bw-ax*bx-ay*by-az*bz, aw*bx+ax*bw+ay*bz-az*by,
            aw*by-ax*bz+ay*bw+az*bx, aw*bz+ax*by-ay*bx+az*bw)
def qconj(q): return (q[0], -q[1], -q[2], -q[3])
def q_axis(axis, angle):
    n = math.sqrt(sum(x*x for x in axis)); s = math.sin(angle/2)
    return tuple([math.cos(angle/2)] + [x/n*s for x in axis])
def rot_blocks(X, q):
    return [[v for j in range(0, len(row), 4)
             for v in qmul(q, tuple(row[j:j+4]))] for row in X]
def rot_blocks_perblock(X, qs):
    return [[v for bi, j in enumerate(range(0, len(row), 4))
             for v in qmul(qs[bi], tuple(row[j:j+4]))] for row in X]
def estimate_q(X, Y):
    cand = []
    for x, y in zip(X, Y):
        for j in range(0, len(x), 4):
            xb = x[j:j+4]; den = sum(v*v for v in xb)
            if den < 1e-12: continue
            c = qmul(tuple(y[j:j+4]), qconj(tuple(xb)))
            cand.append(tuple(v/den for v in c))
    ref = cand[0]; sx = [0.0]*4
    for c in cand:
        if sum(a*b for a, b in zip(c, ref)) < 0: c = tuple(-v for v in c)
        for i in range(4): sx[i] += c[i]
    m = [v/len(cand) for v in sx]; n = math.sqrt(sum(v*v for v in m))
    q = tuple(v/n for v in m)
    return q if q[0] >= 0 else tuple(-v for v in q)
def resid_rmse(X, Y, q):
    Yc = rot_blocks(Y, qconj(q)); s = 0.0; cnt = 0
    for a, b in zip(Yc, X):
        for u, v in zip(a, b): s += (u-v)**2; cnt += 1
    return math.sqrt(s/cnt)
def attention_out(Q, K, V):
    d = len(Q[0]); scale = 1/math.sqrt(d); outs = []
    for q in Q:
        logits = [sum(a*b for a, b in zip(q, k))*scale for k in K]
        mx = max(logits); w = [math.exp(x-mx) for x in logits]; sw = sum(w)
        outs.append([sum(wi/sw*V[t][j] for t, wi in enumerate(w))
                     for j in range(d)])
    return outs
def cosine_rows(A, B):
    vals = []
    for a, b in zip(A, B):
        na = math.sqrt(sum(x*x for x in a)); nb = math.sqrt(sum(x*x for x in b))
        vals.append(sum(x*y for x, y in zip(a, b))/(na*nb))
    return sum(vals)/len(vals)
def top1(Q, K, targets):
    hit = 0
    for q, t in zip(Q, targets):
        logits = [sum(a*b for a, b in zip(q, k)) for k in K]
        if max(range(len(K)), key=lambda i: logits[i]) == t: hit += 1
    return hit/len(Q)

def part_a():
    rng = random.Random(20261230)
    heads, d, n_tok, n_q = 4, 64, 192, 48
    angles = [2.2, 2.6, 2.8, 2.4]
    centres = []
    for _ in range(32):
        c = [rng.gauss(0, 1) for _ in range(d)]
        nrm = math.sqrt(sum(x*x for x in c)); centres.append([x/nrm for x in c])
    base_idx = [rng.randrange(32) for _ in range(n_tok)]
    K0 = []
    for ci in base_idx:
        row = [centres[ci][j] + 0.35*rng.gauss(0, 1) for j in range(d)]
        nrm = math.sqrt(sum(x*x for x in row)); K0.append([x/nrm for x in row])
    V0 = [[rng.gauss(0, 1) for _ in range(d)] for _ in range(n_tok)]
    targets = [rng.randrange(n_tok) for _ in range(n_q)]
    Q0 = [[8.0*(K0[t][j] + 0.05*rng.gauss(0, 1)) for j in range(d)] for t in targets]
    oracle = attention_out(Q0, K0, V0)
    gate = 0.05; noise = 0.04; n_anchor = 12  # gate = original pack's gate
    per_head = []; plain_cos = []; canon_cos = []; plain_top1 = []; canon_top1 = []
    shuffled_resids = []; accepted = []
    for h in range(heads):
        q_true = q_axis([rng.gauss(0, 1) for _ in range(3)], angles[h])
        Kd = rot_blocks(K0, q_true); Vd = rot_blocks(V0, q_true)
        idx = rng.sample(range(n_tok), n_anchor)
        X = [K0[i] for i in idx]
        Y = [[v + noise*rng.gauss(0, 1) for v in Kd[i]] for i in idx]
        q_est = estimate_q(X, Y)
        hidx = rng.sample(range(n_tok), 32)
        held = resid_rmse([K0[i] for i in hidx], [Kd[i] for i in hidx], q_est)
        ok = held <= gate; accepted.append(ok)
        # shuffled-anchor negative control
        perm = list(range(n_anchor)); rng.shuffle(perm)
        q_sh = estimate_q(X, [Y[p] for p in perm])
        shuffled_resids.append(resid_rmse([K0[i] for i in hidx],
                                          [Kd[i] for i in hidx], q_sh))
        Kc = rot_blocks(Kd, qconj(q_est)) if ok else Kd
        Vc = rot_blocks(Vd, qconj(q_est)) if ok else Vd
        plain_cos.append(cosine_rows(attention_out(Q0, Kd, Vd), oracle))
        canon_cos.append(cosine_rows(attention_out(Q0, Kc, Vc), oracle))
        plain_top1.append(top1(Q0, Kd, targets)); canon_top1.append(top1(Q0, Kc, targets))
        per_head.append(dict(head=h, angle_rad=angles[h], heldout_residual=round(held, 4),
                             accepted=ok, shuffled_heldout_residual=round(shuffled_resids[-1], 4),
                             plain_cosine=round(plain_cos[-1], 4),
                             canonical_cosine=round(canon_cos[-1], 4)))
    mean = lambda v: round(sum(v)/len(v), 4)
    cost = dict(
        naive_full_rewrite_bytes_touched=2*2*heads*n_tok*d*4,
        fold_bytes_touched=2*heads*n_q*d*4,
        descriptor_bytes_per_head_quaternion=16,
        descriptor_bytes_per_head_matrix=d*d*4)
    cost["fold_vs_rewrite_ratio"] = round(cost["naive_full_rewrite_bytes_touched"]
                                          / cost["fold_bytes_touched"], 2)
    # --- extension: per-head gating, head 3 has per-block (non-shared) drift
    rng2 = random.Random(777)
    qs_good = [q_axis([rng2.gauss(0, 1) for _ in range(3)], a) for a in (2.3, 2.5, 2.7)]
    block_qs = [q_axis([rng2.gauss(0, 1) for _ in range(3)], rng2.uniform(1.5, 3.0))
                for _ in range(d//4)]
    strategies = {"per_head_gate": [], "global_force_all": [], "global_refuse_all": []}
    head_resids = []
    for h in range(heads):
        if h < 3:
            Kd = rot_blocks(K0, qs_good[h]); Vd = rot_blocks(V0, qs_good[h])
        else:
            Kd = rot_blocks_perblock(K0, block_qs); Vd = rot_blocks_perblock(V0, block_qs)
        idx = rng2.sample(range(n_tok), n_anchor)
        X = [K0[i] for i in idx]
        Y = [[v + noise*rng2.gauss(0, 1) for v in Kd[i]] for i in idx]
        q_est = estimate_q(X, Y)
        hidx = rng2.sample(range(n_tok), 32)
        held = resid_rmse([K0[i] for i in hidx], [Kd[i] for i in hidx], q_est)
        head_resids.append(held)
        Kc_good = rot_blocks(Kd, qconj(q_est)); Vc_good = rot_blocks(Vd, qconj(q_est))
        strategies["per_head_gate"].append(
            cosine_rows(attention_out(Q0, Kc_good if held <= gate else Kd,
                                      Vc_good if held <= gate else Vd), oracle))
        strategies["global_force_all"].append(
            cosine_rows(attention_out(Q0, Kc_good, Vc_good), oracle))
        strategies["global_refuse_all"].append(
            cosine_rows(attention_out(Q0, Kd, Vd), oracle))
    global_mean_resid = sum(head_resids)/len(head_resids)
    ext = dict(head_heldout_residuals=[round(x, 4) for x in head_resids],
               global_mean_residual=round(global_mean_resid, 4),
               global_gate_would_accept_all=bool(global_mean_resid <= gate),
               cosine_by_strategy={k: mean(v) for k, v in strategies.items()},
               note="global gate accepts all (mean resid <= gate) incl. the "
                    "non-shared-drift head; per-head gate refuses only that head")
    return dict(heads=heads, d=d, tokens=n_tok, queries=n_q, angles_rad=angles,
                anchor_noise=noise, n_anchors_per_head=n_anchor, gate=gate,
                per_head=per_head, all_heads_accepted=all(accepted),
                shuffled_all_refused=all(r > gate for r in shuffled_resids),
                mean_plain_cosine=mean(plain_cos), mean_canonical_cosine=mean(canon_cos),
                mean_plain_top1=mean(plain_top1), mean_canonical_top1=mean(canon_top1),
                incumbent_do_nothing_cosine=mean(plain_cos),
                cost=cost, extension_per_head_gating=ext,
                suppression_allowed=SUPPRESSION_ALLOWED)

# ====================== B. Matchgorithm ======================
def gen(n, seed, orientation_matters=True):
    rng = random.Random(seed); rows = []
    for i in range(n):
        severity = rng.random(); privilege = rng.choice([0.0, 0.5, 1.0])
        evidence = rng.random()
        residual = abs(rng.gauss(0, 0.55)); cov_trace = abs(rng.gauss(0.02, 0.03))
        drift = abs(rng.gauss(0, 0.5)); anchors = rng.randint(2, 9)
        a = math.exp(-2.5*residual) * math.exp(-8*cov_trace)
        true_coupling = rng.random()
        observed = a*true_coupling + (1-a)*rng.random()
        src = true_coupling if orientation_matters else observed
        logit = -2.2 + 2.4*severity + 2.6*src - 1.1*privilege + 1.3*evidence
        p = 1/(1+math.exp(-logit)); y = 1 if rng.random() < p else 0
        rows.append(dict(id=i, y=y, severity=severity, privilege=privilege,
                         evidence=evidence, coupling=observed, residual=residual,
                         cov_trace=cov_trace, drift=drift, anchors=anchors,
                         cost=1+int(4*rng.random()), group=rng.randint(0, 11),
                         align=a))
    return rows
INCUMBENT = ["severity", "coupling", "privilege", "evidence"]
QUAT = ["residual", "cov_trace", "drift", "anchors"]
def feats(row, names):
    out = [row[k] for k in names if k != "uw"]
    if "residual" in names:
        a = max(0.05, row["align"])
        decont = min(1.5, max(-0.5, (row["coupling"] - (1-a)*0.5)/a))
        out.append(decont); out.append(row["coupling"]*row["cov_trace"])
        if "uw" in names:  # extension: uncertainty-weighted features
            out.append(a*decont); out.append(a)
    return out
def standardise(train, rows, names):
    Xtr = [feats(r, names) for r in train]; d = len(Xtr[0])
    mu = [sum(x[j] for x in Xtr)/len(Xtr) for j in range(d)]
    sd = [max(1e-9, math.sqrt(sum((x[j]-mu[j])**2 for x in Xtr)/len(Xtr)))
          for j in range(d)]
    return [[(x[j]-mu[j])/sd[j] for j in range(d)]
            for x in (feats(r, names) for r in rows)]
def train_softmax(X, y, epochs=200, lr=0.5, l2=1e-3):
    d = len(X[0]); w = [0.0]*d; b = 0.0; n = len(X)
    for ep in range(epochs):
        gw = [0.0]*d; gb = 0.0
        for x, yi in zip(X, y):
            z = b + sum(wj*xj for wj, xj in zip(w, x))
            p = 1/(1+math.exp(-z)); e = p - yi
            for j in range(d): gw[j] += e*x[j]
            gb += e
        step = lr/(1+ep*0.01)
        for j in range(d): w[j] -= step*(gw[j]/n + l2*w[j])
        b -= step*gb/n
    return w, b
def metrics(p, y):
    n = len(y); eps = 1e-12
    nll = -sum(yi*math.log(max(pi, eps)) + (1-yi)*math.log(max(1-pi, eps))
               for pi, yi in zip(p, y))/n
    brier = sum((pi-yi)**2 for pi, yi in zip(p, y))/n
    pos = [pi for pi, yi in zip(p, y) if yi]; neg = [pi for pi, yi in zip(p, y) if not yi]
    auc = sum(1.0 if a > b else 0.5 if a == b else 0.0
              for a in pos for b in neg)/(len(pos)*len(neg))
    ece = 0.0
    for bb in range(10):
        idx = [i for i, pi in enumerate(p)
               if bb/10 <= pi < (bb+1)/10 or (bb == 9 and pi == 1.0)]
        if idx: ece += len(idx)/n*abs(sum(p[i] for i in idx)/len(idx)
                                      - sum(y[i] for i in idx)/len(idx))
    return dict(nll=round(nll, 4), brier=round(brier, 4),
                auc=round(auc, 4), ece=round(ece, 4))
def select_exact(items, budget, max_card):
    items = sorted(items, key=lambda it: -it["utility"]/it["cost"])
    best = {"utility": -1.0, "sel": []}
    suffix = [0.0]*(len(items)+1)
    for i in range(len(items)-1, -1, -1):
        suffix[i] = suffix[i+1] + max(0.0, items[i]["utility"])
    def rec(i, cost, sel, util, groups):
        if util + suffix[i] <= best["utility"]: return
        if i == len(items):
            if util > best["utility"]: best.update(utility=util, sel=list(sel))
            return
        it = items[i]
        if cost+it["cost"] <= budget and len(sel) < max_card and it["group"] not in groups:
            sel.append(it); groups.add(it["group"])
            rec(i+1, cost+it["cost"], sel, util+it["utility"], groups)
            sel.pop(); groups.discard(it["group"])
        rec(i+1, cost, sel, util, groups)
    rec(0, 0, [], 0.0, set()); return best
def select_greedy(items, budget, max_card):
    sel = []; cost = 0; groups = set()
    for it in sorted(items, key=lambda it: -it["utility"]/it["cost"]):
        if cost+it["cost"] <= budget and len(sel) < max_card and it["group"] not in groups:
            sel.append(it); cost += it["cost"]; groups.add(it["group"])
    return {"utility": sum(it["utility"] for it in sel), "sel": sel}

def part_b():
    rows = gen(6000, 20261230, True)
    train, val, test = rows[:3000], rows[3000:4000], rows[4000:]
    ytr = [r["y"] for r in train]; yva = [r["y"] for r in val]; yte = [r["y"] for r in test]
    rng = random.Random(99)
    shuffled = [dict(r) for r in rows]
    for k in QUAT + ["align"]:
        vals = [r[k] for r in shuffled]; rng.shuffle(vals)
        for r, v in zip(shuffled, vals): r[k] = v
    configs = {
        "incumbent": (INCUMBENT, train, val, test),
        "incumbent+ekf": (INCUMBENT+QUAT, train, val, test),
        "incumbent+shuffled-control": (INCUMBENT+QUAT, shuffled[:3000],
                                       shuffled[3000:4000], shuffled[4000:]),
        "extension+uncertainty-weighted": (INCUMBENT+QUAT+["uw"], train, val, test),
    }
    out = {}; probs = {}
    for name, (names, tr, va, te) in configs.items():
        Xtr = standardise(tr, tr, names); Xva = standardise(tr, va, names)
        Xte = standardise(tr, te, names)
        w, b = train_softmax(Xtr, ytr)
        def probs_of(X):
            return [1/(1+math.exp(-(b+sum(wj*xj for wj, xj in zip(w, x)))))
                    for x in X]
        # temperature on validation only (coarse grid, as original)
        best_t, best_nll = 1.0, 1e9
        for t in (0.5, 0.7, 0.85, 1.0, 1.2, 1.5, 2.0):
            pv = [1/(1+math.exp(-math.log(p/(1-p))/t)) if 0 < p < 1 else p
                  for p in probs_of(Xva)]
            m = metrics(pv, yva)
            if m["nll"] < best_nll: best_nll, best_t = m["nll"], t
        pte = [1/(1+math.exp(-math.log(p/(1-p))/best_t)) if 0 < p < 1 else p
               for p in probs_of(Xte)]
        probs[name] = pte
        out[name] = dict(softmax=metrics(pte, yte), temperature=best_t,
                         suppression_allowed=SUPPRESSION_ALLOWED)
    # second-seed robustness for the headline comparison (compact)
    rows2 = gen(6000, 7, True)
    tr2, va2, te2 = rows2[:3000], rows2[3000:4000], rows2[4000:]
    rng2 = random.Random(100)
    sh2 = [dict(r) for r in rows2]
    for k in QUAT + ["align"]:
        vals = [r[k] for r in sh2]; rng2.shuffle(vals)
        for r, v in zip(sh2, vals): r[k] = v
    seed2 = {}
    for name, (names, trx, tex) in {
            "incumbent": (INCUMBENT, tr2, te2),
            "incumbent+ekf": (INCUMBENT+QUAT, tr2, te2),
            "incumbent+shuffled-control": (INCUMBENT+QUAT, sh2[:3000], sh2[4000:])}.items():
        Xtr = standardise(trx, trx, names); Xte = standardise(trx, tex, names)
        w, b = train_softmax(Xtr, [r["y"] for r in trx])
        pte = [1/(1+math.exp(-(b+sum(wj*xj for wj, xj in zip(w, x))))) for x in Xte]
        seed2[name] = metrics(pte, [r["y"] for r in te2])
    out["seed2_robustness"] = seed2
    # exact vs greedy on +ekf probabilities
    agg = {k: dict(predicted_utility=0.0, realised_tp=0, selected=0)
           for k in ("exact", "greedy")}
    pools = 0
    for start in range(0, len(test)-27, 28):
        pool = test[start:start+28]
        items = [dict(id=r["id"], utility=p, cost=r["cost"], group=r["group"], y=r["y"])
                 for r, p in zip(pool, probs["incumbent+ekf"][start:start+28])]
        for key, fn in (("exact", select_exact), ("greedy", select_greedy)):
            sel = fn(items, budget=25, max_card=10)
            agg[key]["predicted_utility"] += sel["utility"]
            agg[key]["realised_tp"] += sum(it["y"] for it in sel["sel"])
            agg[key]["selected"] += len(sel["sel"])
        pools += 1
    for k in agg: agg[k]["predicted_utility"] = round(agg[k]["predicted_utility"], 3)
    agg["pools"] = pools
    return dict(n_total=6000, train=3000, val=1000, test=2000, configs=out,
                selection_exact_vs_greedy=agg,
                shuffled_gain_nll=round(out["incumbent"]["softmax"]["nll"]
                                        - out["incumbent+shuffled-control"]["softmax"]["nll"], 4),
                ekf_gain_nll=round(out["incumbent"]["softmax"]["nll"]
                                   - out["incumbent+ekf"]["softmax"]["nll"], 4),
                extension_gain_over_ekf_nll=round(out["incumbent+ekf"]["softmax"]["nll"]
                    - out["extension+uncertainty-weighted"]["softmax"]["nll"], 4),
                calibration_state="UNCALIBRATED_SYNTHETIC_FIXTURE",
                suppression_allowed=SUPPRESSION_ALLOWED)

# ====================== C. Boosting ======================
def bin_codes(Xtr, X, bins=8):
    d = len(Xtr[0]); edges = []
    for j in range(d):
        vals = sorted(x[j] for x in Xtr)
        edges.append([vals[int(q*(len(vals)-1))] for q in
                      [i/bins for i in range(1, bins)]])
    def code(X):
        out = []
        for x in X:
            row = []
            for j in range(d):
                c = 0
                for e in edges[j]:
                    if x[j] > e: c += 1
                row.append(c)
            out.append(row)
        return out
    return code(Xtr), code(X), edges
def run_stumps(Xtr, ytr, evals, lr, max_epochs, checkpoints):
    """evals: name -> (codes, y). Histogram stumps, Newton leaves, lam=1."""
    Ctr, _ = Xtr; d = len(Ctr[0]); B = 8; n = len(ytr)
    base = math.log((sum(ytr)+1)/(n-sum(ytr)+1))
    Ftr = [base]*n
    Fev = {k: [base]*len(y) for k, (C, y) in evals.items()}
    rows = []
    for epoch in range(1, max_epochs+1):
        G = [0.0]*(d*B); H = [0.0]*(d*B); N = [0]*(d*B)
        grads = []
        for i in range(n):
            p = 1/(1+math.exp(-Ftr[i])); g = p-ytr[i]
            h = max(p*(1-p), 1e-4); grads.append((g, h))
            ci = Ctr[i]
            for j in range(d):
                idx = j*B+ci[j]; G[idx] += g; H[idx] += h; N[idx] += 1
        best = None
        for j in range(d):
            gl = hl = nl = 0.0
            GT = sum(G[j*B:(j+1)*B]); HT = sum(H[j*B:(j+1)*B]); NT = sum(N[j*B:(j+1)*B])
            for t in range(B-1):
                gl += G[j*B+t]; hl += H[j*B+t]; nl += N[j*B+t]
                gr, hr, nr = GT-gl, HT-hl, NT-nl
                if nl < 20 or nr < 20: continue
                gain = gl*gl/(hl+1.0) + gr*gr/(hr+1.0) - GT*GT/(HT+1.0)
                if best is None or gain > best[0]: best = (gain, j, t, gl, hl, gr, hr)
        if best is None or best[0] <= 0: break
        _, j, t, gl, hl, gr, hr = best
        vl = -gl/(hl+1.0); vr = -gr/(hr+1.0)
        for i in range(n): Ftr[i] += lr*(vl if Ctr[i][j] <= t else vr)
        for k, (C, y) in evals.items():
            F = Fev[k]
            for i in range(len(y)): F[i] += lr*(vl if C[i][j] <= t else vr)
        if epoch in checkpoints:
            row = {"epoch": epoch, "budget_lr_x_epochs": round(lr*epoch, 2)}
            for k, (C, y) in evals.items():
                row[k] = metrics([1/(1+math.exp(-f)) for f in Fev[k]], list(y))
            rows.append(row)
    return rows

def part_c():
    rows_all = gen(3600, 20261226, True)
    tr, va, te = rows_all[:2000], rows_all[2000:2800], rows_all[2800:]
    names = INCUMBENT + QUAT
    Xtr = [feats(r, names) for r in tr]; Xva = [feats(r, names) for r in va]
    Xte = [feats(r, names) for r in te]
    ytr = [r["y"] for r in tr]; yva = [r["y"] for r in va]; yte = [r["y"] for r in te]
    Ctr, _e, _ = bin_codes(Xtr, Xtr); Cva, _, _ = bin_codes(Xtr, Xva)
    Cte, _, _ = bin_codes(Xtr, Xte)
    # reuse binning consistently: recompute codes with same edges via helper
    _, _, edges = bin_codes(Xtr, Xtr)
    def code(X):
        out = []
        for x in X:
            row = []
            for j, e in enumerate(edges):
                c = 0
                for thr in e:
                    if x[j] > thr: c += 1
                row.append(c)
            out.append(row)
        return out
    Ctr, Cva, Cte = code(Xtr), code(Xva), code(Xte)
    evals = {"val": (Cva, yva), "test": (Cte, yte)}
    runs = {}
    specs = {  # two NEW budget-30 points + references + break candidates
        "lr0.02": (0.02, 2000, [500, 1000, 1500, 2000]),
        "lr0.06": (0.06, 700, [250, 500, 700]),
        "lr0.1_ref": (0.1, 300, [100, 300]),
        "lr0.5_break_candidate": (0.5, 100, [30, 60, 100]),
        "lr1.0_break_candidate": (1.0, 60, [30, 60]),
    }
    for label, (lr, mx, ck) in specs.items():
        runs[label] = run_stumps((Ctr, ytr), ytr, evals, lr, mx, set(ck))
    at30 = {}
    for label, target in (("lr0.02", 1500), ("lr0.06", 500), ("lr0.1_ref", 300),
                          ("lr0.5_break_candidate", 60), ("lr1.0_break_candidate", 30)):
        for r in runs[label]:
            if r["epoch"] == target:
                at30[label] = dict(epoch=target, budget=30,
                                   val_nll=r["val"]["nll"], test_nll=r["test"]["nll"])
    spread_new = None
    if "lr0.02" in at30 and "lr0.06" in at30:
        spread_new = round(abs(at30["lr0.02"]["val_nll"] - at30["lr0.06"]["val_nll"]), 4)
    # extension: plateau early-stop on a slow lr0.01 run
    ck = set(range(250, 3001, 250))
    slow = run_stumps((Ctr, ytr), ytr, evals, 0.01, 3000, ck)
    best_ep, best_row = None, None
    for r in slow:
        if best_row is None or r["val"]["nll"] < best_row["val"]["nll"]:
            best_ep, best_row = r["epoch"], r
    stop_ep, stop_row, prev = None, None, None
    for r in slow:
        if prev is not None and r["epoch"] >= 1000 and prev["val"]["nll"] - r["val"]["nll"] < 0.001:
            stop_ep, stop_row = r["epoch"], r; break
        prev = r
    eps = 0.002
    ext = dict(rule="stop when val NLL gain over previous 250-epoch checkpoint "
                    "< 0.001, at/after epoch 1000 (checkpoints every 250, lr 0.01)",
               epsilon_test_nll=eps, oracle_best_epoch=best_ep,
               oracle_best_test_nll=best_row["test"]["nll"] if best_row else None,
               stopped_epoch=stop_ep,
               stopped_test_nll=stop_row["test"]["nll"] if stop_row else None,
               stopped_val_nll=stop_row["val"]["nll"] if stop_row else None,
               test_nll_delta_vs_oracle=(round(stop_row["test"]["nll"]
                    - best_row["test"]["nll"], 4) if stop_row and best_row else None),
               epochs_saved_vs_3000_cap=(3000-stop_ep if stop_ep else None),
               compute_saved_pct_vs_cap=(round(100*(3000-stop_ep)/3000, 1)
                                         if stop_ep else None),
               within_epsilon=bool(stop_row and best_row and
                    abs(stop_row["test"]["nll"]-best_row["test"]["nll"]) <= eps),
               slow_curve=slow)
    return dict(algorithm="stdlib histogram stumps (depth-1), Newton leaves, "
                            "lam=1, min_leaf=20, 8 bins — NOT the original "
                            "numpy HistGBDT; pattern-level comparison only",
                train=2000, val=800, test=800, runs=runs,
                budget30_comparison=at30, budget30_spread_new_points_val_nll=spread_new,
                extension_plateau_early_stop=ext,
                calibration_state="UNCALIBRATED_SYNTHETIC_FIXTURE",
                suppression_allowed=SUPPRESSION_ALLOWED)

def main():
    t0 = time.time()
    result = {"part_a_qkv": part_a(), "part_b_matchgorithm": part_b(),
              "part_c_boosting": part_c(),
              "wall_seconds": round(time.time()-t0, 1),
              "suppression_allowed": SUPPRESSION_ALLOWED}
    (OUT / "evidence.json").write_text(json.dumps(result, indent=2))
    print(json.dumps({k: (v if k != "part_c_boosting" else
                          {kk: vv for kk, vv in v.items() if kk != "runs"})
                      for k, v in result.items()}, indent=2))
    print("wall", result["wall_seconds"])

if __name__ == "__main__":
    main()
