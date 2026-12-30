//! Matchgorithm pipeline parallelisation benchmark.
//! Every stage has a serial and a Rayon variant sharing the SAME fixed
//! chunk partition and ordered reduction, so results are bit-identical
//! by construction (asserted in tests and in the benchmark harness).
//! wgpu is modelled only: no GPU in this sandbox (/dev/dri absent),
//! typed closure, no GPU claim. See README for model assumptions.
use rayon::prelude::*;

pub const CHUNK: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Candidate {
    pub severity: f64,
    pub observed_coupling: f64,
    pub privilege: f64,
    pub evidence: f64,
    // EKF canonicalisation signals
    pub residual: f64,
    pub cov_trace: f64,
    pub drift: f64,
    pub anchors: f64,
    pub label: u8, // 0 FP, 1 TP, 2 engineering
}

pub fn gen_candidates(n: usize, seed: u64) -> Vec<Candidate> {
    let mut s = seed ^ 0x9e3779b97f4a7c15;
    let mut rnd = move || {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        (s >> 11) as f64 / (1u64 << 53) as f64
    };
    (0..n)
        .map(|_| {
            let residual = rnd() * 0.4;
            let cov = rnd() * 0.2;
            let a = (-3.0 * residual - 2.0 * cov).exp();
            let true_coupling = rnd();
            let observed = a * true_coupling + (1.0 - a) * rnd();
            let severity = rnd();
            let privilege = rnd();
            let evidence = rnd();
            let score =
                2.2 * true_coupling + 1.1 * severity + 0.7 * evidence - 0.9 * privilege - 1.15;
            let p = 1.0 / (1.0 + (-score).exp());
            let label = if rnd() < p {
                1
            } else if rnd() < 0.3 {
                2
            } else {
                0
            };
            Candidate {
                severity,
                observed_coupling: observed,
                privilege,
                evidence,
                residual,
                cov_trace: cov,
                drift: rnd() * 0.5,
                anchors: 4.0 + (rnd() * 28.0).floor(),
                label,
            }
        })
        .collect()
}

/// EKF feature stage: quaternion propagation + decontaminated coupling.
/// Per-item independent map. Returns feature matrix rows (d=9) + label.
pub fn ekf_features_one(c: &Candidate) -> [f64; 9] {
    // nominal quaternion from drift angle about a fixed axis, propagated
    // through 8 substeps (error-state style), hemisphere-canonicalised.
    let half = c.drift * 0.5;
    let (mut w, mut x, mut y, mut z) = (
        half.cos(),
        half.sin() * 0.577,
        half.sin() * 0.577,
        half.sin() * 0.577,
    );
    for _ in 0..8 {
        let d = c.drift / 16.0;
        let (dw, dx, dy, dz) = (d.cos(), d.sin() * 0.577, d.sin() * 0.577, d.sin() * 0.577);
        let nw = w * dw - x * dx - y * dy - z * dz;
        let nx = w * dx + x * dw + y * dz - z * dy;
        let ny = w * dy - x * dz + y * dw + z * dx;
        let nz = w * dz + x * dy - y * dx + z * dw;
        let norm = (nw * nw + nx * nx + ny * ny + nz * nz).sqrt();
        w = nw / norm;
        x = nx / norm;
        y = ny / norm;
        z = nz / norm;
    }
    if w < 0.0 {
        w = -w;
        x = -x;
        y = -y;
        z = -z;
    } // double cover
    let a = (-3.0 * c.residual - 2.0 * c.cov_trace).exp().max(0.05);
    let decontaminated = ((c.observed_coupling - (1.0 - a) * 0.5) / a).clamp(0.0, 1.0);
    [
        c.severity,
        decontaminated,
        c.privilege,
        c.evidence,
        c.residual,
        c.cov_trace,
        (2.0 * w.acos().abs()),
        c.anchors / 32.0,
        x * x + y * y + z * z,
    ]
}

pub fn ekf_serial(cs: &[Candidate]) -> Vec<[f64; 9]> {
    cs.iter().map(ekf_features_one).collect()
}
pub fn ekf_rayon(cs: &[Candidate]) -> Vec<[f64; 9]> {
    cs.par_iter().map(ekf_features_one).collect()
}

/// Softmax GD full-batch gradient. Fixed chunk partition; chunk partials
/// reduced in chunk order in BOTH variants => bit-identical.
pub fn softmax_grad_chunk(x: &[[f64; 9]], labels: &[u8], w: &[[f64; 3]; 9]) -> [[f64; 3]; 9] {
    let mut g = [[0.0f64; 3]; 9];
    for (row, &lab) in x.iter().zip(labels) {
        let mut logits = [0.0f64; 3];
        for d in 0..9 {
            for k in 0..3 {
                logits[k] += row[d] * w[d][k];
            }
        }
        let m = logits.iter().cloned().fold(f64::MIN, f64::max);
        let mut p = [0.0f64; 3];
        let mut sum = 0.0;
        for k in 0..3 {
            p[k] = (logits[k] - m).exp();
            sum += p[k];
        }
        for k in 0..3 {
            let err = p[k] / sum - if lab as usize == k { 1.0 } else { 0.0 };
            for d in 0..9 {
                g[d][k] += row[d] * err;
            }
        }
    }
    g
}

pub fn softmax_train(
    x: &[[f64; 9]],
    labels: &[u8],
    epochs: usize,
    parallel: bool,
) -> [[f64; 3]; 9] {
    let mut w = [[0.0f64; 3]; 9];
    let n_chunks = x.len().div_ceil(CHUNK);
    for _ in 0..epochs {
        let partials: Vec<[[f64; 3]; 9]> = if parallel {
            (0..n_chunks)
                .into_par_iter()
                .map(|ci| {
                    let lo = ci * CHUNK;
                    let hi = ((ci + 1) * CHUNK).min(x.len());
                    softmax_grad_chunk(&x[lo..hi], &labels[lo..hi], &w)
                })
                .collect()
        } else {
            (0..n_chunks)
                .map(|ci| {
                    let lo = ci * CHUNK;
                    let hi = ((ci + 1) * CHUNK).min(x.len());
                    softmax_grad_chunk(&x[lo..hi], &labels[lo..hi], &w)
                })
                .collect()
        };
        let mut g = [[0.0f64; 3]; 9];
        for p in &partials {
            for d in 0..9 {
                for k in 0..3 {
                    g[d][k] += p[d][k];
                }
            }
        }
        let lr = 0.5 / x.len() as f64;
        for d in 0..9 {
            for k in 0..3 {
                w[d][k] -= lr * g[d][k];
            }
        }
    }
    w
}

pub fn softmax_probs(x: &[[f64; 9]], w: &[[f64; 3]; 9], parallel: bool) -> Vec<[f64; 3]> {
    let one = |row: &[f64; 9]| {
        let mut logits = [0.0f64; 3];
        for d in 0..9 {
            for k in 0..3 {
                logits[k] += row[d] * w[d][k];
            }
        }
        let m = logits.iter().cloned().fold(f64::MIN, f64::max);
        let mut p = [0.0f64; 3];
        let mut sum = 0.0;
        for k in 0..3 {
            p[k] = (logits[k] - m).exp();
            sum += p[k];
        }
        [p[0] / sum, p[1] / sum, p[2] / sum]
    };
    if parallel {
        x.par_iter().map(one).collect()
    } else {
        x.iter().map(one).collect()
    }
}

/// Boosting: nominal-correction stumps. Rounds are inherently sequential;
/// within a round the (feature x threshold) split search is parallel,
/// best-split chosen by ordered scan over candidate list => identical.
pub fn boosting_train(
    x: &[[f64; 9]],
    y: &[f64],
    rounds: usize,
    lr: f64,
    parallel: bool,
) -> Vec<(usize, f64, f64, f64)> {
    let mut pred = vec![0.0f64; x.len()];
    let mut stumps = Vec::new();
    let thresholds: Vec<f64> = (1..16).map(|i| i as f64 / 16.0).collect();
    for _ in 0..rounds {
        let resid: Vec<f64> = y.iter().zip(&pred).map(|(a, b)| a - b).collect();
        let cands: Vec<(usize, f64)> = (0..9)
            .flat_map(|d| thresholds.iter().map(move |&t| (d, t)))
            .collect();
        let eval = |&(d, t): &(usize, f64)| -> (f64, f64, f64) {
            // fixed chunk partial sums, ordered
            let (mut sl, mut nl, mut sr, mut nr) = (0.0, 0.0, 0.0, 0.0);
            for ci in 0..x.len().div_ceil(CHUNK) {
                let lo = ci * CHUNK;
                let hi = ((ci + 1) * CHUNK).min(x.len());
                let (mut csl, mut cnl, mut csr, mut cnr) = (0.0, 0.0, 0.0, 0.0);
                for i in lo..hi {
                    if x[i][d] <= t {
                        csl += resid[i];
                        cnl += 1.0;
                    } else {
                        csr += resid[i];
                        cnr += 1.0;
                    }
                }
                sl += csl;
                nl += cnl;
                sr += csr;
                nr += cnr;
            }
            if nl == 0.0 || nr == 0.0 {
                return (f64::MAX, 0.0, 0.0);
            }
            let (ml, mr) = (sl / nl, sr / nr);
            (-(sl * ml + sr * mr), ml, mr) // maximise gain = minimise this
        };
        let scored: Vec<(f64, f64, f64)> = if parallel {
            cands.par_iter().map(eval).collect()
        } else {
            cands.iter().map(eval).collect()
        };
        let mut best = 0usize;
        for i in 1..scored.len() {
            if scored[i].0 < scored[best].0 {
                best = i;
            }
        }
        let (d, t) = cands[best];
        let (_, ml, mr) = scored[best];
        for i in 0..x.len() {
            pred[i] += lr * if x[i][d] <= t { ml } else { mr };
        }
        stumps.push((d, t, ml, mr));
    }
    stumps
}

/// CP-SAT-shaped exact selection per pool (branch and bound, budget +
/// cardinality + risk cap). Pools independent => parallel across pools,
/// ordered collect => identical selections.
pub fn select_pool(
    util: &[f64],
    cost: &[f64],
    risk: &[f64],
    budget: f64,
    cap: usize,
    risk_cap: f64,
) -> Vec<usize> {
    #[allow(clippy::too_many_arguments)]
    fn bb(
        i: usize,
        util: &[f64],
        cost: &[f64],
        risk: &[f64],
        budget: f64,
        cap: usize,
        risk_cap: f64,
        cur: &mut Vec<usize>,
        cur_u: f64,
        cur_c: f64,
        cur_r: f64,
        suffix: &[f64],
        best: &mut Vec<usize>,
        best_u: &mut f64,
    ) {
        if cur_u + suffix[i] <= *best_u {
            return;
        }
        if i == util.len() {
            if cur_u > *best_u {
                *best_u = cur_u;
                *best = cur.clone();
            }
            return;
        }
        if cur.len() < cap && cur_c + cost[i] <= budget && cur_r + risk[i] <= risk_cap {
            cur.push(i);
            bb(
                i + 1,
                util,
                cost,
                risk,
                budget,
                cap,
                risk_cap,
                cur,
                cur_u + util[i],
                cur_c + cost[i],
                cur_r + risk[i],
                suffix,
                best,
                best_u,
            );
            cur.pop();
        }
        bb(
            i + 1,
            util,
            cost,
            risk,
            budget,
            cap,
            risk_cap,
            cur,
            cur_u,
            cur_c,
            cur_r,
            suffix,
            best,
            best_u,
        );
    }
    let mut suffix = vec![0.0; util.len() + 1];
    for i in (0..util.len()).rev() {
        suffix[i] = suffix[i + 1] + util[i].max(0.0);
    }
    let (mut best, mut best_u) = (Vec::new(), f64::MIN);
    bb(
        0,
        util,
        cost,
        risk,
        budget,
        cap,
        risk_cap,
        &mut Vec::new(),
        0.0,
        0.0,
        0.0,
        &suffix,
        &mut best,
        &mut best_u,
    );
    best
}

pub fn select_all(pools: &[(Vec<f64>, Vec<f64>, Vec<f64>)], parallel: bool) -> Vec<Vec<usize>> {
    let one = |p: &(Vec<f64>, Vec<f64>, Vec<f64>)| select_pool(&p.0, &p.1, &p.2, 6.0, 10, 1.2);
    if parallel {
        pools.par_iter().map(one).collect()
    } else {
        pools.iter().map(one).collect()
    }
}

/// Monte Carlo robustness: antithetic paths, fixed chunks, ordered
/// reduction of chunk sums => bit-identical mean.
pub fn mc_chunk(seed: u64, paths: usize, util: &[f64]) -> f64 {
    let mut s = seed ^ 0x2545f4914f6cdd1d;
    let mut total = 0.0;
    for _ in 0..paths / 2 {
        let mut acc = 0.0;
        let mut acc_anti = 0.0;
        for &u in util {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            let r = (s >> 11) as f64 / (1u64 << 53) as f64;
            acc += u * r;
            acc_anti += u * (1.0 - r);
        }
        total += (acc + acc_anti) * 0.5;
    }
    total
}

pub fn mc_mean(util: &[f64], total_paths: usize, parallel: bool) -> f64 {
    let chunk_paths = 8192usize;
    let n_chunks = total_paths.div_ceil(chunk_paths);
    let partials: Vec<f64> = if parallel {
        (0..n_chunks)
            .into_par_iter()
            .map(|ci| mc_chunk(0xC0FFEE + ci as u64, chunk_paths, util))
            .collect()
    } else {
        (0..n_chunks)
            .map(|ci| mc_chunk(0xC0FFEE + ci as u64, chunk_paths, util))
            .collect()
    };
    let mut sum = 0.0;
    for p in &partials {
        sum += p;
    }
    sum / (n_chunks * chunk_paths / 2) as f64
}

/// Modelled wgpu time. UNCALIBRATED: assumed discrete-GPU class figures,
/// stated in README. No GPU present; this is a crossover model only.
pub struct GpuModel {
    pub tflops: f64,
    pub gbps: f64,
    pub launch_us: f64,
    pub dispatch_us: f64,
}
pub const GPU_MODEL: GpuModel = GpuModel {
    tflops: 10.0,
    gbps: 500.0,
    launch_us: 8.0,
    dispatch_us: 4.0,
};
impl GpuModel {
    pub fn seconds(&self, flops: f64, bytes: f64, dispatches: usize) -> f64 {
        let compute = flops / (self.tflops * 1e12);
        let memory = bytes / (self.gbps * 1e9);
        compute.max(memory) + dispatches as f64 * (self.launch_us + self.dispatch_us) * 1e-6
    }
}

/// Lane C extension (2026-12-30): size-threshold policy for when Rayon pays,
/// measured on this host (4 vCPU shared, contention-labelled) by
/// src/bin/threshold_bench.rs — see evidence/threshold_bench.txt.
/// EKF: Rayon lost at every n<=4000 (0.50–0.92x) and won at every n>=8000
/// (1.10–1.65x). MC: lost at 8192 (0.88x) and 16384 (0.19x, 2 chunks only),
/// won at every paths>=32768 (1.22–4.25x); 32768 = 4 chunks of 8192, i.e.
/// one chunk per thread on a 4-thread pool. Softmax (10 epochs): lost at
/// every n<=50000 (0.64–0.98x), won at 200000 (1.19x).
/// Policy is host-specific: re-measure before carrying thresholds to
/// another host. Either branch is bit-identical by the crate's ordered-
/// reduction construction, so the policy changes speed only, never answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage { Ekf, Mc, Softmax }
pub fn parallel_recommended(stage: Stage, n: usize) -> bool {
    match stage {
        Stage::Ekf => n >= 8_000,
        Stage::Mc => n >= 32_768,
        Stage::Softmax => n >= 200_000,
    }
}
