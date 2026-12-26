//! Round-three cluster/PCA/softmax/boosting analysis (Leo
//! 2026-12-19 02:31–02:39 GMT). Uses the existing toolkit:
//! mitred-matchgorithm k-means (real, k-means++) and GBDT
//! (real, pure Rust). kNN, softmax and random forest do not
//! exist in source — softmax is implemented here in-example
//! (10 lines, not a crate), kNN/RF recorded absent.
//! Usage: cluster_pca <crates-root>
use mitred_analysis::hypergraph::{HyperedgeKind, build_hypergraph};
use mitred_matchgorithm::{boosting, kmeans};
use std::collections::BTreeMap;

fn softmax(scores: &[f64], temperature: f64) -> Vec<f64> {
    let max = scores.iter().cloned().fold(f64::MIN, f64::max);
    let exps: Vec<f64> = scores
        .iter()
        .map(|s| ((s - max) / temperature).exp())
        .collect();
    let sum: f64 = exps.iter().sum();
    exps.iter().map(|e| e / sum).collect()
}

fn main() {
    let root = std::env::args().nth(1).expect("root arg");
    let graph = build_hypergraph(std::path::Path::new(&root)).expect("hypergraph builds");
    // Features: lnH3, lnH2, degree, loc/1000, fan_in, fan_out.
    let raw: Vec<Vec<f64>> = graph
        .scores
        .iter()
        .map(|s| {
            vec![
                (1.0 + s.hypergraph_resolved).ln(),
                (1.0 + s.hypergraph).ln(),
                s.pairwise_degree as f64,
                s.loc as f64 / 1000.0,
                s.fan_in as f64,
                s.fan_out as f64,
            ]
        })
        .collect();
    let dims = 6;
    let n = raw.len() as f64;
    let means: Vec<f64> = (0..dims)
        .map(|d| raw.iter().map(|r| r[d]).sum::<f64>() / n)
        .collect();
    let sds: Vec<f64> = (0..dims)
        .map(|d| {
            (raw.iter().map(|r| (r[d] - means[d]).powi(2)).sum::<f64>() / n)
                .sqrt()
                .max(1e-9)
        })
        .collect();
    let points: Vec<Vec<f64>> = raw
        .iter()
        .map(|r| (0..dims).map(|d| (r[d] - means[d]) / sds[d]).collect())
        .collect();

    // --- Clusters at stated resolution k=6 (matchgorithm k-means).
    let params = kmeans::KMeansParams::new(6, 20261220).expect("params");
    let fit = kmeans::fit(&points, &params).expect("fit");
    println!(
        "kmeans k=6 inertia={:.1} iterations={} converged={}",
        fit.inertia, fit.iterations, fit.converged
    );
    // Auth-span participation per module (bare-name hyperedges).
    let mut auth_count: BTreeMap<&str, usize> = BTreeMap::new();
    for e in &graph.hyperedges {
        if e.kind == HyperedgeKind::AuthSpan {
            for m in &e.modules {
                *auth_count.entry(m.as_str()).or_default() += 1;
            }
        }
    }
    for c in 0..6 {
        let members: Vec<usize> = (0..points.len())
            .filter(|&i| fit.assignments[i] == c)
            .collect();
        if members.is_empty() {
            println!("cluster {c}: empty");
            continue;
        }
        let mut crates: BTreeMap<&str, usize> = BTreeMap::new();
        for &i in &members {
            let top = graph.scores[i].path.split('/').next().unwrap_or("?");
            *crates.entry(top).or_default() += 1;
        }
        let mut crate_list: Vec<_> = crates.into_iter().collect();
        crate_list.sort_by_key(|(_, v)| std::cmp::Reverse(*v));
        let mean_h3: f64 = members
            .iter()
            .map(|&i| graph.scores[i].hypergraph_resolved)
            .sum::<f64>()
            / members.len() as f64;
        let auth: usize = members
            .iter()
            .map(|&i| {
                auth_count
                    .get(graph.scores[i].path.as_str())
                    .copied()
                    .unwrap_or(0)
            })
            .sum();
        let mut top: Vec<usize> = members.clone();
        top.sort_by(|&a, &b| {
            graph.scores[b]
                .hypergraph_resolved
                .partial_cmp(&graph.scores[a].hypergraph_resolved)
                .unwrap()
        });
        println!(
            "cluster {c}: size={} meanH3={:.1} auth_span_touches={} crates={:?}",
            members.len(),
            mean_h3,
            auth,
            &crate_list[..crate_list.len().min(3)]
        );
        for &i in top.iter().take(3) {
            println!(
                "    H3={:.1} {}",
                graph.scores[i].hypergraph_resolved, graph.scores[i].path
            );
        }
    }

    // --- PCA: covariance power iteration with deflation.
    let mut cov = vec![vec![0.0; dims]; dims];
    for p in &points {
        for i in 0..dims {
            for j in 0..dims {
                cov[i][j] += p[i] * p[j] / n;
            }
        }
    }
    let total_var: f64 = (0..dims).map(|i| cov[i][i]).sum();
    let names = ["lnH3", "lnH2", "degree", "loc", "fan_in", "fan_out"];
    let mut work = cov.clone();
    for comp in 0..3 {
        let mut v = vec![1.0; dims];
        for _ in 0..200 {
            let mut w = vec![0.0; dims];
            for i in 0..dims {
                for j in 0..dims {
                    w[i] += work[i][j] * v[j];
                }
            }
            let norm = w.iter().map(|x| x * x).sum::<f64>().sqrt().max(1e-12);
            v = w.iter().map(|x| x / norm).collect();
        }
        let lambda: f64 = (0..dims)
            .map(|i| v[i] * (0..dims).map(|j| work[i][j] * v[j]).sum::<f64>())
            .sum();
        println!(
            "PC{} variance_explained={:.3} loadings={}",
            comp + 1,
            lambda / total_var,
            names
                .iter()
                .zip(&v)
                .map(|(nm, x)| format!("{nm}:{x:+.2}"))
                .collect::<Vec<_>>()
                .join(" ")
        );
        for i in 0..dims {
            for j in 0..dims {
                work[i][j] -= lambda * v[i] * v[j];
            }
        }
    }

    // --- Softmax grading of arm candidates (Leo's pipeline head).
    let arm_scores: [f64; 4] = [401.01, 155.87, 129.94, 108.34]; // H3 collections/items/login/permissions
    let probs = softmax(
        &arm_scores
            .iter()
            .map(|s| (1.0 + s).ln())
            .collect::<Vec<_>>(),
        0.5,
    );
    println!(
        "softmax arm probabilities (T=0.5, lnH3): hypergraph={:.3} pairwise={:.3} loc={:.3} random={:.3}",
        probs[0], probs[1], probs[2], probs[3]
    );

    // --- Boosting residual correction, holdout discipline:
    // predict lnH3 from [degree, loc, fan_in, fan_out, lnH2];
    // deterministic every-3rd holdout; GBDT vs mean baseline.
    let (mut train_x, mut train_y, mut test_x, mut test_y) = (vec![], vec![], vec![], vec![]);
    for (i, s) in graph.scores.iter().enumerate() {
        let x = vec![
            s.pairwise_degree as f64,
            s.loc as f64 / 1000.0,
            s.fan_in as f64,
            s.fan_out as f64,
            (1.0 + s.hypergraph).ln(),
        ];
        let y = (1.0 + s.hypergraph_resolved).ln();
        if i % 3 == 0 {
            test_x.push(x);
            test_y.push(y);
        } else {
            train_x.push(x);
            train_y.push(y);
        }
    }
    let mean_y = train_y.iter().sum::<f64>() / train_y.len() as f64;
    let base_mse = test_y.iter().map(|y| (y - mean_y).powi(2)).sum::<f64>() / test_y.len() as f64;
    let bp = boosting::BoostParams::build(50, 0.3, 20261220).expect("boost params");
    let model = boosting::train(&train_x, &train_y, &bp).expect("train");
    let gbdt_mse = test_x
        .iter()
        .zip(&test_y)
        .map(|(x, y)| (y - model.predict(x)).powi(2))
        .sum::<f64>()
        / test_y.len() as f64;
    println!(
        "boosting holdout MSE: mean-baseline={:.4} gbdt={:.4} (train={} test={})",
        base_mse,
        gbdt_mse,
        train_y.len(),
        test_y.len()
    );

    // --- Quaternion/octonion evaluation, numeric.
    // Quaternion rotation preserves norm exactly like any
    // orthogonal rotation; it adds no structure for real
    // feature vectors. Octonion multiplication is
    // non-associative: (ab)c != a(bc) in general, so composed
    // rotations are order-ambiguous — a defect for path maths.
    let q = [0.5f64, 0.5, 0.5, 0.5]; // unit quaternion
    let v = [1.0f64, 2.0, 3.0];
    // q * (0,v) * q^-1 via Hamilton product.
    let mul = |a: [f64; 4], b: [f64; 4]| {
        [
            a[0] * b[0] - a[1] * b[1] - a[2] * b[2] - a[3] * b[3],
            a[0] * b[1] + a[1] * b[0] + a[2] * b[3] - a[3] * b[2],
            a[0] * b[2] - a[1] * b[3] + a[2] * b[0] + a[3] * b[1],
            a[0] * b[3] + a[1] * b[2] - a[2] * b[1] + a[3] * b[0],
        ]
    };
    let rotated = mul(mul(q, [0.0, v[0], v[1], v[2]]), [q[0], -q[1], -q[2], -q[3]]);
    let norm_before = v.iter().map(|x| x * x).sum::<f64>().sqrt();
    let norm_after = rotated[1..].iter().map(|x| x * x).sum::<f64>().sqrt();
    println!(
        "quaternion rotation norm: before={:.6} after={:.6} (preserved, as any orthogonal rotation)",
        norm_before, norm_after
    );
    // Octonion associator check with basis units e1,e2,e4 via
    // Cayley-Dickson from quaternions: (a,b)(c,d)=(ac-d*b, da+bc*).
    type Oct = ([f64; 4], [f64; 4]);
    let conj = |a: [f64; 4]| [a[0], -a[1], -a[2], -a[3]];
    let omul = |x: Oct, y: Oct| -> Oct {
        let (a, b) = x;
        let (c, d) = y;
        let ac = mul(a, c);
        let db = mul(conj(d), b);
        let da = mul(d, a);
        let bc = mul(b, conj(c));
        (
            [ac[0] - db[0], ac[1] - db[1], ac[2] - db[2], ac[3] - db[3]],
            [da[0] + bc[0], da[1] + bc[1], da[2] + bc[2], da[3] + bc[3]],
        )
    };
    let e1: Oct = ([0.0, 1.0, 0.0, 0.0], [0.0; 4]);
    let e2: Oct = ([0.0, 0.0, 1.0, 0.0], [0.0; 4]);
    let e4: Oct = ([0.0; 4], [1.0, 0.0, 0.0, 0.0]);
    let lhs = omul(omul(e1, e2), e4);
    let rhs = omul(e1, omul(e2, e4));
    let assoc = (lhs
        .0
        .iter()
        .zip(&rhs.0)
        .map(|(a, b)| (a - b).powi(2))
        .sum::<f64>()
        + lhs
            .1
            .iter()
            .zip(&rhs.1)
            .map(|(a, b)| (a - b).powi(2))
            .sum::<f64>())
    .sqrt();
    println!(
        "octonion associator |(e1 e2)e4 - e1(e2 e4)| = {:.3} (non-zero: composition order-ambiguous)",
        assoc
    );
}
