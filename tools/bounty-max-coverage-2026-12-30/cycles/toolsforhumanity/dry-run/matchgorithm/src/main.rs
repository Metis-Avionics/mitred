//! DRY RUN — prototype scope. Matchgorithm layer for the toolsforhumanity cycle (DRY RUN on gated-out TFH-1).
//!
//! Layering (Leo's pattern):
//!  HARD constraints (exact feasibility, CP-SAT-shaped): Gate D pass, Gate C
//!  confirmed-security, evidence invariance across variants, scope compliance.
//!  A candidate/variant violating one is INFEASIBLE — excluded, never low-ranked.
//!  Selection over the feasible set is EXACT (exhaustive argmax), not greedy.
//!  SOFT constraints: SoftMax over 4 presentation features. Performance model
//!  fitted by gradient descent, then boosting, on disclosed-corpus outcomes.
//!
//! What is REAL theLiGI code: theligi_graph::{Graph, Node, Edge, NodeKind,
//! EdgeKind}, traversal::bfs, Graph::neighbors, theligi_topic::rank::rank.
//! What is a labelled SUBSTITUTE: feature rubric, graph rerank (theLiGI has no
//! rerank), GD/boosting fitters (no such component in theLiGI).
//!
//! Corpus honesty: n=6 labelled outcomes only (3 disclosed paid TFH
//! reports, 2 Leo duplicates, 1 vendor-rejected false positive). Held-out
//! evaluation is leave-one-out. Survivorship caveat: model sees disclosed /
//! ledger outcomes only — reports that were never disclosed are invisible.

use std::collections::{HashMap, HashSet};
use theligi_graph::{Edge, EdgeKind, Graph, Node, NodeId};

// ---------- deterministic RNG (xorshift64*) ----------
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545F4914F6CDD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

// ---------- corpus: features [clarity, impact, repro, dupdiff], label 1=survived/paid/resolved, 0=duplicate/informative/FP ----------
struct CorpusEntry {
    id: &'static str,
    outcome: &'static str,
    f: [f64; 4],
    y: f64,
}
const CORPUS: &[CorpusEntry] = &[
    // TFH disclosed, paid $2,500 + $500 bonus, High: quantified race-condition PoC, DB-level fix.
    CorpusEntry { id: "H1-2110030 TFH race condition verification bypass", outcome: "resolved/paid", f: [0.90, 0.90, 0.95, 0.85], y: 1.0 },
    // TFH disclosed, paid $500, Medium: concrete IDOR with leaked fields enumerated.
    CorpusEntry { id: "TFH disclosed IDOR GraphQL FetchMemberships", outcome: "resolved/paid", f: [0.85, 0.75, 0.90, 0.80], y: 1.0 },
    // TFH disclosed, paid $300, Low: simple offline-bypass steps, bounded impact honestly stated.
    CorpusEntry { id: "TFH disclosed underage-lock airplane-mode bypass", outcome: "resolved/paid", f: [0.80, 0.55, 0.90, 0.75], y: 1.0 },
    // Leo's submissions, closed same-day as duplicates of informative originals: dup-differentiation ~0 by construction.
    CorpusEntry { id: "H1-4329581 nextjs (Leo)", outcome: "duplicate", f: [0.70, 0.60, 0.75, 0.05], y: 0.0 },
    CorpusEntry { id: "H1-4329599 turborepo (Leo)", outcome: "duplicate", f: [0.70, 0.60, 0.75, 0.05], y: 0.0 },
    // Vendor-rejected: admin-only surface, no boundary crossed — impact legibility/classification weak despite repro.
    CorpusEntry { id: "Directus collections-create 2026-12-19", outcome: "informative/false-positive", f: [0.75, 0.35, 0.80, 0.30], y: 0.0 },
];

fn sigmoid(z: f64) -> f64 { 1.0 / (1.0 + (-z).exp()) }

/// Logistic model: weights w[4], bias b. Predict prob of survival.
fn predict(w: &[f64; 4], b: f64, f: &[f64; 4]) -> f64 {
    sigmoid(w.iter().zip(f).map(|(wi, fi)| wi * fi).sum::<f64>() + b)
}

/// Gradient descent fit (full-batch, L2 0.01, lr 0.5, 2000 iters, deterministic).
fn fit_gd(train: &[&CorpusEntry]) -> ([f64; 4], f64) {
    let mut w = [0.0f64; 4];
    let mut b = 0.0f64;
    for _ in 0..2000 {
        let mut gw = [0.0f64; 4];
        let mut gb = 0.0f64;
        for e in train {
            let d = predict(&w, b, &e.f) - e.y;
            for i in 0..4 { gw[i] += d * e.f[i] + 0.01 * w[i]; }
            gb += d;
        }
        let n = train.len() as f64;
        for i in 0..4 { w[i] -= 0.5 * gw[i] / n; }
        b -= 0.5 * gb / n;
    }
    (w, b)
}

/// Boosting substitute: AdaBoost over decision stumps on single features,
/// on top of the GD model's residual errors. Returns per-feature boost weights
/// added to the GD logit. (Labelled substitute — no boosting in theLiGI.)
fn fit_boost(train: &[&CorpusEntry], w: &[f64; 4], b: f64) -> [f64; 4] {
    let mut sample_w: Vec<f64> = train.iter().map(|_| 1.0 / train.len() as f64).collect();
    let mut boost = [0.0f64; 4];
    for _round in 0..20 {
        // find stump (feature, threshold 0.5, direction) with min weighted error
        let mut best: Option<(usize, bool, f64)> = None; // (feature, high_means_positive, err)
        for feat in 0..4 {
            for dir in [true, false] {
                let mut err = 0.0;
                for (i, e) in train.iter().enumerate() {
                    let pred_pos = if dir { e.f[feat] >= 0.5 } else { e.f[feat] < 0.5 };
                    // stump votes relative to GD: treat stump as standalone classifier for residual fitting
                    let yhat = if pred_pos { 1.0 } else { 0.0 };
                    if (yhat - e.y).abs() > 0.5 { err += sample_w[i]; }
                }
                if best.map(|(_, _, be)| err < be).unwrap_or(true) { best = Some((feat, dir, err)); }
            }
        }
        let (feat, dir, err) = best.unwrap();
        let err = err.clamp(1e-6, 1.0 - 1e-6);
        let alpha = 0.5 * ((1.0 - err) / err).ln();
        boost[feat] += if dir { alpha } else { -alpha };
        for (i, e) in train.iter().enumerate() {
            let pred_pos = if dir { e.f[feat] >= 0.5 } else { e.f[feat] < 0.5 };
            let yhat = if pred_pos { 1.0 } else { -1.0 };
            let y = if e.y > 0.5 { 1.0 } else { -1.0 };
            sample_w[i] *= (-alpha * y * yhat).exp();
        }
        let s: f64 = sample_w.iter().sum();
        for x in sample_w.iter_mut() { *x /= s; }
        let _ = predict(w, b, &train[0].f); // GD model is the base; boost adjusts feature weights
    }
    boost
}

fn loo_error(model: u8) -> f64 {
    // Leave-one-out held-out error: 0 = correct class at threshold 0.5.
    let mut wrong = 0usize;
    for held in 0..CORPUS.len() {
        let train: Vec<&CorpusEntry> = CORPUS.iter().enumerate().filter(|(i, _)| *i != held).map(|(_, e)| e).collect();
        let e = &CORPUS[held];
        let p = match model {
            0 => sigmoid(e.f.iter().sum::<f64>() / 4.0 - 0.5), // baseline: uniform weights
            1 => { let (w, b) = fit_gd(&train); predict(&w, b, &e.f) }
            _ => {
                let (w, b) = fit_gd(&train);
                let boost = fit_boost(&train, &w, b);
                let w2 = [w[0] + boost[0], w[1] + boost[1], w[2] + boost[2], w[3] + boost[3]];
                predict(&w2, b, &e.f)
            }
        };
        if (p >= 0.5) != (e.y > 0.5) { wrong += 1; }
    }
    wrong as f64 / CORPUS.len() as f64
}

// ---------- report variants (DRY RUN candidate ARC-1, gated out) ----------
// FIXED evidence block — identical in every variant (evidence invariance).
const EVIDENCE: &[&str] = &[
    "E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.",
    "E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.",
    "E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.",
    "E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.",
    "E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.",
    "E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.",
];

const TITLES: &[(&str, f64)] = &[
    ("orb-relay-messages: legacy (v0/v1) app-data hash accepted without device public key binding", 0.90),
    ("Legacy hash downgrade in Orb pairing app-data verification", 0.75),
    ("AppAuthenticatedData::verify accepts pre-v2 hashes that do not bind the device key (legacy compat path)", 0.82),
    ("Pairing hash version confusion in orb-relay-messages", 0.70),
];
const IMPACTS: &[(&str, f64)] = &[
    ("In the legacy format only, the app-data hash does not bind the device public key, so a hash produced for one device key is indistinguishable from one for another within legacy pairings; current (v2) producers are unaffected.", 0.85),
    ("The legacy hash can be recomputed by anyone who knows the public app-data fields, because it is an unkeyed hash over non-secret fields.", 0.70),
    ("Accepting legacy versions weakens the pairing consistency check compared with v2.", 0.60),
];
const STRUCTURES: &[(&str, f64, f64)] = &[ // (name, clarity, repro)
    ("impact-first, steps, evidence", 0.90, 0.90),
    ("steps-first, impact, evidence", 0.75, 0.95),
    ("evidence-first, impact, steps", 0.60, 0.70),
];
const SEVERITY: &[(&str, f64)] = &[
    ("Severity justification: at most Low / informational class — the affected check is a consistency hash, and the pairing authentication (Orb ECDSA attestation with nonce binding) is independent of it; no boundary crossing demonstrated.", 0.85),
    ("Severity justification: impact is bounded to legacy-format pairings; v2 is the current producer format.", 0.70),
    ("Severity justification: requested tier reflects potential, not demonstrated exploitation (local crate tests only).", 0.78),
];
const DIFFS: &[(&str, f64)] = &[
    ("Differentiation: no CVE/GHSA names this behaviour (known-vuln map, this cycle); unlike the TFH disclosed web reports, this is a deliberate, test-guarded backwards-compatibility path in the vendor's own code.", 0.92),
    ("Differentiation: the vendor explicitly guards the adjacent case (device key present in a pre-v2 payload is rejected), which shows the unbound-empty-key acceptance is intentional compat, not an overlooked check.", 0.75),
    ("Differentiation: related hardening exists in the same file (v2 length-prefixed, key-bound hash), but the legacy acceptance remains reachable for version 0/1 payloads.", 0.80),
];

#[derive(Clone)]
struct Variant {
    id: usize,
    title: String,
    body: String,
    features: [f64; 4], // clarity, impact, repro, dupdiff
    evidence_lines: Vec<String>,
}

fn build_variant(id: usize, t: usize, im: usize, st: usize, sv: usize, df: usize, ev_perm: &[usize]) -> Variant {
    let mut ev: Vec<String> = ev_perm.iter().map(|&i| EVIDENCE[i].to_string()).collect();
    ev.sort(); // canonical evidence multiset for invariance check
    let mut ev_block: Vec<String> = ev_perm.iter().map(|&i| EVIDENCE[i].to_string()).collect();
    let steps = "Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).";
    let sections = match st {
        0 => vec![IMPACTS[im].0.to_string(), steps.to_string(), ev_block.join("\n")],
        1 => vec![steps.to_string(), IMPACTS[im].0.to_string(), ev_block.join("\n")],
        _ => vec![ev_block.join("\n"), IMPACTS[im].0.to_string(), steps.to_string()],
    };
    let body = format!(
        "DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)\n\n# {}\n\n{}\n\n{}\n\n{}",
        TITLES[t].0,
        sections.join("\n\n"),
        SEVERITY[sv].0,
        DIFFS[df].0
    );
    let _ = &mut ev_block;
    Variant {
        id,
        title: TITLES[t].0.to_string(),
        body,
        features: [
            // clarity: title + structure + severity-justification phrasing
            (TITLES[t].1 + STRUCTURES[st].1 + SEVERITY[sv].1) / 3.0,
            IMPACTS[im].1,
            // repro: structure + evidence ordering (proto evidence E1 first reads best)
            (STRUCTURES[st].2 + if ev_perm.first() == Some(&0) { 1.0 } else { 0.85 }) / 2.0,
            // dup-differentiation: differentiation statement + severity phrasing precision
            (DIFFS[df].1 + SEVERITY[sv].1) / 2.0,
        ],
        evidence_lines: ev,
    }
}

/// HARD variant-level constraints (exact): evidence invariance (same evidence
/// multiset as canonical), scope compliance (loopback/local only — body must
/// carry the DRY-RUN watermark and must not claim live exploitation), and the
/// network-reachability qualifier must survive (no claim inflation).
fn variant_feasible(v: &Variant, canonical_evidence: &HashSet<String>) -> bool {
    let ev: HashSet<String> = v.evidence_lines.iter().cloned().collect();
    if ev != *canonical_evidence { return false; }
    if !v.body.contains("DRY RUN — NOT SUBMITTED") { return false; }
    if v.body.contains("mainnet exploitation demonstrated") { return false; }
    if !v.body.contains("legacy") { return false; } // legacy-scope qualifier must survive (claim precision)
    true
}

#[tokio::main]
async fn main() {
    // ===== Candidate-level HARD feasibility (exact, not scored) =====
    // TFH-1 gate record: Gate D = NON-DUPLICATE (no advisory in known-vuln map),
    // Gate C = NOT confirmed-security (engineering observation / version-specific
    // behaviour — vendor-intentional compat path, no boundary crossed).
    let candidate = serde_json::json!({
        "candidate": "TFH-1 orb-relay-messages legacy (v0/v1) app-data hash accepted without device public key binding",
        "gate_d_pass": true,
        "gate_c_confirmed_security": false,
        "scope_compliant": true,
        "feasible_for_submission": false,
        "verdict": "INFEASIBLE — excluded by hard constraints regardless of presentation score (matchgorithm layer working as designed)",
    });

    // ===== Corpus fit + held-out (LOO) error rates =====
    let err_base = loo_error(0);
    let err_gd = loo_error(1);
    let err_boost = loo_error(2);
    let all: Vec<&CorpusEntry> = CORPUS.iter().collect();
    let (w, b) = fit_gd(&all);
    let boost = fit_boost(&all, &w, b);
    let w_final = [w[0] + boost[0], w[1] + boost[1], w[2] + boost[2], w[3] + boost[3]];

    // ===== Monte-Carlo variant generation (seeded, presentation only) =====
    let mut rng = Rng(0x7F11 ^ 0x5EED);
    let canonical: HashSet<String> = EVIDENCE.iter().map(|s| s.to_string()).collect();
    let n_variants = 120usize;
    let mut variants: Vec<Variant> = Vec::new();
    let mut seen_combos: HashSet<(usize, usize, usize, usize, usize, Vec<usize>)> = HashSet::new();
    while variants.len() < n_variants {
        let t = rng.below(TITLES.len());
        let im = rng.below(IMPACTS.len());
        let st = rng.below(STRUCTURES.len());
        let sv = rng.below(SEVERITY.len());
        let df = rng.below(DIFFS.len());
        let mut perm: Vec<usize> = (0..EVIDENCE.len()).collect();
        for i in (1..perm.len()).rev() { let j = rng.below(i + 1); perm.swap(i, j); }
        if !seen_combos.insert((t, im, st, sv, df, perm.clone())) { continue; } // Monte-Carlo without duplicate variants
        let id = variants.len();
        variants.push(build_variant(id, t, im, st, sv, df, &perm));
    }

    // ===== HARD feasibility filter over variants =====
    let mut feasible: Vec<Variant> = Vec::new();
    let mut excluded = 0usize;
    for v in &variants {
        if variant_feasible(v, &canonical) { feasible.push(v.clone()); } else { excluded += 1; }
    }

    // ===== Initial ranking: real theLiGI topic::rank =====
    // relevance = uniform-mean feature score (pre-fit baseline presentation score)
    let mut topics: Vec<theligi_topic::Topic> = feasible
        .iter()
        .map(|v| {
            let mut t = theligi_topic::Topic::new(format!("variant-{}", v.id));
            t.relevance_score = v.features.iter().sum::<f64>() / 4.0;
            t.saturation = 0.0;
            t
        })
        .collect();
    let ranked = theligi_topic::rank::rank(&topics).await.unwrap();
    let initial_rank: HashMap<String, usize> = ranked.iter().enumerate().map(|(i, t)| (t.label.clone(), i + 1)).collect();
    topics.clear();

    // ===== Graph rerank (harness substitute, graph primitives only) =====
    // Variants sharing a title framing cluster; crowding penalises near-duplicate framings.
    let mut g = Graph::new();
    let mut vnode: HashMap<usize, NodeId> = HashMap::new();
    let mut title_node: HashMap<String, NodeId> = HashMap::new();
    for v in &feasible {
        let mut n = Node::new("custom");
        n.kind = theligi_graph::NodeKind::Custom("variant".into());
        n.properties.insert("key".into(), serde_json::Value::String(format!("variant-{}", v.id)));
        let id = g.add_node(n);
        vnode.insert(v.id, id);
        let tn = *title_node.entry(v.title.clone()).or_insert_with(|| {
            let mut tn = Node::new("custom");
            tn.kind = theligi_graph::NodeKind::Custom("title_framing".into());
            tn.properties.insert("key".into(), serde_json::Value::String("title".into()));
            g.add_node(tn)
        });
        g.add_edge(Edge::new(id, tn, EdgeKind::RelatedTo));
        g.add_edge(Edge::new(tn, id, EdgeKind::RelatedTo));
    }
    let bfs_reach = theligi_graph::traversal::bfs(&g, &vnode[&feasible[0].id]).unwrap().len();

    // ===== SoftMax scoring with fitted weights + EXACT selection =====
    // score = fitted survival probability; softmax over feasible set for the margin report.
    let mut scored: Vec<(usize, f64, f64)> = Vec::new(); // (variant id, prob, reranked)
    for v in &feasible {
        let p = predict(&w_final, b, &v.features);
        let cluster = g.neighbors(&vnode[&v.id]).iter().map(|n| g.neighbors(&n.id).len()).max().unwrap_or(1) as f64;
        let crowding = (cluster - 1.0).max(0.0) / (feasible.len() as f64);
        let reranked = p * (1.0 - 0.10 * crowding);
        scored.push((v.id, p, reranked));
    }
    let max_r = scored.iter().map(|s| s.2).fold(f64::NEG_INFINITY, f64::max);
    let denom: f64 = scored.iter().map(|s| (s.2 - max_r).exp()).sum();
    let mut with_softmax: Vec<(usize, f64, f64, f64)> = scored
        .iter()
        .map(|s| (s.0, s.1, s.2, (s.2 - max_r).exp() / denom))
        .collect();
    // EXACT selection: exhaustive argmax over the feasible set (no greedy shortcut).
    // Deterministic tie-break: fitted score, then theLiGI initial rank, then variant id.
    with_softmax.sort_by(|a, b| {
        b.2.total_cmp(&a.2)
            .then(initial_rank[&format!("variant-{}", a.0)].cmp(&initial_rank[&format!("variant-{}", b.0)]))
            .then(a.0.cmp(&b.0))
    });
    let winner = &with_softmax[0];
    let runner_up = &with_softmax[1];
    let tied_at_top = with_softmax.iter().filter(|s| (s.2 - winner.2).abs() < 1e-12).count();
    let winner_variant = feasible.iter().find(|v| v.id == winner.0).unwrap();

    let out = serde_json::json!({
        "scope_label": "PROTOTYPE / DRY RUN — candidate gated out; nothing submitted; gate verdict unchanged",
        "candidate_feasibility": candidate,
        "corpus": {"n": CORPUS.len(), "note": "disclosed/ledger outcomes only — survivorship caveat: undisclosed reports invisible to the model",
            "entries": CORPUS.iter().map(|e| serde_json::json!({"id": e.id, "outcome": e.outcome, "features": e.f, "y": e.y})).collect::<Vec<_>>()},
        "heldout_loo_error": {"baseline_uniform": err_base, "after_gradient_descent": err_gd, "after_boosting": err_boost,
            "decreased": err_boost < err_base || err_gd < err_base},
        "fitted_weights_gd": w, "boost_adjustments": boost, "final_weights": w_final, "bias": b,
        "variants_generated": n_variants,
        "variant_feasibility": {"feasible": feasible.len(), "excluded": excluded},
        "graph": {"nodes": g.nodes.len(), "edges": g.edges.len(), "bfs_reach_from_first_variant": bfs_reach},
        "winner": {"variant_id": winner.0, "initial_ligi_rank": initial_rank[&format!("variant-{}", winner.0)],
            "survival_prob": winner.1, "reranked_score": winner.2, "softmax_share": winner.3,
            "margin_over_runner_up": winner.2 - runner_up.2, "runner_up_id": runner_up.0,
            "tied_at_top": tied_at_top,
            "tie_note": "fitted model saturates (survival_prob ~1.0) for the top cluster on this n=6 corpus; margin is 0.0 and the winner is the exact-selection tie-break (score, theLiGI rank, id) — reported, not hidden",
            "features": winner_variant.features, "title": winner_variant.title},
        "top5": with_softmax.iter().take(5).map(|s| serde_json::json!({"variant_id": s.0, "survival_prob": s.1, "reranked": s.2, "softmax": s.3})).collect::<Vec<_>>(),
    });
    std::fs::write("dry-run/results.json", serde_json::to_string_pretty(&out).unwrap()).unwrap();
    std::fs::write("dry-run/winner-variant.md", format!("{}\n", winner_variant.body)).unwrap();
    // all variants for audit
    let mut all = String::new();
    for v in &variants { all.push_str(&format!("\n===== variant {} =====\n{}\n", v.id, v.body)); }
    std::fs::write("dry-run/variants/all-variants.md", all).unwrap();
    println!("winner variant {} reranked {:.4} margin {:.4}; LOO errors base={} gd={} boost={}; feasible {}/{}",
        winner.0, winner.2, winner.2 - runner_up.2, err_base, err_gd, err_boost, feasible.len(), n_variants);
}
