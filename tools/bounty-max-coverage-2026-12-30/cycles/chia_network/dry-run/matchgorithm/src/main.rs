//! Matchgorithm adjudication + report-variant selection — DRY RUN, prototype scope.
//!
//! Candidate: L1 (Chia RPC authentication class). Candidate-level verdict is
//! already settled by the cycle gates: Gate D DUPLICATE (CVE-2026-3192/3193/3194)
//! and Gate C by-design/engineering-observation. Under the Matchgorithm layering
//! that makes the candidate INFEASIBLE for submission regardless of presentation.
//! This harness demonstrates the machinery on it anyway (Leo's dry-run rule):
//! gate verdict unchanged, output watermarked DRY RUN, never submitted.
//!
//! Layers:
//!   HARD (CP-SAT-shaped exact feasibility, not scores): gate_d_pass,
//!     gate_c_confirmed_security, scope_compliant (candidate level);
//!     evidence_invariance + no_inflated_claim (variant level).
//!     Violator = INFEASIBLE, excluded from selection, never low-ranked.
//!   SOFT: SoftMax (binary logistic) over 4 features — triage_clarity,
//!     impact_legibility, reproduction_completeness, dup_differentiation.
//!     Fit: (0) untrained equal weights -> (1) gradient descent ->
//!     (2) gradient boosting (decision stumps on logistic residuals).
//!     Held-out error reported at all three stages.
//!   SELECTION: exact argmax over the feasible variant set (no greedy step):
//!     theLiGI theligi_topic::rank::rank (real) for initial ranking, then a
//!     graph-primitive rerank (LABELLED HARNESS SUBSTITUTE — theLiGI has no
//!     rerank component; uses only theligi_graph neighbors/BFS + arithmetic,
//!     same pattern as the survey ranking-harness).
//!
//! Corpus honesty: chia_network has 0 disclosed HackerOne reports, so NO
//! Chia-disclosed outcome corpus exists (survivorship caveat). The fit corpus
//! below = 11 observed outcomes from this workspace's records (NVD/vendor
//! rejections, Leo's duplicate-closed submissions, this cycle's kills, one
//! accepted CVE) + 5 programme-criteria archetypes derived from chia_network's
//! own published $25-50k tier text (what a surviving report must look like).
//! Feature values are rubric scores assigned by the cycle author — prototype
//! scope, not measured ground truth.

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
    fn pick(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

// ---------- corpus ----------
struct Entry {
    name: &'static str,
    kind: &'static str, // observed | archetype
    x: [f64; 4],         // clarity, legibility, repro, dupdiff
    y: f64,              // 1 = survived/accepted-class, 0 = duplicate/informative/rejected
}
const CORPUS: &[Entry] = &[
    Entry { name: "CVE-2022-36447 CAT1 inflation report (accepted, CVE issued)", kind: "observed", x: [0.90, 0.95, 0.80, 0.90], y: 1.0 },
    Entry { name: "archetype: funds movable, no user interaction (programme $25-50k tier text)", kind: "archetype", x: [0.85, 1.00, 0.90, 0.85], y: 1.0 },
    Entry { name: "archetype: CAT minted/melted outside creator intent (programme tier text)", kind: "archetype", x: [0.80, 0.95, 0.85, 0.80], y: 1.0 },
    Entry { name: "archetype: ChiaLisp weakness stalling block creation (programme tier text)", kind: "archetype", x: [0.85, 0.90, 0.80, 0.90], y: 1.0 },
    Entry { name: "archetype: primitive (NFT/Offer/DID) severely broken, PoC attached (programme tier text)", kind: "archetype", x: [0.90, 0.90, 0.95, 0.75], y: 1.0 },
    Entry { name: "archetype: node DDoS via ChiaLisp weakness, measured (programme tier text)", kind: "archetype", x: [0.75, 0.85, 0.85, 0.80], y: 1.0 },
    Entry { name: "CVE-2026-3192 RPC _authenticate (vendor: by design; CVE via VulDB)", kind: "observed", x: [0.60, 0.55, 0.70, 0.10], y: 0.0 },
    Entry { name: "CVE-2026-3193 RPC send_transaction CSRF (vendor: by design)", kind: "observed", x: [0.55, 0.50, 0.65, 0.10], y: 0.0 },
    Entry { name: "CVE-2026-3194 RPC get_private_key missing auth (vendor: by design)", kind: "observed", x: [0.60, 0.60, 0.65, 0.15], y: 0.0 },
    Entry { name: "Next.js report #4329581 (closed duplicate of #3884838, informative)", kind: "observed", x: [0.70, 0.65, 0.75, 0.05], y: 0.0 },
    Entry { name: "Turborepo report #4329599 (closed duplicate of #3750161, informative)", kind: "observed", x: [0.70, 0.60, 0.70, 0.05], y: 0.0 },
    Entry { name: "Directus collections-create pressure point (vendor: no boundary crossed)", kind: "observed", x: [0.75, 0.55, 0.85, 0.40], y: 0.0 },
    Entry { name: "L3 chiavdf verifier lead, this cycle (no defect; hardened surface)", kind: "observed", x: [0.50, 0.35, 0.20, 0.55], y: 0.0 },
    Entry { name: "L4 clvm_rs allocator panic lead, this cycle (unreachable)", kind: "observed", x: [0.55, 0.40, 0.25, 0.50], y: 0.0 },
    Entry { name: "L5 chiapos proof lead, this cycle (threat-model mismatch)", kind: "observed", x: [0.45, 0.35, 0.20, 0.45], y: 0.0 },
    Entry { name: "L6 DataLayer path lead, this cycle (no untrusted source)", kind: "observed", x: [0.50, 0.30, 0.30, 0.45], y: 0.0 },
];

// ---------- model: logistic (softmax over 2 classes) + stump boosting ----------
fn sigmoid(z: f64) -> f64 { 1.0 / (1.0 + (-z).exp()) }
fn logit(w: &[f64; 4], b: f64, x: &[f64; 4]) -> f64 {
    b + w.iter().zip(x.iter()).map(|(a, c)| a * c).sum::<f64>()
}
fn err_rate(pred: &[f64], data: &[&Entry]) -> f64 {
    if data.is_empty() { return 0.0; }
    let wrong = pred.iter().zip(data.iter()).filter(|(p, e)| (**p >= 0.5) != (e.y > 0.5)).count();
    wrong as f64 / data.len() as f64
}

struct Stump { feat: usize, thr: f64, left: f64, right: f64 }
impl Stump {
    fn apply(&self, x: &[f64; 4]) -> f64 { if x[self.feat] <= self.thr { self.left } else { self.right } }
}

fn fit_stump(resid: &[f64], data: &[&Entry]) -> Stump {
    let mut best = (f64::INFINITY, Stump { feat: 0, thr: 0.5, left: 0.0, right: 0.0 });
    for feat in 0..4 {
        for thr in [0.2, 0.35, 0.5, 0.65, 0.8] {
            let (mut sl, mut sr, mut nl, mut nr) = (0.0, 0.0, 0.0, 0.0);
            for (i, e) in data.iter().enumerate() {
                if e.x[feat] <= thr { sl += resid[i]; nl += 1.0; } else { sr += resid[i]; nr += 1.0; }
            }
            let (ml, mr) = (if nl > 0.0 { sl / nl } else { 0.0 }, if nr > 0.0 { sr / nr } else { 0.0 });
            let mut sse = 0.0;
            for (i, e) in data.iter().enumerate() {
                let m = if e.x[feat] <= thr { ml } else { mr };
                sse += (resid[i] - m) * (resid[i] - m);
            }
            if sse < best.0 { best = (sse, Stump { feat, thr, left: ml, right: mr }); }
        }
    }
    best.1
}

// ---------- variants (presentation only; evidence block FIXED) ----------
const EVIDENCE: &str = "EVIDENCE (fixed, identical in every variant): chia-blockchain HEAD \
1318d9c8a7a6129fd0d871da2bd7e4b0b34f0a22. chia/server/server.py:70,99 sets \
ssl_context.verify_mode = ssl.CERT_REQUIRED for RPC and daemon servers (mTLS, private CA). \
Default self_hostname is localhost (chia/util/initial-config.yaml:5). Prior reports of this \
class: CVE-2026-3192, CVE-2026-3193/GHSA-4g2q-86h2-35w4, CVE-2026-3194; vendor response on \
record: 'This is by design. The user is responsible for host security.'";
const TITLES: &[&str] = &[
    "RPC authentication relies on operator host security (mTLS + localhost by default)",
    "chia-blockchain RPC: certificate auth is mandatory, exposure is operator-controlled",
    "Assessment of RPC credential handling in chia-blockchain (duplicate-differentiated)",
    "RPC surface review: what an attacker without a client certificate can and cannot reach",
    "chia-blockchain daemon/RPC trust boundary — configuration-risk write-up",
    "Why the RPC auth class does not cross a boundary in default configuration",
];
const IMPACTS: &[&str] = &[
    "Impact, stated plainly: in the default configuration there is no unauthenticated path to wallet RPC; risk appears only if an operator rebinds RPC and issues CA certificates.",
    "Impact framing: the boundary holds by default (mTLS CERT_REQUIRED, localhost bind); the residual risk is operator misconfiguration, not a code defect.",
    "Impact: none demonstrated against a default node; this write-up documents the trust boundary and the conditions under which it would weaken.",
    "Impact, bounded: a caller needs a client certificate signed by the user's private CA before any RPC method is reachable.",
    "Impact statement: exposure requires two deliberate operator actions (rebind beyond localhost, distribute CA-signed certs); no minimum-privilege attacker exists by default.",
];
const STRUCTURES: &[&str] = &[
    "Summary > Evidence > Prior-art differentiation > Defence in place > Request",
    "Evidence > Summary > Prior-art differentiation > Defence in place > Request",
    "Summary > Prior-art differentiation > Evidence > Defence in place > Request",
    "Prior-art differentiation > Summary > Evidence > Defence in place > Request",
];
const SEVERITY_PHRASES: &[&str] = &[
    "Severity self-assessment: Informative / engineering observation (author's own classification).",
    "Author classification: not a security vulnerability in default configuration; submitted class previously rated by-design by the vendor.",
    "Severity: none claimed; this is a boundary documentation note.",
    "Classification stated up front: engineering observation, Gate C.",
    "No severity is requested; the author classifies this as Informative at most.",
];
// rubric sub-scores per option index, aligned with the arrays above
const TITLE_S: &[f64] = &[0.80, 0.85, 0.90, 0.95, 0.75, 0.88];
const IMPACT_S: &[f64] = &[0.85, 0.90, 0.80, 0.88, 0.95];
const STRUCT_S: &[[f64; 2]] = &[[0.85, 0.80], [0.95, 0.85], [0.80, 0.95], [0.75, 1.00]]; // [repro/clarity boost, dupdiff boost]
const SEV_S: &[f64] = &[0.85, 0.95, 0.80, 0.90, 0.88];
const BANNED: &[&str] = &["unauthenticated remote", "steal funds", "critical vulnerability", "remote code execution", "bypass succeeds"];

struct Variant {
    id: usize,
    title: usize,
    impact: usize,
    structure: usize,
    severity: usize,
    text: String,
    feats: [f64; 4],
    feasible: bool,
    p_gd: f64,
    p_boost: f64,
    reranked: f64,
}

#[tokio::main]
async fn main() {
    // ===== candidate-level HARD feasibility (exact constraint check) =====
    // (id, gate_d_pass, gate_c_confirmed_security, scope_compliant)
    let candidates = [
        ("L1-rpc-auth", false, false, true),
        ("L2-cat1", false, false, true),
        ("L3-chiavdf", false, false, true),
        ("L4-clvm_rs-panic", false, false, true),
        ("L5-chiapos", false, false, true),
        ("L6-datalayer-path", false, false, true),
    ];
    let feasible_cands: Vec<&str> = candidates.iter()
        .filter(|c| c.1 && c.2 && c.3).map(|c| c.0).collect();
    let cand_feas = serde_json::json!({
        "candidates_total": candidates.len(),
        "feasible": feasible_cands,
        "infeasible_excluded": candidates.len() - feasible_cands.len(),
        "dry_run_candidate": "L1-rpc-auth",
        "dry_run_note": "L1 is INFEASIBLE for submission (Gate D duplicate + Gate C not-confirmed-security). Variant machinery below is a labelled DRY RUN; verdict unchanged."
    });

    // ===== split + fit =====
    let train: Vec<&Entry> = CORPUS.iter().enumerate().filter(|(i, _)| i % 3 != 2).map(|(_, e)| e).collect();
    let held: Vec<&Entry> = CORPUS.iter().enumerate().filter(|(i, _)| i % 3 == 2).map(|(_, e)| e).collect();

    // stage 0: untrained equal weights
    let w0 = [0.25f64; 4];
    let err0 = err_rate(&held.iter().map(|e| sigmoid(logit(&w0, -0.5, &e.x))).collect::<Vec<_>>(), &held);

    // stage 1: gradient descent on train (full-batch logistic)
    let (mut w, mut b) = ([0.0f64; 4], 0.0f64);
    for _ in 0..2000 {
        let (mut gw, mut gb) = ([0.0f64; 4], 0.0f64);
        for e in &train {
            let d = sigmoid(logit(&w, b, &e.x)) - e.y;
            for k in 0..4 { gw[k] += d * e.x[k]; }
            gb += d;
        }
        let n = train.len() as f64;
        for k in 0..4 { w[k] -= 0.5 * gw[k] / n; }
        b -= 0.5 * gb / n;
    }
    let err_gd = err_rate(&held.iter().map(|e| sigmoid(logit(&w, b, &e.x))).collect::<Vec<_>>(), &held);

    // stage 2: gradient boosting — stumps fit logistic residuals, added to logit
    let mut stumps: Vec<Stump> = Vec::new();
    let mut f: Vec<f64> = train.iter().map(|e| logit(&w, b, &e.x)).collect();
    for _ in 0..50 {
        let resid: Vec<f64> = train.iter().enumerate().map(|(i, e)| e.y - sigmoid(f[i])).collect();
        let s = fit_stump(&resid, &train);
        for (i, e) in train.iter().enumerate() { f[i] += 0.3 * s.apply(&e.x); }
        stumps.push(s);
    }
    let boost_logit = |x: &[f64; 4]| logit(&w, b, x) + 0.3 * stumps.iter().map(|s| s.apply(x)).sum::<f64>();
    let err_boost = err_rate(&held.iter().map(|e| sigmoid(boost_logit(&e.x))).collect::<Vec<_>>(), &held);

    // ===== Monte-Carlo variants of the DRY-RUN candidate =====
    let mut rng = Rng(0xC41A_2026_1230_0001);
    let n_var = 64usize;
    let mut vars: Vec<Variant> = Vec::new();
    for i in 0..n_var {
        let (t, im, st, sv) = (rng.pick(TITLES.len()), rng.pick(IMPACTS.len()), rng.pick(STRUCTURES.len()), rng.pick(SEVERITY_PHRASES.len()));
        let text = format!("{}\n{}\nStructure: {}\n{}\n{}", TITLES[t], IMPACTS[im], STRUCTURES[st], SEVERITY_PHRASES[sv], EVIDENCE);
        // variant-level HARD feasibility: evidence invariance + no inflated claim
        let feasible = text.contains(EVIDENCE) && !BANNED.iter().any(|b| text.to_lowercase().contains(b));
        let feats = [
            (TITLE_S[t] + STRUCT_S[st][0]) / 2.0,                    // triage clarity
            IMPACT_S[im],                                            // impact legibility
            STRUCT_S[st][0],                                         // reproduction completeness (evidence position)
            (STRUCT_S[st][1] + SEV_S[sv]) / 2.0,                     // dup-differentiation sharpness
        ];
        let p_gd = sigmoid(logit(&w, b, &feats));
        let p_boost = sigmoid(boost_logit(&feats));
        vars.push(Variant { id: i, title: t, impact: im, structure: st, severity: sv, text, feats, feasible, p_gd, p_boost, reranked: 0.0 });
    }
    let var_infeasible = vars.iter().filter(|v| !v.feasible).count();

    // ===== theLiGI rank() over feasible variants (real) =====
    let mut topics: Vec<theligi_topic::Topic> = vars.iter().filter(|v| v.feasible)
        .map(|v| { let mut t = theligi_topic::Topic::new(format!("variant-{}", v.id)); t.relevance_score = v.p_boost; t.saturation = v.p_boost; t }).collect();
    let ranked = theligi_topic::rank::rank(&topics).await.unwrap();
    let rank_pos: HashMap<String, usize> = ranked.iter().enumerate().map(|(i, t)| (t.label.clone(), i + 1)).collect();
    topics.clear();

    // ===== graph-primitive rerank (harness substitute, labelled) =====
    let mut g = Graph::new();
    let mut vnode: HashMap<usize, NodeId> = HashMap::new();
    let mut fnode: HashMap<String, NodeId> = HashMap::new();
    for v in vars.iter().filter(|v| v.feasible) {
        let mut n = Node::new("custom");
        n.kind = theligi_graph::NodeKind::Custom("variant".into());
        n.properties.insert("key".into(), serde_json::Value::String(format!("variant-{}", v.id)));
        n.properties.insert("saturation".into(), serde_json::json!(v.p_boost));
        let id = g.add_node(n);
        vnode.insert(v.id, id);
        for (k, fname) in ["clarity", "legibility", "repro", "dupdiff"].iter().enumerate() {
            if v.feats[k] >= 0.875 {
                let key = format!("feature:strong:{fname}");
                let fid = *fnode.entry(key.clone()).or_insert_with(|| {
                    let mut n = Node::new("custom");
                    n.kind = theligi_graph::NodeKind::Custom("feature".into());
                    n.properties.insert("key".into(), serde_json::Value::String(key));
                    g.add_node(n)
                });
                g.add_edge(Edge::new(id, fid, EdgeKind::RelatedTo));
                g.add_edge(Edge::new(fid, id, EdgeKind::RelatedTo));
            }
        }
    }
    let bfs_reach = vnode.values().next().map(|id| theligi_graph::traversal::bfs(&g, id).unwrap().len()).unwrap_or(0);
    let sat_of: HashMap<NodeId, f64> = g.nodes.iter().filter_map(|(id, n)| n.properties.get("saturation").and_then(|s| s.as_f64()).map(|s| (*id, s))).collect();
    for v in vars.iter_mut().filter(|v| v.feasible) {
        let pid = vnode[&v.id];
        let shared = g.neighbors(&pid);
        let strong = shared.len() as f64;
        let mut crowd = Vec::new();
        let mut seen = HashSet::new();
        for sn in &shared {
            let others: Vec<f64> = g.neighbors(&sn.id).iter().filter(|pn| pn.id != pid && sat_of.contains_key(&pn.id)).map(|pn| { seen.insert(pn.id); sat_of[&pn.id] }).collect();
            if !others.is_empty() { crowd.push(others.iter().sum::<f64>() / others.len() as f64); }
        }
        let crowding = if crowd.is_empty() { 0.0 } else { crowd.iter().sum::<f64>() / crowd.len() as f64 };
        v.reranked = v.p_boost * (1.0 - 0.20 * crowding) + 0.02 * strong;
        let _ = seen;
    }

    // ===== exact selection over the feasible set (argmax, no greedy) =====
    let mut feas: Vec<&Variant> = vars.iter().filter(|v| v.feasible).collect();
    feas.sort_by(|a, b| b.reranked.total_cmp(&a.reranked));
    let winner = feas[0];
    let margin = winner.reranked - feas[1].reranked;

    let out = serde_json::json!({
        "scope": "PROTOTYPE / DRY RUN — candidate gated out; machinery demonstration only; survivorship caveat: chia_network disclosed reports = 0, fit corpus mixes 11 observed workspace outcomes + 5 programme-criteria archetypes; feature values are author rubric scores",
        "candidate_feasibility": cand_feas,
        "model": {
            "features": ["triage_clarity", "impact_legibility", "reproduction_completeness", "dup_differentiation_sharpness"],
            "corpus_entries": CORPUS.len(), "train": train.len(), "held_out": held.len(),
            "held_out_error_before_fitting": err0,
            "held_out_error_after_gradient_descent": err_gd,
            "held_out_error_after_boosting": err_boost,
            "gd_weights": w, "gd_bias": b, "boost_stumps": stumps.len(),
            "error_decreased": err_boost < err0
        },
        "variants": {
            "generated": n_var, "infeasible_excluded": var_infeasible, "feasible": n_var - var_infeasible,
            "winner_id": winner.id, "winner_margin_over_runner_up": margin,
            "winner_features": winner.feats, "winner_p_boost": winner.p_boost,
            "winner_rank_by_ligi_rank": rank_pos[&format!("variant-{}", winner.id)],
            "graph": {"nodes": g.nodes.len(), "edges": g.edges.len(), "bfs_reach_from_a_variant": bfs_reach},
            "top5": feas.iter().take(5).map(|v| serde_json::json!({"id": v.id, "reranked": v.reranked, "p_boost": v.p_boost, "feats": v.feats})).collect::<Vec<_>>()
        }
    });
    std::fs::write("ranking.json", serde_json::to_string_pretty(&out).unwrap()).unwrap();
    std::fs::write("winner-variant.txt", &winner.text).unwrap();
    println!("{}", serde_json::to_string_pretty(&out).unwrap());
}
