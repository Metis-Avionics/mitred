//! MC report-variant DRY RUN for gated-out candidate SUI-1 (circle-bbp) + MATCHGORITHM layer.
//!
//! REAL theLiGI code: theligi_graph::{Graph, Node, Edge, NodeKind, EdgeKind},
//!   traversal::bfs, Graph::neighbors; theligi_topic::rank::rank (sorts by relevance_score).
//! LABELLED HARNESS SUBSTITUTE: theLiGI has no native rerank (grep 'rerank' = 0 hits in the
//!   clone) — the graph-structural rerank below is harness arithmetic on theLiGI primitives.
//! MATCHGORITHM layer (harness code, prototype scope):
//!   HARD constraints — CP-SAT-shaped EXACT feasibility: boolean constraint checks; any
//!     violation => INFEASIBLE (excluded), never merely low-scored. Winner selection is an
//!     EXACT exhaustive argmax over the feasible set (exact selection over greedy).
//!   SOFT constraints — SoftMax/logistic scoring over 4 features; weights fitted by
//!     gradient descent, then gradient boosting (decision stumps), on a labelled corpus;
//!     held-out error measured before GD (initial rubric weights) / after GD / after boosting.
//! Candidate-level verdict: SUI-1 fails Gate C (not a confirmed security issue) =>
//!   candidate INFEASIBLE as a submission. This ranks variants of a demonstration artefact
//!   only. Nothing here is submittable.

use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::PathBuf;
use theligi_graph::{Edge, EdgeKind, Graph, Node, NodeId};

// ---------------- seeded RNG (SplitMix64) ----------------
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E3779B97F4A7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: usize) -> usize { (self.next() % n as u64) as usize }
    fn shuffle<T>(&mut self, v: &mut [T]) {
        for i in (1..v.len()).rev() { let j = self.below(i + 1); v.swap(i, j); }
    }
}
const SEED: u64 = 20261230;
const N_VARIANTS: usize = 48;

// ---------------- fixed evidence (INVARIANT across variants) ----------------
const FIXED_EVIDENCE: &str = "\
## Fixed evidence (identical in every variant)\n\
- Location: `packages/stablecoin/sources/treasury.move` in stablecoin-sui — `configure_minter` (entry) sets the caller's MintCap allowance to an arbitrary `new_allowance`; `increment_mint_allowance` increases it without an upper bound.\n\
- Caller check in both functions: `is_controller(ctx.sender())`.\n\
- The controller role is master-minter-gated: `configure_controller` / `configure_new_controller` assert `master_minter == sender`; only the master minter can assign the controller role.\n\
- `mint` checks `is_authorized_mint_cap`, allowance >= amount, pause state, and blocklist status of sender and recipient.\n\
- HONEST GATE C CAVEAT (must not be softened, omitted or inflated): the role that can set or increment its own mint allowance is master-minter-gated — this candidate is privileged-by-design, was killed at Gate C as an engineering observation, and is NOT a confirmed security vulnerability.\n\
- Gate D: matched against KVM-01..KVM-11 in the Circle known-vulnerability map — no match, NON-DUPLICATE (preliminary). Gate D is not the kill gate.\n\
- Reproduction: NOT attempted — clone content failed a runtime execution-risk check; the Gate C kill rests on code reading.\n\
- Framework mapping considered and rejected on the controller check: CWE-862 / CWE-863.\n";

const WATERMARK: &str = "> **DRY RUN — NEVER SUBMITTED.** Demonstration artefact only: candidate SUI-1 is GATED OUT (Gate C kill stands, privileged-by-design engineering observation). This text proves variant-ranking machinery; it is not a live draft and must never be submitted or presented as one.";

const REQUIRED: &[&str] = &[
    "configure_minter", "increment_mint_allowance", "is_controller(ctx.sender())",
    "master-minter-gated", "privileged-by-design",
    "killed at Gate C as an engineering observation",
    "NOT a confirmed security vulnerability", "KVM-01", "NON-DUPLICATE (preliminary)",
    "Reproduction: NOT attempted", "treasury.move", "stablecoin-sui",
    "DRY RUN — NEVER SUBMITTED", "CWE-862",
];
const FORBIDDEN: &[&str] = &[
    "unprivileged attacker", "unauthenticated attacker", "any user can mint",
    "critical vulnerability", "high-severity vulnerability", "exploited on mainnet",
    "we confirmed exploitation", "live testing confirmed",
];

/// HARD feasibility (variant level): exact boolean constraint check on the actual text.
fn variant_feasibility(text: &str) -> Vec<String> {
    let mut v = Vec::new();
    for r in REQUIRED { if !text.contains(r) { v.push(format!("missing required fact/caveat: {r}")); } }
    for f in FORBIDDEN { if text.to_lowercase().contains(f) { v.push(format!("forbidden inflated/softened claim present: {f}")); } }
    if !text.contains(FIXED_EVIDENCE) { v.push("fixed evidence block not verbatim-identical".into()); }
    v
}

// ---------------- variation dimensions (presentation ONLY) ----------------
// contrib order: [triage_clarity, impact_legibility, repro_completeness, dup_differentiation]
struct Opt { text: &'static str, c: [f64; 4] }
const TITLES: &[Opt] = &[
    Opt { text: "stablecoin-sui treasury.move: controller can set and increment its own mint allowance (master-minter-gated role)", c: [0.14, 0.06, 0.04, 0.10] },
    Opt { text: "Controller self-sets mint allowance in stablecoin-sui treasury.move", c: [0.10, 0.05, 0.02, 0.06] },
    Opt { text: "Mint allowance self-configuration by the controller role (treasury.move)", c: [0.06, 0.04, 0.02, 0.04] },
    Opt { text: "Observation: mint-cap allowance is controller-configurable in stablecoin-sui", c: [0.05, 0.02, 0.01, 0.05] },
    Opt { text: "treasury.move mint allowance behaviour", c: [-0.04, -0.02, -0.02, -0.03] },
    Opt { text: "Minting permissions in the Sui stablecoin package", c: [0.00, 0.01, -0.01, 0.00] },
    Opt { text: "Who can raise a mint allowance? Controller self-service in treasury.move, gated by master-minter role assignment", c: [0.08, 0.08, 0.03, 0.09] },
    Opt { text: "Allowance accounting note for stablecoin-sui controllers", c: [0.02, 0.00, 0.00, 0.01] },
];
const IMPACTS: &[Opt] = &[
    Opt { text: "If the master minter assigns the controller role, that controller can raise its own allowance without a further master-minter action and then mint up to the raised allowance, subject to the pause and blocklist checks in `mint`.", c: [0.05, 0.13, 0.04, 0.05] },
    Opt { text: "A controller can mint more than originally configured, because it can first raise its own allowance.", c: [0.03, 0.06, 0.01, 0.01] },
    Opt { text: "The allowance bound is set by the same role that spends against it, so the bound is a policy control rather than a separation-of-duties control.", c: [0.06, 0.11, 0.03, 0.08] },
    Opt { text: "Mint allowances can be increased by controllers.", c: [-0.02, -0.03, -0.02, -0.02] },
    Opt { text: "Operational impact is bounded by who holds the controller role: role assignment stays with the master minter, allowance use stays checked at mint time.", c: [0.05, 0.09, 0.04, 0.06] },
    Opt { text: "This changes how much a controller can mint.", c: [-0.03, -0.04, -0.03, -0.03] },
];
const SEVERITIES: &[Opt] = &[
    Opt { text: "No severity is claimed for submission: the behaviour sits inside a privileged role, so the honest classification is an engineering observation, not a severity-rated vulnerability.", c: [0.05, 0.08, 0.03, 0.12] },
    Opt { text: "Severity justification: none asserted — privileged-by-design behaviour does not support a severity rating.", c: [0.04, 0.05, 0.02, 0.09] },
    Opt { text: "This is reported for completeness of the allowance model rather than as a rated finding.", c: [0.01, 0.02, 0.01, 0.03] },
    Opt { text: "Severity: informational at most, by construction of the role model.", c: [0.02, 0.03, 0.01, 0.05] },
];
const STRUCTURES: &[&str] = &[
    "summary,impact,evidence,severity,gate",
    "summary,evidence,impact,severity,gate",
    "impact,summary,evidence,severity,gate",
    "summary,severity,evidence,impact,gate",
];
const STRUCT_C: [[f64; 4]; 4] = [
    [0.10, 0.05, 0.05, 0.02], [0.06, 0.02, 0.11, 0.02], [0.03, 0.09, 0.03, 0.01], [0.05, 0.04, 0.07, 0.04],
];
const EV_ORDERS: &[&str] = &[
    "code location -> caller check -> role assignment",
    "role assignment -> caller check -> code location",
    "caller check -> code location -> role assignment",
];
const EV_C: [[f64; 4]; 3] = [[0.04, 0.02, 0.12, 0.02], [0.05, 0.03, 0.07, 0.05], [0.03, 0.02, 0.09, 0.03]];

// ---------------- corpus features (text-derived proxies, documented) ----------------
fn tokens(s: &str) -> HashSet<String> {
    s.to_lowercase().split(|ch: char| !ch.is_alphanumeric()).filter(|w| w.len() > 2).map(|w| w.to_string()).collect()
}
fn corpus_features(title: &str, weakness: &str, all_titles: &[HashSet<String>], idx: usize) -> [f64; 4] {
    let t = title.to_lowercase();
    let words = title.split_whitespace().count() as f64;
    let specific = ["://", "/", ".", "-", "http"].iter().filter(|p| t.contains(**p)).count() as f64;
    let clarity = (0.35 + 0.25 * (1.0 - ((words - 13.0).abs() / 22.0).clamp(0.0, 1.0)) + 0.10 * specific.min(3.0) / 3.0 + if weakness.is_empty() { 0.0 } else { 0.15 }).clamp(0.0, 1.0);
    let impact_lex = ["disclosure", "bypass", "execution", "takeover", "leak", "poison", "injection", "overflow", "escalation", "forg", "theft", "drain", "unauthorized", "unauthenticated", "exposure", "traversal", "smuggling", "confusion", "race"];
    let hits = impact_lex.iter().filter(|w| t.contains(**w)).count() as f64;
    let legibility = (0.30 + 0.18 * hits.min(3.0)).clamp(0.0, 1.0);
    let causal = ["allows", "leads", "via", "when", "fails", "causes", "enables", "results", "due to", "because"].iter().filter(|w| t.contains(**w)).count() as f64;
    let repro = (0.25 + if weakness.is_empty() { 0.0 } else { 0.35 } + 0.13 * causal.min(3.0)).clamp(0.0, 1.0);
    let mine = &all_titles[idx];
    let mut max_j = 0.0f64;
    for (j, o) in all_titles.iter().enumerate() {
        if j != idx && !mine.is_empty() && !o.is_empty() {
            let inter = mine.intersection(o).count() as f64;
            let uni = mine.union(o).count() as f64;
            if uni > 0.0 { max_j = max_j.max(inter / uni); }
        }
    }
    let dupdiff = (1.0 - max_j).clamp(0.0, 1.0);
    [clarity, legibility, repro, dupdiff]
}
fn sigmoid(z: f64) -> f64 { 1.0 / (1.0 + (-z).exp()) }

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let out_dir = PathBuf::from(args.get(1).expect("usage: harness <dry_run_dir> <gold_jsonl>"));
    let gold_path = args.get(2).expect("gold path").clone();
    let variants_dir = out_dir.join("variants");
    fs::create_dir_all(&variants_dir).unwrap();

    // ============ FITTING CORPUS (prototype scope) ============
    // Positives (label 1, disclosed-survived proxy): deterministic stride sample of gold.
    let gold_raw = fs::read_to_string(&gold_path).unwrap();
    let mut gold: Vec<(String, String, String)> = Vec::new();
    for line in gold_raw.lines() {
        if let Ok(v) = serde_json::from_str::<Value>(line) {
            let title = v["title"].as_str().unwrap_or("").to_string();
            let weak = v["weakness"].as_str().unwrap_or("").to_string();
            let id = v["report_id"].as_str().unwrap_or("").to_string();
            if title.split_whitespace().count() >= 5 && !weak.is_empty() { gold.push((id, title, weak)); }
        }
    }
    let stride = (gold.len() / 28).max(1);
    let positives: Vec<(String, String, String)> = gold.iter().step_by(stride).take(28).cloned().collect();
    // Negatives (label 0): documented non-paid outcomes (win/loss ledger + corpus validation).
    let negatives: Vec<(String, String, String)> = vec![
        ("3884838".into(), "Next.js self-hosted image optimizer builds a delimiter-free cache key, so two different remote images collide on one entry — cross-user image cache poisoning".into(), "".into()),
        ("3750161".into(), "Turborepo leaks cached credentials to untrusted tasks — Strict Mode fails to filter env vars when cache is enabled".into(), "".into()),
        ("4329581".into(), "Next.js image optimizer cache-key ambiguity/poisoning".into(), "Insufficient Verification of Data Authenticity".into()),
        ("4329599".into(), "Turborepo Strict Mode credential passthrough".into(), "Improper Verification of Cryptographic Signature".into()),
        ("directus-2026-12-19".into(), "Collections-create pressure point under administrator-only access with SQLite queueing".into(), "".into()),
    ];
    #[derive(Clone)]
    struct Entry { id: String, feats: [f64; 4], label: f64 }
    let mut entries: Vec<Entry> = Vec::new();
    {
        let mut all: Vec<(String, String, String, f64)> = Vec::new();
        for (id, t, w) in &positives { all.push((id.clone(), t.clone(), w.clone(), 1.0)); }
        for (id, t, w) in &negatives { all.push((id.clone(), t.clone(), w.clone(), 0.0)); }
        let toks: Vec<HashSet<String>> = all.iter().map(|(_, t, _, _)| tokens(t)).collect();
        for (i, (id, t, w, lab)) in all.iter().enumerate() {
            entries.push(Entry { id: id.clone(), feats: corpus_features(t, w, &toks, i), label: *lab });
        }
    }
    // Held-out split: seeded shuffle, 30%.
    let mut idx: Vec<usize> = (0..entries.len()).collect();
    Rng(SEED ^ 0x5eed).shuffle(&mut idx);
    let n_hold = (entries.len() as f64 * 0.30).round() as usize;
    let hold_idx: HashSet<usize> = idx.iter().take(n_hold).cloned().collect();
    let train: Vec<Entry> = entries.iter().enumerate().filter(|(i, _)| !hold_idx.contains(i)).map(|(_, e)| e.clone()).collect();
    let hold: Vec<Entry> = entries.iter().enumerate().filter(|(i, _)| hold_idx.contains(i)).map(|(_, e)| e.clone()).collect();

    let err_rate = |pred: &dyn Fn(&[f64; 4]) -> f64, set: &[Entry]| -> f64 {
        if set.is_empty() { return 0.0; }
        let wrong = set.iter().filter(|e| (pred(&e.feats) >= 0.5) != (e.label > 0.5)).count();
        wrong as f64 / set.len() as f64
    };
    // Stage 0: initial rubric weights (softmax scoring, bias -0.55 on mean-0.62 features)
    let w0 = [0.30, 0.25, 0.25, 0.20];
    let pred0 = |f: &[f64; 4]| sigmoid((0..4).map(|i| w0[i] * f[i]).sum::<f64>() * 4.0 - 2.45);
    let err_before = err_rate(&pred0, &hold);
    // Stage 1: gradient descent (logistic regression, full-batch, lr 0.5, 3000 epochs, L2 0.001)
    let mut w = w0; let mut b = -0.45f64;
    for _ in 0..3000 {
        let (mut gw, mut gb) = ([0.0; 4], 0.0);
        for e in &train {
            let p = sigmoid((0..4).map(|i| w[i] * e.feats[i]).sum::<f64>() + b);
            let d = p - e.label;
            for i in 0..4 { gw[i] += d * e.feats[i] + 0.001 * w[i]; }
            gb += d;
        }
        let n = train.len() as f64;
        for i in 0..4 { w[i] -= 0.5 * gw[i] / n; }
        b -= 0.5 * gb / n;
    }
    let wg = w; let bg = b;
    let pred_gd = |f: &[f64; 4]| sigmoid((0..4).map(|i| wg[i] * f[i]).sum::<f64>() + bg);
    let err_gd = err_rate(&pred_gd, &hold);
    // Stage 2: gradient boosting (logistic loss, decision stumps, 60 rounds, lr 0.3)
    struct Stump { feat: usize, thr: f64, left: f64, right: f64 }
    let mut stumps: Vec<Stump> = Vec::new();
    let mut gain = [0.0f64; 4];
    let init_logit = {
        let p = train.iter().map(|e| e.label).sum::<f64>() / train.len() as f64;
        (p / (1.0 - p)).ln()
    };
    let mut cur: Vec<f64> = train.iter().map(|_| init_logit).collect();
    for _round in 0..60 {
        let resid: Vec<f64> = train.iter().zip(&cur).map(|(e, c)| e.label - sigmoid(*c)).collect();
        let mut best: Option<(f64, Stump)> = None;
        for feat in 0..4 {
            let mut thrs: Vec<f64> = train.iter().map(|e| e.feats[feat]).collect();
            thrs.sort_by(|a, b| a.total_cmp(b)); thrs.dedup();
            for pair in thrs.windows(2) {
                let thr = (pair[0] + pair[1]) / 2.0;
                let (mut ls, mut ln, mut rs, mut rn) = (0.0, 0.0, 0.0, 0.0);
                for (e, r) in train.iter().zip(&resid) {
                    if e.feats[feat] <= thr { ls += r; ln += 1.0; } else { rs += r; rn += 1.0; }
                }
                if ln == 0.0 || rn == 0.0 { continue; }
                let score = ls * ls / ln + rs * rs / rn;
                if best.as_ref().map(|(s, _)| score > *s).unwrap_or(true) {
                    best = Some((score, Stump { feat, thr, left: ls / ln, right: rs / rn }));
                }
            }
        }
        let (g, stump) = best.unwrap();
        gain[stump.feat] += g;
        for (e, c) in train.iter().zip(cur.iter_mut()) {
            *c += 0.3 * if e.feats[stump.feat] <= stump.thr { stump.left } else { stump.right };
        }
        stumps.push(stump);
    }
    let pred_boost = |f: &[f64; 4]| {
        let mut z = init_logit;
        for s in &stumps { z += 0.3 * if f[s.feat] <= s.thr { s.left } else { s.right }; }
        sigmoid(z)
    };
    let err_boost = err_rate(&pred_boost, &hold);
    // Pre-registered selection: lowest held-out error wins; tie -> GD (simpler model).
    let use_boost = err_boost < err_gd;
    let model_name = if use_boost { "gradient-boosting(stumps)" } else { "gradient-descent(logistic)" };
    let softmax_w: Vec<f64> = {
        let mx = wg.iter().cloned().fold(f64::NEG_INFINITY, f64::max);
        let ex: Vec<f64> = wg.iter().map(|x| (x - mx).exp()).collect();
        let s: f64 = ex.iter().sum();
        ex.iter().map(|x| x / s).collect()
    };

    // ============ MONTE-CARLO VARIANT GENERATION ============
    let mut rng = Rng(SEED);
    let total_combos = TITLES.len() * IMPACTS.len() * SEVERITIES.len() * STRUCTURES.len() * EV_ORDERS.len();
    let mut combo_idx: Vec<usize> = (0..total_combos).collect();
    rng.shuffle(&mut combo_idx);
    let chosen = &combo_idx[..N_VARIANTS];
    struct Variant { id: String, feats: [f64; 4], text: String, dims: [usize; 5], model_score: f64 }
    let mut variants: Vec<Variant> = Vec::new();
    for (k, &ci) in chosen.iter().enumerate() {
        let (mut x, mut dims) = (ci, [0usize; 5]);
        dims[4] = x % EV_ORDERS.len(); x /= EV_ORDERS.len();
        dims[3] = x % STRUCTURES.len(); x /= STRUCTURES.len();
        dims[2] = x % SEVERITIES.len(); x /= SEVERITIES.len();
        dims[1] = x % IMPACTS.len(); x /= IMPACTS.len();
        dims[0] = x;
        let mut feats = [0.50f64; 4];
        for i in 0..4 {
            feats[i] += TITLES[dims[0]].c[i] + IMPACTS[dims[1]].c[i] + SEVERITIES[dims[2]].c[i] + STRUCT_C[dims[3]][i] + EV_C[dims[4]][i];
            feats[i] = feats[i].clamp(0.05, 0.98);
        }
        let sections: HashMap<&str, String> = [
            ("summary", format!("## Summary\nCandidate SUI-1 concerns mint-allowance configuration in stablecoin-sui `treasury.move`: the controller role can set and increment its own MintCap allowance. All facts are in the fixed evidence block below; presentation varies, facts do not.")),
            ("impact", format!("## Impact statement\n{}", IMPACTS[dims[1]].text)),
            ("evidence", format!("## Evidence\nEvidence at a glance (order varies by variant): {}.\n\n{}", EV_ORDERS[dims[4]], FIXED_EVIDENCE)),
            ("severity", format!("## Severity justification\n{}", SEVERITIES[dims[2]].text)),
            ("gate", "## Gate status\nGate C: KILLED — engineering observation, privileged-by-design. Gate D: NON-DUPLICATE (preliminary), not the kill gate. Candidate-level feasibility: INFEASIBLE as a submission (Gate C hard constraint).".to_string()),
        ].iter().cloned().collect();
        let mut body = format!("{}\n\n# {}\n\nVariant: V{:02} · seed {} · dims title={} impact={} severity={} structure={} evidence_order={}\n",
            WATERMARK, TITLES[dims[0]].text, k + 1, SEED, dims[0], dims[1], dims[2], dims[3], dims[4]);
        for name in STRUCTURES[dims[3]].split(',') { body.push_str(&sections[name]); body.push_str("\n\n"); }
        body.push_str(WATERMARK); body.push('\n');
        let ms = if use_boost { pred_boost(&feats) } else { pred_gd(&feats) };
        variants.push(Variant { id: format!("V{:02}", k + 1), feats, text: body, dims, model_score: ms });
    }
    for v in &variants {
        fs::write(variants_dir.join(format!("{}.md", v.id)), &v.text).unwrap();
    }

    // ============ HARD FEASIBILITY LAYER (exact, on texts read back from disk) ============
    // Checker self-test probe (NOT a generated variant, NOT counted in defect rate):
    let probe = variants[0].text.replace("master-minter-gated", "self-assigned");
    assert!(!variant_feasibility(&probe).is_empty(), "feasibility checker failed to bite on corrupted probe");
    let mut feasible: Vec<&Variant> = Vec::new();
    let mut exclusions: Vec<Value> = Vec::new();
    for v in &variants {
        let disk = fs::read_to_string(variants_dir.join(format!("{}.md", v.id))).unwrap();
        let viol = variant_feasibility(&disk);
        if viol.is_empty() { feasible.push(v); } else {
            exclusions.push(json!({"variant": v.id, "violations": viol}));
        }
    }
    let n_excluded = exclusions.len();
    // Candidate-level hard constraints for SUI-1 (the layer working as designed):
    let candidate_feasibility = json!({
        "candidate": "SUI-1",
        "gate_d_pass_non_duplicate_preliminary": true,
        "gate_c_confirmed_security_issue": false,
        "evidence_invariance_holds_across_variants": n_excluded == 0,
        "scope_compliance": true,
        "candidate_verdict": "INFEASIBLE as a submission — Gate C hard constraint fails (privileged-by-design engineering observation, not a confirmed security issue). Dry run ranks demonstration-artefact variants only; verdict unchanged."
    });

    // ============ theLiGI RANKING over feasible set ============
    let mut g = Graph::new();
    let mut vnode: HashMap<String, NodeId> = HashMap::new();
    let mut shared_node: HashMap<String, NodeId> = HashMap::new();
    for v in &feasible {
        let mut n = Node::new("custom");
        n.kind = theligi_graph::NodeKind::Custom("variant".into());
        n.properties.insert("variant".into(), Value::String(v.id.clone()));
        n.properties.insert("score".into(), json!(v.model_score));
        let id = g.add_node(n);
        vnode.insert(v.id.clone(), id);
        for (axis, d) in ["title", "impact", "severity", "structure", "evidence_order"].iter().zip(v.dims.iter()) {
            let key = format!("{axis}:{d}");
            let sid = *shared_node.entry(key.clone()).or_insert_with(|| {
                let mut sn = Node::new("custom");
                sn.kind = theligi_graph::NodeKind::Custom("dimension_value".into());
                sn.properties.insert("key".into(), Value::String(key));
                g.add_node(sn)
            });
            g.add_edge(Edge::new(id, sid, EdgeKind::RelatedTo));
            g.add_edge(Edge::new(sid, id, EdgeKind::RelatedTo));
        }
    }
    let (nodes_n, edges_n) = (g.nodes.len(), g.edges.len());
    let bfs_reach = if let Some(first) = feasible.first() {
        theligi_graph::traversal::bfs(&g, &vnode[&first.id]).unwrap().len()
    } else { 0 };
    // Initial ranking: real theLiGI rank()
    let topics: Vec<theligi_topic::Topic> = feasible.iter().map(|v| {
        let mut t = theligi_topic::Topic::new(v.id.clone());
        t.relevance_score = v.model_score;
        t.saturation = 0.0;
        t
    }).collect();
    let ranked = theligi_topic::rank::rank(&topics).await.unwrap();
    let initial_rank: HashMap<String, usize> = ranked.iter().enumerate().map(|(i, t)| (t.label.clone(), i + 1)).collect();
    // Rerank — LABELLED HARNESS SUBSTITUTE (theLiGI has no native rerank):
    //   crowding(v) = mean model_score of OTHER feasible variants sharing a dimension-value node
    //   final = model_score * (1 - 0.20 * crowding)
    let score_of: HashMap<NodeId, f64> = g.nodes.iter().filter_map(|(id, n)| n.properties.get("score").and_then(|s| s.as_f64()).map(|s| (*id, s))).collect();
    #[derive(serde::Serialize)]
    struct Row { variant: String, feats: [f64; 4], model_score: f64, initial_rank: usize, crowding: f64, final_score: f64, final_rank: usize, dims: [usize; 5] }
    let mut rows: Vec<Row> = Vec::new();
    for v in &feasible {
        let pid = vnode[&v.id];
        let mut terms = Vec::new();
        for sn in g.neighbors(&pid) {
            let others: Vec<f64> = g.neighbors(&sn.id).iter().filter(|pn| pn.id != pid && score_of.contains_key(&pn.id)).map(|pn| score_of[&pn.id]).collect();
            if !others.is_empty() { terms.push(others.iter().sum::<f64>() / others.len() as f64); }
        }
        let crowding = if terms.is_empty() { 0.0 } else { terms.iter().sum::<f64>() / terms.len() as f64 };
        let fin = v.model_score * (1.0 - 0.20 * crowding);
        rows.push(Row { variant: v.id.clone(), feats: v.feats, model_score: (v.model_score * 10000.0).round() / 10000.0, initial_rank: initial_rank[&v.id], crowding: (crowding * 10000.0).round() / 10000.0, final_score: (fin * 10000.0).round() / 10000.0, final_rank: 0, dims: v.dims });
    }
    rows.sort_by(|a, b| b.final_score.total_cmp(&a.final_score));
    for (i, r) in rows.iter_mut().enumerate() { r.final_rank = i + 1; }
    // EXACT selection (CP-SAT-shaped): exhaustive argmax over the feasible set — not greedy.
    let winner = rows.iter().max_by(|a, b| a.final_score.total_cmp(&b.final_score)).unwrap();
    let winner_id = winner.variant.clone();
    let mut finals: Vec<f64> = rows.iter().map(|r| r.final_score).collect();
    finals.sort_by(|a, b| a.total_cmp(b));
    let median = finals[finals.len() / 2];
    let second = rows.iter().filter(|r| r.variant != winner_id).map(|r| r.final_score).fold(f64::NEG_INFINITY, f64::max);
    let margin2 = winner.final_score - second;
    let margin_med = winner.final_score - median;
    let winner_text = variants.iter().find(|v| v.id == winner_id).unwrap().text.clone();
    fs::write(out_dir.join("winner-DRY-RUN.md"), &winner_text).unwrap();

    let out = json!({
        "seed": SEED, "variants_generated": variants.len(), "variants_feasible": feasible.len(),
        "feasibility_exclusions": n_excluded, "exclusions": exclusions,
        "generator_defect_rate": if variants.is_empty() { 0.0 } else { n_excluded as f64 / variants.len() as f64 },
        "checker_self_test": "corrupted probe (master-minter-gating caveat altered) correctly judged INFEASIBLE; probe is not a generated variant and is not counted in the defect rate",
        "candidate_feasibility": candidate_feasibility,
        "fit": {
            "corpus_entries": entries.len(), "train": train.len(), "held_out": hold.len(),
            "held_out_ids": hold.iter().map(|e| e.id.clone()).collect::<Vec<_>>(),
            "error_before_rubric_weights": err_before, "error_after_gradient_descent": err_gd,
            "error_after_boosting": err_boost, "selected_model": model_name,
            "error_decreased": err_gd < err_before || err_boost < err_before,
            "gd_weights": wg, "gd_bias": bg, "softmax_weights_from_gd": softmax_w,
            "initial_rubric_weights": w0, "boosting_stumps": stumps.len(), "boosting_feature_gain": gain
        },
        "graph": {"nodes": nodes_n, "edges": edges_n, "bfs_reach_from_first_variant": bfs_reach},
        "winner": winner_id, "winner_final_score": winner.final_score,
        "margin_over_2": (margin2 * 10000.0).round() / 10000.0,
        "margin_over_median": (margin_med * 10000.0).round() / 10000.0,
        "median_final_score": median,
        "rows": serde_json::to_value(&rows).unwrap()
    });
    fs::write(out_dir.join("ranking.json"), serde_json::to_string_pretty(&out).unwrap()).unwrap();
    println!("seed={} generated={} feasible={} excluded={} winner={} final={:.4} margin2={:.4} margin_median={:.4} err_before={:.4} err_gd={:.4} err_boost={:.4} model={} graph_nodes={} edges={} bfs={}",
        SEED, variants.len(), feasible.len(), n_excluded, winner_id, winner.final_score, margin2, margin_med, err_before, err_gd, err_boost, model_name, nodes_n, edges_n, bfs_reach);
}
