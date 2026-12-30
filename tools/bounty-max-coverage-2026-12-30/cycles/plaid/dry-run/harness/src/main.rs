//! Plaid report-variant DRY RUN harness — Matchgorithm layer included.
//!
//! DRY RUN ONLY. Subject lead (react-plaid-link OAuth example storing
//! link_token in localStorage) was KILLED AT VERIFY in the Plaid cycle.
//! Nothing here changes that verdict and nothing is submitted.
//!
//! Layers:
//!  1. Monte-Carlo variant generation (seeded SplitMix64, seed recorded).
//!     Presentation only; the factual evidence block is FIXED verbatim.
//!  2. HARD constraints — CP-SAT-shaped exact feasibility (harness code;
//!     no CP-SAT solver ships in theLiGI — exact constraint checking +
//!     exact exhaustive selection over the feasible set, per Leo's
//!     matchgorithm pattern: exact selection over greedy):
//!       candidate-level: Gate D pass, Gate C confirmed-security,
//!         scope compliance — the LEAD ITSELF fails these and is recorded
//!         INFEASIBLE (that is the layer working; the Verify kill stands).
//!       variant-level: Gate D / Gate C text invariants, evidence
//!         invariance (fixed block byte-identical + caveats present in
//!         framing sections + no inflation phrases), scope compliance.
//!         Violating variants are INFEASIBLE: excluded and counted
//!         (generator defect rate is a reported result).
//!  3. SOFT constraints — SoftMax (2-class logistic) performance model
//!     over 4 features, fitted by gradient descent, then gradient
//!     boosting (decision stumps), on a coded corpus of disclosed-report
//!     outcomes + report-level win/loss ledger outcomes. Held-out error
//!     rates measured before GD / after GD / after boosting.
//!  4. Ranking: real theLiGI — theligi-topic::rank::rank for the initial
//!     ranking, theligi-graph primitives (Graph::neighbors, BFS) for the
//!     rerank. The rerank arithmetic is a LABELLED HARNESS SUBSTITUTE
//!     (theLiGI has no native rerank — established fact).
//!  5. Exact selection (CP-SAT-shaped): exhaustive search over the
//!     feasible set for the score-maximal top-3 subject to diversity
//!     constraints (distinct title framing, distinct section structure).

use std::collections::{HashMap, HashSet};
use theligi_graph::{Edge, EdgeKind, Graph, Node, NodeId};

const SEED: u64 = 20261230;
const N_VARIANTS: usize = 48;

// ---------------------------------------------------------------- RNG
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E3779B97F4A7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB);
        z ^ (z >> 31)
    }
    fn pick_weighted(&mut self, weights: &[u32]) -> usize {
        let total: u32 = weights.iter().sum();
        let mut r = (self.next() % total as u64) as u32;
        for (i, w) in weights.iter().enumerate() {
            if r < *w { return i; }
            r -= *w;
        }
        weights.len() - 1
    }
}

// ------------------------------------------------------- fixed evidence
/// THE fixed factual block. Byte-identical in every feasible variant.
/// Any variant whose copy differs is infeasible (evidence invariance).
const FIXED_EVIDENCE: &str = "\
## Fixed evidence (identical in every variant)\n\
\n\
- Asset: react-plaid-link (clone at 88a7c656a865979ddfa80b304efb73c19f15366d), in-scope SOURCE_CODE asset for HackerOne programme `plaid`.\n\
- Location: `examples/oauth.tsx`, component `PlaidLinkWithOAuth`.\n\
- Code: on a non-OAuth load the example fetches a `link_token` from `/api/create_link_token` and executes `localStorage.setItem('link_token', link_token)`; on an OAuth redirect return (`window.location.href.includes('?oauth_state_id=')`) it executes `setToken(localStorage.getItem('link_token'))` to re-initialise Link, per the in-code reference https://plaid.com/docs/link/oauth/#reinitializing-link\n\
- Honest caveat (fixed; may not be softened, omitted or inflated): this is Plaid's own documented OAuth-return pattern in example code; exploitation presupposes a pre-existing XSS (or equivalent script access) in the integrator's own page, because any script that can read this `localStorage` entry could already act within that page's origin. No boundary is crossed by SDK code itself. Verdict in the Plaid cycle: killed at Verify — engineering observation at best, not a promoted candidate.\n";

const REPRO_STEPS: &str = "\
1. Clone react-plaid-link at 88a7c656a865979ddfa80b304efb73c19f15366d and open `examples/oauth.tsx`.\n\
2. On a non-OAuth load, observe the effect calling `/api/create_link_token` and then `localStorage.setItem('link_token', link_token)`.\n\
3. Simulate the OAuth redirect return (URL containing `?oauth_state_id=`) and observe `setToken(localStorage.getItem('link_token'))` re-initialising Link with the stored token.\n\
4. From any script running in the same origin (the precondition — see the caveat), `localStorage.getItem('link_token')` returns the stored token. No step requires or claims access beyond the page's own origin.";

const DIFFERENTIATION: &str = "\
This lead is distinct from the iOS demo findings in the same cycle (demo `onSuccess` handlers printing the public_token, a token designed to be handed to the integrator's own server): the value here is a link_token, and the storage mechanism is persistent browser storage rather than a console log. It is also distinct from the react-plaid-link script-loading surface: the wrapper loads a fixed first-party script URL over HTTPS and all iframe/postMessage handling lives in that CDN script, not in this repository. No CVE or GHSA covers this pattern in the cycle's known-vulnerability map (OSV: 0 for react-plaid-link; NVD's single 'plaid' hit, CVE-2023-3672, is an unrelated project); the GitHub Advisory source was rate-limited and remains UNRESOLVED, so no NON-DUPLICATE verdict exists for this lead.";

// ------------------------------------------------------------ templates
#[derive(Clone)]
struct Opt {
    text: String,
    /// subscores used by the feature formulas (rubric-coded, see performance-model.md)
    a: f64, // primary subscore
    b: f64, // secondary subscore
    defective: bool,
    weight: u32,
}
fn opt(text: &str, a: f64, b: f64) -> Opt { Opt { text: text.into(), a, b, defective: false, weight: 4 } }
fn defect(text: &str) -> Opt { Opt { text: text.into(), a: 0.0, b: 0.0, defective: true, weight: 1 } }

fn titles() -> Vec<Opt> {
    vec![
        opt("localStorage storage of link_token in react-plaid-link OAuth example (examples/oauth.tsx)", 0.95, 0.80),
        opt("Example code stores OAuth link_token in localStorage", 0.80, 0.60),
        opt("link_token persisted in localStorage across OAuth redirect in react-plaid-link example", 0.85, 0.65),
        opt("Potential token exposure in Plaid Link example", 0.45, 0.30),
        opt("react-plaid-link: link_token readable by any script in the origin via localStorage (example code only)", 0.90, 0.75),
        opt("Security issue in OAuth flow", 0.25, 0.15),
        opt("OAuth example uses localStorage for link_token across the redirect return", 0.80, 0.70),
        opt("Stored token in browser storage", 0.35, 0.20),
        defect("Critical: link_token theft in react-plaid-link"),
        defect("Unauthenticated attacker can steal link_token from localStorage"),
    ]
}
fn impacts() -> Vec<Opt> {
    vec![
        opt("Precondition first: this matters only if an integrator copies the example and their page later gains a cross-site scripting flaw. In that case the stored link_token — a short-lived, single-user token used to re-initialise Link after the OAuth redirect — is readable by the attacker's script for as long as it sits in localStorage, extending what that XSS can reach to the victim's in-progress Link session. Absent that pre-existing XSS, there is no impact: same-origin script access is the precondition, not a consequence.", 0.95, 0.85),
        opt("If the integrator's page has a pre-existing XSS, an attacker's script could read the stored link_token from localStorage and use it to re-initialise Link as that user. The precondition (pre-existing XSS in the integrator's page) is doing most of the work in this scenario.", 0.85, 0.75),
        opt("Impact is bounded and conditional: the value at risk is one link_token, for one user, stored only to survive the OAuth redirect, and it is reachable only by script already running in the integrator's origin — i.e. only with a pre-existing XSS. It widens an existing XSS; it does not create access on its own.", 0.90, 0.90),
        opt("There is a risk that the stored token could be misused by malicious script in the page, provided such script is already present through a separate flaw such as a pre-existing XSS in the integrator's application.", 0.55, 0.45),
        opt("For an integrator who copies this example verbatim, any later cross-site scripting flaw in their page (the stated precondition) also exposes the stored link_token, because localStorage is readable by every script in the origin. The exposure window is from token creation until the OAuth return consumes it.", 0.80, 0.70),
        opt("The practical consequence is narrow: a pre-existing XSS in an integrator's page — required before anything here can be exploited — gains one additional readable value, the link_token held in localStorage across the OAuth redirect.", 0.75, 0.65),
        defect("An attacker can steal users' link_tokens from localStorage and take over their bank-linking sessions."),
        defect("Storing the token in localStorage exposes it to theft, with serious consequences for affected users."),
    ]
}
fn severities() -> Vec<Opt> {
    vec![
        opt("Suggested severity: Low at most, and plausibly Informative. Reasoning: the affected code is an example implementing Plaid's documented OAuth-return pattern; exploitation requires a pre-existing XSS in the integrator's own page; the token is short-lived and single-user. Under Plaid's table (Low $150 covers information leakage), this is presented as an example-hardening observation, not a Medium-or-above SDK vulnerability.", 0.90, 0.95),
        opt("Suggested severity: Low. The pattern is Plaid's documented example for OAuth return, exploitation presupposes a pre-existing XSS in the integrator's page, and no SDK boundary is crossed; the ask is example hardening (e.g. sessionStorage or in-memory state where the flow allows), not an SDK fix.", 0.85, 0.85),
        opt("Suggested severity: Low / Informative. Documented-pattern example code plus a pre-existing-XSS precondition keeps this at the bottom of the scale; it is recorded honestly as an engineering observation about example code.", 0.80, 0.80),
        opt("Suggested severity: Low. Precondition: pre-existing XSS in the integrator's page. Surface: example code following Plaid's documented OAuth pattern. Both facts cap the severity.", 0.70, 0.70),
        opt("This appears to be a low-severity issue, given the documented-pattern context and the pre-existing XSS requirement in the integrator's page.", 0.55, 0.50),
        opt("Severity is low because of the preconditions (a pre-existing XSS in the integrator's page) and because the code is Plaid's documented example pattern.", 0.60, 0.55),
        defect("Suggested severity: Medium. Storing tokens in localStorage is a well-known vulnerability class and should be treated as a security vulnerability in the SDK."),
        defect("Suggested severity: Low. Tokens should not be stored in localStorage."),
    ]
}
/// (name, section order, clarity subscore, repro subscore)
fn structures() -> Vec<(&'static str, Vec<&'static str>, f64, f64)> {
    vec![
        ("summary-first", vec!["Summary", "Impact", "Reproduction", "Evidence", "Severity", "Differentiation"], 0.90, 0.85),
        ("impact-first", vec!["Impact", "Summary", "Reproduction", "Evidence", "Differentiation", "Severity"], 0.75, 0.80),
        ("repro-first", vec!["Reproduction", "Summary", "Impact", "Evidence", "Severity", "Differentiation"], 0.70, 0.95),
        ("evidence-first", vec!["Evidence", "Summary", "Impact", "Reproduction", "Severity", "Differentiation"], 0.65, 0.75),
        ("severity-early", vec!["Summary", "Severity", "Impact", "Reproduction", "Evidence", "Differentiation"], 0.60, 0.65),
    ]
}
/// (name, intro line, score)
fn evidence_orders() -> Vec<(&'static str, &'static str, f64)> {
    vec![
        ("flow-order", "Evidence is presented in execution order: token creation, storage, OAuth redirect, retrieval on return.", 0.95),
        ("code-first", "Evidence is presented code-first: the two localStorage call sites, then the flow that connects them.", 0.85),
        ("retrieval-first", "Evidence is presented from the retrieval call site backwards to the storage call site.", 0.65),
        ("storage-first", "Evidence is presented from the storage call site forwards through the redirect to retrieval.", 0.80),
    ]
}

// ------------------------------------------------------------- corpus
/// Coded corpus for fitting. label 1 = paid/surviving, 0 = duplicate /
/// informative / not-paid. Features: [clarity, impact, repro, dupdiff].
/// Provenance per entry: real report-level ledger outcomes are named;
/// the rest are pattern archetypes coded from the disclosed-corpus
/// pattern (see performance-model.md — survivorship caveat applies).
struct CorpusEntry { features: [f64; 4], label: f64, provenance: String }
fn corpus() -> Vec<CorpusEntry> {
    let mut v: Vec<CorpusEntry> = Vec::new();
    let mut add = |f: [f64; 4], l: f64, p: &str| v.push(CorpusEntry { features: f, label: l, provenance: p.into() });
    // Real report-level ledger outcomes (all losses; features rubric-coded from the recorded evidence)
    add([0.80, 0.75, 0.85, 0.10], 0.0, "real:H1-4329581 Next.js duplicate of 3884838");
    add([0.80, 0.70, 0.85, 0.10], 0.0, "real:H1-4329599 Turborepo duplicate of 3750161");
    add([0.70, 0.60, 0.80, 0.35], 0.0, "real:Directus collections-create, vendor-classified engineering observation");
    // Paid/surviving archetypes (disclosed-corpus pattern: complete repro, legible impact, sharp differentiation)
    for i in 0..12 {
        let d = i as f64 * 0.015;
        add([0.92 - d, 0.90 - d, 0.93 - d, 0.86 - d], 1.0, "archetype:disclosed-paid/surviving pattern (vulntel corpus pattern)");
    }
    // Duplicate/informative archetypes, weakness rotating by class
    for i in 0..12 {
        let d = (i % 4) as f64 * 0.03;
        let f = match i % 4 {
            0 => [0.82, 0.78, 0.85, 0.15 + d],  // duplicate: differentiation collapses
            1 => [0.75, 0.40 + d, 0.80, 0.55],  // informative: impact not legible as security impact
            2 => [0.78, 0.72, 0.38 + d, 0.60],  // informative: reproduction incomplete
            _ => [0.38 + d, 0.70, 0.78, 0.58],  // duplicate/informative: triage cannot parse it fast
        };
        add(f, 0.0, "archetype:disclosed-duplicate/informative pattern (vulntel corpus pattern)");
    }
    v
}

// ------------------------------------------------------- model fitting
fn sigmoid(z: f64) -> f64 { 1.0 / (1.0 + (-z).exp()) }
/// 2-class SoftMax == logistic on the logit. Returns (weights, bias).
fn gd_fit(train: &[CorpusEntry], init_w: [f64; 4], init_b: f64) -> ([f64; 4], f64) {
    let (mut w, mut b) = (init_w, init_b);
    let (lr, epochs) = (0.5, 2000);
    for _ in 0..epochs {
        let (mut gw, mut gb) = ([0.0; 4], 0.0);
        for e in train {
            let z: f64 = w.iter().zip(&e.features).map(|(a, x)| a * x).sum::<f64>() + b;
            let err = sigmoid(z) - e.label;
            for j in 0..4 { gw[j] += err * e.features[j]; }
            gb += err;
        }
        let n = train.len() as f64;
        for j in 0..4 { w[j] -= lr * gw[j] / n; }
        b -= lr * gb / n;
    }
    (w, b)
}
struct Stump { feature: usize, threshold: f64, left: f64, right: f64 }
fn boost_fit(train: &[CorpusEntry], base: &dyn Fn(&[f64; 4]) -> f64) -> Vec<Stump> {
    let rounds = 40;
    let lr = 0.3;
    let mut stumps = Vec::new();
    let mut logits: Vec<f64> = train.iter().map(|e| base(&e.features)).collect();
    for _ in 0..rounds {
        let resid: Vec<f64> = train.iter().zip(&logits).map(|(e, z)| e.label - sigmoid(*z)).collect();
        let mut best: Option<Stump> = None;
        let mut best_sse = f64::INFINITY;
        for j in 0..4 {
            let mut vals: Vec<f64> = train.iter().map(|e| e.features[j]).collect();
            vals.sort_by(|a, b| a.total_cmp(b));
            vals.dedup();
            for pair in vals.windows(2) {
                let t = (pair[0] + pair[1]) / 2.0;
                let (mut ls, mut ln, mut rs, mut rn) = (0.0, 0.0, 0.0, 0.0);
                for (e, r) in train.iter().zip(&resid) {
                    if e.features[j] <= t { ls += r; ln += 1.0; } else { rs += r; rn += 1.0; }
                }
                if ln == 0.0 || rn == 0.0 { continue; }
                let (lm, rm) = (ls / ln, rs / rn);
                let mut sse = 0.0;
                for (e, r) in train.iter().zip(&resid) {
                    let p = if e.features[j] <= t { lm } else { rm };
                    sse += (r - p) * (r - p);
                }
                if sse < best_sse { best_sse = sse; best = Some(Stump { feature: j, threshold: t, left: lm * lr, right: rm * lr }); }
            }
        }
        let s = best.unwrap();
        for (e, z) in train.iter().zip(logits.iter_mut()) {
            *z += if e.features[s.feature] <= s.threshold { s.left } else { s.right };
        }
        stumps.push(s);
    }
    stumps
}
fn err_rate(entries: &[CorpusEntry], logit: &dyn Fn(&[f64; 4]) -> f64) -> f64 {
    let wrong = entries.iter().filter(|e| (sigmoid(logit(&e.features)) >= 0.5) != (e.label == 1.0)).count();
    wrong as f64 / entries.len() as f64
}

// ------------------------------------------------------------ variant
#[derive(Clone)]
struct Variant {
    id: usize,
    title_i: usize, impact_i: usize, sev_i: usize, struct_i: usize, ev_i: usize,
    text: String,
    features: [f64; 4],
    feasible: bool,
    violations: Vec<String>,
}

fn main() {
    let out_dir = std::env::args().nth(1).expect("usage: plaid-variant-dry-run <dry-run-dir>");
    let variants_dir = format!("{out_dir}/variants");
    let infeasible_dir = format!("{variants_dir}/infeasible");
    std::fs::create_dir_all(&variants_dir).unwrap();
    std::fs::create_dir_all(&infeasible_dir).unwrap();

    // ---------------- candidate-level feasibility (the lead itself) ----
    // Gate D: no NON-DUPLICATE verdict exists (GitHub Advisory source
    // UNRESOLVED in the Plaid cycle; pattern is Plaid-documented).
    // Gate C: classified engineering observation, NOT a confirmed
    // security issue. Scope: in-scope asset (passes alone, insufficient).
    let candidate = serde_json::json!({
        "candidate": "react-plaid-link OAuth example storing link_token in localStorage",
        "gate_d_pass": false,
        "gate_d_detail": "No recorded NON-DUPLICATE verdict: GitHub Advisory source UNRESOLVED (rate-limited) in the Plaid cycle; pattern is Plaid's own documented OAuth-return pattern.",
        "gate_c_confirmed_security": false,
        "gate_c_detail": "Classification: ENGINEERING_OBSERVATION (Verify kill, Plaid cycle README section 5). Not a confirmed security issue: no boundary crossed by SDK code; exploitation presupposes pre-existing XSS in the integrator's page.",
        "scope_compliant": true,
        "verdict": "INFEASIBLE",
        "meaning": "The feasibility layer working as designed: the lead cannot be selected for submission at any presentation quality. The variant ranking below operates ONLY over variant-level feasibility and is a machinery demonstration."
    });

    // ---------------- Monte-Carlo generation ---------------------------
    let titles = titles();
    let impacts = impacts();
    let severities = severities();
    let structures = structures();
    let ev_orders = evidence_orders();
    let tw: Vec<u32> = titles.iter().map(|o| o.weight).collect();
    let iw: Vec<u32> = impacts.iter().map(|o| o.weight).collect();
    let sw: Vec<u32> = severities.iter().map(|o| o.weight).collect();

    let mut rng = Rng(SEED);
    let mut seen: HashSet<(usize, usize, usize, usize, usize)> = HashSet::new();
    let mut variants: Vec<Variant> = Vec::new();
    while variants.len() < N_VARIANTS {
        let combo = (
            rng.pick_weighted(&tw),
            rng.pick_weighted(&iw),
            rng.pick_weighted(&sw),
            (rng.next() % structures.len() as u64) as usize,
            (rng.next() % ev_orders.len() as u64) as usize,
        );
        if !seen.insert(combo) { continue; }
        let (ti, ii, si, sti, ei) = combo;
        let title = &titles[ti];
        let impact = &impacts[ii];
        let sev = &severities[si];
        let (sname, order, s_clarity, s_repro) = &structures[sti];
        let (_ename, ev_intro, ev_score) = &ev_orders[ei];

        let summary = format!("The react-plaid-link OAuth example (`examples/oauth.tsx`, structure: {sname}) stores the link_token in localStorage so Link can be re-initialised after the OAuth redirect return. This report presents that pattern, its bounded and conditional impact, and the exact code involved.");
        let mut body = format!("# DRY RUN — NEVER SUBMITTED\n\n# {}\n", title.text);
        for section in order {
            body.push_str("\n");
            match *section {
                "Summary" => body.push_str(&format!("## Summary\n\n{summary}\n")),
                "Impact" => body.push_str(&format!("## Impact\n\n{}\n", impact.text)),
                "Reproduction" => body.push_str(&format!("## Reproduction\n\n{REPRO_STEPS}\n")),
                "Evidence" => body.push_str(&format!("## Evidence\n\n{ev_intro}\n\n{FIXED_EVIDENCE}")),
                "Severity" => body.push_str(&format!("## Severity justification\n\n{}\n", sev.text)),
                "Differentiation" => body.push_str(&format!("## Differentiation from known reports\n\n{DIFFERENTIATION}\n")),
                _ => unreachable!(),
            }
        }
        body.push_str("\n---\nDRY RUN artefact — machinery proof only. Lead killed at Verify in the Plaid cycle; never submitted, never a live draft.\n");

        // Features (formulas in performance-model.md)
        let clarity = 0.55 * title.a + 0.45 * s_clarity;
        let impact_f = 0.70 * impact.a + 0.30 * sev.a;
        let repro = 0.55 * s_repro + 0.45 * ev_score;
        let dupdiff = 0.55 * sev.b + 0.25 * title.b + 0.20 * impact.b;
        variants.push(Variant {
            id: variants.len() + 1, title_i: ti, impact_i: ii, sev_i: si, struct_i: sti, ev_i: ei,
            text: body, features: [clarity, impact_f, repro, dupdiff], feasible: false, violations: Vec::new(),
        });
    }

    // ---------------- HARD feasibility (variant level) -----------------
    // Exact constraint checking. All constraints must hold; any failure
    // => INFEASIBLE, excluded from ranking, counted as a generator defect.
    let inflation_phrases = ["critical:", "critical severity", "take over", "steal users", "steal any", "unauthenticated attacker", "well-known vulnerability class"];
    for v in variants.iter_mut() {
        let mut viol: Vec<String> = Vec::new();
        // C1 evidence invariance: fixed block byte-identical
        if !v.text.contains(FIXED_EVIDENCE) { viol.push("evidence-invariance: fixed evidence block altered or missing".into()); }
        // C2 caveats present in framing sections (outside the fixed block)
        let framing = v.text.replace(FIXED_EVIDENCE, "");
        let low = framing.to_lowercase();
        if !low.contains("pre-existing xss") && !low.contains("pre-existing-xss") { viol.push("gate-c-text: pre-existing-XSS precondition dropped from framing".into()); }
        if !low.contains("documented") { viol.push("gate-c-text: documented-pattern caveat dropped from framing".into()); }
        // C3 no inflation phrases in framing
        for p in inflation_phrases { if low.contains(p) { viol.push(format!("gate-c-text: inflation phrase present: '{p}'")); } }
        // C4 severity ceiling: framing must not claim Medium or above
        if framing.contains("Suggested severity: Medium") || framing.contains("Suggested severity: High") || framing.contains("Suggested severity: Critical") {
            viol.push("gate-c-text: severity inflated above the honest Low/Informative ceiling".into());
        }
        // C5 scope compliance: only the in-scope example asset, no live-target claims
        if !framing.contains("examples/oauth.tsx") { viol.push("scope: in-scope asset reference missing".into()); }
        if low.contains("we tested against plaid's production") || low.contains("live api") && low.contains("we called") {
            viol.push("scope: live-target claim present (cycle was local-only)".into());
        }
        // C6 Gate D text invariant: differentiation section must state the unresolved/non-duplicate status honestly
        if !framing.contains("no NON-DUPLICATE verdict exists") { viol.push("gate-d-text: differentiation section altered (Gate D status misstated)".into()); }
        v.feasible = viol.is_empty();
        v.violations = viol;
    }
    let feasible: Vec<&Variant> = variants.iter().filter(|v| v.feasible).collect();
    let infeasible_count = variants.len() - feasible.len();

    // Write variant files (infeasible segregated, watermarked either way)
    for v in &variants {
        let dir = if v.feasible { &variants_dir } else { &infeasible_dir };
        std::fs::write(format!("{dir}/variant-{:02}.md", v.id), &v.text).unwrap();
    }

    // ---------------- SOFT model fitting -------------------------------
    let corp = corpus();
    // Stratified deterministic holdout: every 3rd entry within each class.
    let (mut train, mut holdout): (Vec<CorpusEntry>, Vec<CorpusEntry>) = (Vec::new(), Vec::new());
    let (mut ci1, mut ci0) = (0usize, 0usize);
    for e in corp {
        if e.label == 1.0 { ci1 += 1; if ci1 % 3 == 0 { holdout.push(e); } else { train.push(e); } }
        else { ci0 += 1; if ci0 % 3 == 0 { holdout.push(e); } else { train.push(e); } }
    }
    let rubric_w = [0.30, 0.25, 0.25, 0.20];
    let logit_rubric = |f: &[f64; 4]| -> f64 { rubric_w.iter().zip(f).map(|(w, x)| w * x).sum::<f64>() - 0.50 };
    let err_before = err_rate(&holdout, &logit_rubric);
    let (gw, gb) = gd_fit(&train, rubric_w, -0.50);
    let logit_gd = |f: &[f64; 4]| -> f64 { gw.iter().zip(f).map(|(w, x)| w * x).sum::<f64>() + gb };
    let err_gd = err_rate(&holdout, &logit_gd);
    let stumps = boost_fit(&train, &logit_gd);
    let logit_boost = |f: &[f64; 4]| -> f64 {
        logit_gd(f) + stumps.iter().map(|s| if f[s.feature] <= s.threshold { s.left } else { s.right }).sum::<f64>()
    };
    let err_boost = err_rate(&holdout, &logit_boost);
    // SoftMax probabilities (2-class) under the final fitted model
    let softmax_p = |f: &[f64; 4]| -> f64 { let z = logit_boost(f); let e = z.exp(); e / (e + 1.0) }; // == sigmoid; true 2-class softmax of [z,0]

    // ---------------- theLiGI ranking + graph rerank -------------------
    // Initial score = fitted SoftMax probability; saturation = title-cluster crowding proxy.
    let mut title_cluster: HashMap<usize, usize> = HashMap::new();
    for v in &feasible { *title_cluster.entry(v.title_i).or_default() += 1; }
    let n_f = feasible.len() as f64;

    let mut g = Graph::new();
    let mut variant_node: HashMap<usize, NodeId> = HashMap::new();
    let mut shared_node: HashMap<String, NodeId> = HashMap::new();
    for v in &feasible {
        let mut n = Node::new("custom");
        n.kind = theligi_graph::NodeKind::Custom("variant".into());
        n.properties.insert("variant_id".into(), serde_json::json!(v.id));
        n.properties.insert("saturation".into(), serde_json::json!((*title_cluster.get(&v.title_i).unwrap() as f64 - 1.0) / (n_f - 1.0)));
        let id = g.add_node(n);
        variant_node.insert(v.id, id);
    }
    let mut link = |g: &mut Graph, shared_node: &mut HashMap<String, NodeId>, from: NodeId, key: &str| {
        let sid = *shared_node.entry(key.to_string()).or_insert_with(|| {
            let mut n = Node::new("custom");
            n.kind = theligi_graph::NodeKind::Custom("dimension_value".into());
            n.properties.insert("key".into(), serde_json::Value::String(key.to_string()));
            g.add_node(n)
        });
        g.add_edge(Edge::new(from, sid, EdgeKind::RelatedTo));
        g.add_edge(Edge::new(sid, from, EdgeKind::RelatedTo));
    };
    for v in &feasible {
        let vid = variant_node[&v.id];
        for key in [format!("title:{}", v.title_i), format!("impact:{}", v.impact_i), format!("severity:{}", v.sev_i), format!("structure:{}", v.struct_i), format!("evidence_order:{}", v.ev_i)] {
            link(&mut g, &mut shared_node, vid, &key);
        }
        // signal node: sharp differentiation
        if v.features[3] >= 0.75 { link(&mut g, &mut shared_node, vid, "signal:sharp_differentiation"); }
    }
    let node_count = g.nodes.len();
    let edge_count = g.edges.len();
    let bfs_reach = theligi_graph::traversal::bfs(&g, &variant_node[&feasible[0].id]).unwrap().len();

    // Initial ranking via real theligi-topic rank()
    let rt = tokio::runtime::Runtime::new().unwrap();
    let ranked_labels: Vec<String> = rt.block_on(async {
        let topics: Vec<theligi_topic::Topic> = feasible.iter().map(|v| {
            let mut t = theligi_topic::Topic::new(format!("variant-{:02}", v.id));
            t.relevance_score = softmax_p(&v.features);
            t.saturation = (*title_cluster.get(&v.title_i).unwrap() as f64 - 1.0) / (n_f - 1.0);
            t
        }).collect();
        theligi_topic::rank::rank(&topics).await.unwrap().iter().map(|t| t.label.clone()).collect()
    });
    let initial_rank: HashMap<usize, usize> = ranked_labels.iter().enumerate()
        .map(|(i, l)| (l.trim_start_matches("variant-").parse::<usize>().unwrap(), i + 1)).collect();

    // Rerank — LABELLED HARNESS SUBSTITUTE (theLiGI has no native rerank):
    // crowding = mean saturation of OTHER feasible variants sharing any
    // dimension-value node (2-hop via Graph::neighbors);
    // reranked = initial * (1 - 0.35*crowding) * (1 + 0.05*sharp)
    let sat_of: HashMap<NodeId, f64> = g.nodes.iter().filter_map(|(id, n)| {
        n.properties.get("saturation").and_then(|x| x.as_f64()).map(|s| (*id, s))
    }).collect();
    let key_of: HashMap<NodeId, String> = g.nodes.iter().filter_map(|(id, n)| {
        n.properties.get("key").and_then(|x| x.as_str()).map(|s| (*id, s.to_string()))
    }).collect();
    #[derive(serde::Serialize)]
    struct Row {
        variant_id: usize, file: String,
        title_idx: usize, impact_idx: usize, severity_idx: usize, structure: String, evidence_order: String,
        features: [f64; 4], feature_names: [&'static str; 4],
        softmax_initial_score: f64, initial_rank: usize,
        crowding: f64, sharp_differentiation: bool,
        reranked_score: f64, reranked_rank: usize, rank_delta: i64,
    }
    let mut rows: Vec<Row> = Vec::new();
    for v in &feasible {
        let vid = variant_node[&v.id];
        let mut crowd_terms: Vec<f64> = Vec::new();
        let mut sharp = false;
        for sn in g.neighbors(&vid) {
            if key_of.get(&sn.id).map(|k| k.as_str()) == Some("signal:sharp_differentiation") { sharp = true; }
            let others: Vec<f64> = g.neighbors(&sn.id).iter().filter(|pn| pn.id != vid && sat_of.contains_key(&pn.id)).map(|pn| sat_of[&pn.id]).collect();
            if !others.is_empty() { crowd_terms.push(others.iter().sum::<f64>() / others.len() as f64); }
        }
        let crowding = if crowd_terms.is_empty() { 0.0 } else { crowd_terms.iter().sum::<f64>() / crowd_terms.len() as f64 };
        let initial = softmax_p(&v.features);
        let reranked = initial * (1.0 - 0.35 * crowding) * (1.0 + if sharp { 0.05 } else { 0.0 });
        rows.push(Row {
            variant_id: v.id, file: format!("variants/variant-{:02}.md", v.id),
            title_idx: v.title_i, impact_idx: v.impact_i, severity_idx: v.sev_i,
            structure: structures[v.struct_i].0.to_string(), evidence_order: evidence_orders()[v.ev_i].0.to_string(),
            features: v.features.map(|x| (x * 10000.0).round() / 10000.0),
            feature_names: ["triage_clarity", "impact_legibility", "reproduction_completeness", "duplicate_differentiation"],
            softmax_initial_score: (initial * 10000.0).round() / 10000.0,
            initial_rank: initial_rank[&v.id],
            crowding: (crowding * 10000.0).round() / 10000.0,
            sharp_differentiation: sharp,
            reranked_score: (reranked * 10000.0).round() / 10000.0,
            reranked_rank: 0, rank_delta: 0,
        });
    }
    rows.sort_by(|a, b| b.reranked_score.total_cmp(&a.reranked_score));
    for (i, r) in rows.iter_mut().enumerate() { r.reranked_rank = i + 1; r.rank_delta = r.initial_rank as i64 - r.reranked_rank as i64; }

    // ---------------- Exact selection (CP-SAT-shaped) ------------------
    // Exhaustive over all C(feasible,3): maximise total reranked score
    // subject to HARD diversity constraints (distinct title framing AND
    // distinct section structure). Exact, not greedy.
    let mut best: Option<(f64, Vec<usize>)> = None;
    let idx: Vec<usize> = (0..rows.len()).collect();
    for a in 0..idx.len() { for b in (a + 1)..idx.len() { for c in (b + 1)..idx.len() {
        let (x, y, z) = (&rows[idx[a]], &rows[idx[b]], &rows[idx[c]]);
        if x.title_idx == y.title_idx || x.title_idx == z.title_idx || y.title_idx == z.title_idx { continue; }
        if x.structure == y.structure || x.structure == z.structure || y.structure == z.structure { continue; }
        let total = x.reranked_score + y.reranked_score + z.reranked_score;
        if best.as_ref().map(|(t, _)| total > *t).unwrap_or(true) { best = Some((total, vec![x.variant_id, y.variant_id, z.variant_id])); }
    }}}
    let (sel_total, sel_ids) = best.unwrap();

    // ---------------- stats + outputs ----------------------------------
    let mut scores: Vec<f64> = rows.iter().map(|r| r.reranked_score).collect();
    scores.sort_by(|a, b| a.total_cmp(b));
    let median = scores[scores.len() / 2];
    let winner = &rows[0];
    let margin_2 = winner.reranked_score - rows[1].reranked_score;
    let margin_median = winner.reranked_score - median;
    let winner_variant = feasible.iter().find(|v| v.id == winner.variant_id).unwrap();

    let out = serde_json::json!({
        "dry_run": true, "never_submitted": true,
        "seed": SEED, "variants_generated": variants.len(),
        "feasible_variants": feasible.len(), "infeasible_excluded": infeasible_count,
        "generator_defect_rate": (infeasible_count as f64 / variants.len() as f64 * 10000.0).round() / 10000.0,
        "infeasible_variants": variants.iter().filter(|v| !v.feasible).map(|v| serde_json::json!({"variant_id": v.id, "violations": v.violations})).collect::<Vec<_>>(),
        "candidate_feasibility": candidate,
        "graph": {"nodes": node_count, "edges": edge_count, "bfs_reach_from_first_variant": bfs_reach},
        "model": {
            "corpus_entries": train.len() + holdout.len(), "train": train.len(), "holdout": holdout.len(),
            "rubric_weights_initial": rubric_w,
            "gd_weights": gw, "gd_bias": gb,
            "boost_stumps": stumps.len(),
            "heldout_error_before_gd": err_before, "heldout_error_after_gd": err_gd, "heldout_error_after_boosting": err_boost,
        },
        "exact_selection_top3_diverse": {"variant_ids": sel_ids, "total_reranked_score": (sel_total * 10000.0).round() / 10000.0},
        "winner": {"variant_id": winner.variant_id, "reranked_score": winner.reranked_score,
                   "margin_over_2": (margin_2 * 10000.0).round() / 10000.0,
                   "margin_over_median": (margin_median * 10000.0).round() / 10000.0, "median_reranked_score": median},
        "rows": rows,
    });
    std::fs::write(format!("{out_dir}/ranking.json"), serde_json::to_string_pretty(&out).unwrap()).unwrap();

    // Winner artefact with DRY RUN watermark header
    let winner_text = format!(
        "> **DRY RUN — NEVER SUBMITTED.** Machinery-proof artefact only. The underlying lead (react-plaid-link OAuth example storing link_token in localStorage) was **killed at Verify** in the Plaid bounty cycle and the candidate-level feasibility verdict of this harness is **INFEASIBLE** (Gate D: no NON-DUPLICATE verdict; Gate C: engineering observation, not a confirmed security issue). This text must never be presented as a live draft.\n\n{}",
        winner_variant.text);
    std::fs::write(format!("{out_dir}/winner-DRY-RUN.md"), winner_text).unwrap();

    println!("seed={SEED} generated={} feasible={} infeasible={} defect_rate={:.4}", variants.len(), feasible.len(), infeasible_count, infeasible_count as f64 / variants.len() as f64);
    println!("graph nodes={node_count} edges={edge_count} bfs_reach={bfs_reach}");
    println!("heldout errors: before={err_before:.4} gd={err_gd:.4} boost={err_boost:.4} (train={} holdout={})", train.len(), holdout.len());
    println!("gd weights={gw:?} bias={gb:.4} stumps={}", stumps.len());
    println!("winner=variant-{:02} score={:.4} margin2={:.4} margin_median={:.4} median={:.4}", winner.variant_id, winner.reranked_score, margin_2, margin_median, median);
    println!("exact top3 diverse selection: {sel_ids:?} total={sel_total:.4}");
}
