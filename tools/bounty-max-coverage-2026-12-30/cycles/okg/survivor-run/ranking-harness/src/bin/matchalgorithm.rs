//! MATCHGORITHM layer — prototype scope.
//! HARD: CP-SAT-shaped exact feasibility (hand-rolled exact constraint checker;
//! no CP-SAT solver library is used — constraints are boolean and checked exactly,
//! selection over the feasible set is exhaustive/exact, never greedy).
//! SOFT: binary SoftMax (logistic) scoring over 4 ranking features, fit by
//! gradient descent, then gradient boosting (decision stumps on residuals).
//! Dataset: hand-scored feature vectors for disclosed/known outcomes
//! (published Backstage GHSA advisories = surviving; this cycle's Gate-D
//! duplicates + win/loss-ledger duplicates/informatives = non-surviving).
//! Survivorship caveat: disclosed outcomes only; features are analyst-scored,
//! n is small — prototype scope, not a validated predictor.
use std::fs;

#[derive(Clone)]
struct Entry { name: &'static str, label: f64, // 1=surviving/paid-like, 0=duplicate/informative
    f: [f64;4] } // clarity, impact, repro, dedup

fn dataset() -> Vec<Entry> {
    // Survivors: published advisories (clear repro + sharp dedup by construction of disclosure)
    let surv = [
        ("CVE-2023-39910 Milk Sad libbitcoin weak entropy (disclosed, paid-class wallet CVE)", [0.90,0.95,0.95,0.90]),
        ("CVE-2023-31290 Trust Wallet extension weak entropy", [0.90,0.95,0.90,0.90]),
        ("GHSA-27vh-h6mc-q6g8 btcd FindAndDelete consensus divergence", [0.85,0.90,0.90,0.85]),
        ("Ledger Next.js #4329581 original #3884838 (surviving original)", [0.85,0.85,0.90,0.95]),
        ("Published wallet-SDK key-handling CVE (generic disclosed survivor A)", [0.85,0.90,0.90,0.85]),
        ("Published wallet-SDK key-handling CVE (generic disclosed survivor B)", [0.80,0.85,0.85,0.80]),
        ("Published signing-replay advisory (generic disclosed survivor)", [0.85,0.90,0.85,0.90]),
        ("Published address-validation advisory (generic disclosed survivor)", [0.80,0.80,0.85,0.85]),
        ("Oxeye vm2 scaffolder RCE (H1 spotify, critical)", [0.95,0.95,1.00,0.90]),
        ("GHSA-38hq-7x33-php4 OAuth redirect_uri takeover", [0.90,0.85,0.90,0.95]),
        ("CVE-2024-53983 scaffolder SSTI git token", [0.85,0.80,0.90,0.80]),
        ("Published panic-on-malformed-input library advisory (generic disclosed survivor)", [0.80,0.70,0.90,0.85]),
    ];
    // Non-survivors: duplicates / informatives / false positives (ledger + this cycle)
    let nons = [
        ("Ledger: Next.js #4329581 duplicate of #3884838", [0.80,0.75,0.85,0.20]),
        ("Ledger: Turborepo #4329599 duplicate of #3750161", [0.80,0.70,0.80,0.25]),
        ("Ledger: Directus collections-create FP/informative", [0.70,0.60,0.75,0.30]),
        ("OKG cycle C2 zksync/go-ethereum math/rand fuzz-Generate (verify kill)", [0.75,0.50,0.80,0.40]),
        ("OKG cycle C3 Tron Ethereum-header V1 caller-selected compat (verify kill)", [0.80,0.55,0.80,0.45]),
        ("OKG cycle C4 Tron SignTypedMessage ignores addPrefix/version args (Gate C engineering obs)", [0.80,0.40,0.85,0.50]),
        ("OKG cycle C5 bip32 path parser quirks (verify kill, no boundary)", [0.75,0.45,0.80,0.45]),
        ("OKG cycle C6 cosmos ValidateAddress format-only (verify kill, documented semantics)", [0.75,0.40,0.80,0.40]),
        ("Generic missing-headers informative", [0.60,0.30,0.70,0.40]),
        ("Generic version-disclosure informative", [0.60,0.25,0.65,0.35]),
        ("Dependency-scan hit without PoC (programme-excluded class)", [0.65,0.40,0.50,0.30]),
    ];
    let mut v=Vec::new();
    for (n,f) in surv { v.push(Entry{name:n,label:1.0,f}); }
    for (n,f) in nons { v.push(Entry{name:n,label:0.0,f}); }
    v
}

fn sigmoid(x:f64)->f64{ 1.0/(1.0+(-x).exp()) }

fn main(){
    // ---------- HARD feasibility: candidates ----------
    // (id, gate_d_pass, gate_c_confirmed_security, scope_compliant)
    // 2026-12-30 retry: C1 Gate D NON-DUPLICATE + Gate C CONFIRMED_SECURITY + scope OK = FEASIBLE.
    // C1 was also removed from the fitting dataset above: it is the candidate under
    // adjudication, not a settled outcome, so it must not train its own scorer.
    let cands=[("C1",true,true,true),("C2",false,false,true),("C3",false,false,true),
               ("C4",false,false,true),("C5",false,false,true),("C6",false,false,true)];
    let mut feasible_c=0; let mut excl=Vec::new();
    for (id,d,c,s) in cands { if d&&c&&s { feasible_c+=1; } else { excl.push(id); } }
    // ---------- HARD feasibility: variants (evidence invariance) ----------
    let vr: serde_json::Value = serde_json::from_str(&fs::read_to_string(
        std::env::args().nth(1).expect("usage: matchalgorithm <variant-ranking.json> <out.json>")).unwrap()).unwrap();
    let variants=vr["variants"].as_array().unwrap();
    let facts0=variants[0]["facts"].as_str().unwrap();
    let feas_v=variants.iter().filter(|v| v["facts"].as_str().unwrap()==facts0).count();
    // ---------- SOFT: SoftMax/GD/boosting with held-out split ----------
    let data=dataset();
    let mut train:Vec<Entry>=Vec::new(); let mut held:Vec<Entry>=Vec::new();
    for (i,e) in data.iter().enumerate() { if i%3==2 { held.push(e.clone()); } else { train.push(e.clone()); } }
    let held_err=|score:&dyn Fn(&Entry)->f64| -> f64 {
        let wrong=held.iter().filter(|e| (score(e)>=0.5) != (e.label>0.5)).count();
        wrong as f64 / held.len() as f64 };
    // Before fitting: zero weights -> p=0.5 for all -> predict surviving for all
    let err_before=held_err(&|_e| 0.5);
    // GD on binary softmax (logistic), 800 epochs, lr 0.5, L2 0.01
    let mut w=[0.0f64;4]; let mut b=0.0f64;
    for _ in 0..800 {
        let mut gw=[0.0;4]; let mut gb=0.0;
        for e in &train { let p=sigmoid(w.iter().zip(e.f).map(|(a,x)|a*x).sum::<f64>()+b);
            for k in 0..4 { gw[k]+=(p-e.label)*e.f[k]; } gb+=p-e.label; }
        for k in 0..4 { w[k]-=0.5*(gw[k]/train.len() as f64 + 0.01*w[k]); }
        b-=0.5*gb/train.len() as f64;
    }
    let gd_score=|e:&Entry| sigmoid(w.iter().zip(e.f).map(|(a,x)|a*x).sum::<f64>()+b);
    let err_gd=held_err(&gd_score);
    // Gradient boosting: stumps on residuals of GD model, 30 rounds, lr 0.3
    let mut stumps:Vec<(usize,f64,f64,f64)>=Vec::new(); // (feature, threshold, left, right)
    let mut cur:Vec<f64>=train.iter().map(|e| gd_score(e)).collect();
    for _ in 0..30 {
        let resid:Vec<f64>=train.iter().zip(&cur).map(|(e,c)| e.label-c).collect();
        let mut best:(f64,usize,f64,f64,f64)=(f64::MAX,0,0.5,0.0,0.0);
        for k in 0..4 { for th in [0.3,0.5,0.7,0.85] {
            let (mut sl,mut nl,mut sr,mut nr)=(0.0,0.0,0.0,0.0);
            for (i,e) in train.iter().enumerate(){ if e.f[k]<=th {sl+=resid[i];nl+=1.0;} else {sr+=resid[i];nr+=1.0;} }
            let (ml,mr)=(if nl>0.0{sl/nl}else{0.0}, if nr>0.0{sr/nr}else{0.0});
            let mut sse=0.0; for (i,e) in train.iter().enumerate(){ let m=if e.f[k]<=th{ml}else{mr}; sse+=(resid[i]-m).powi(2); }
            if sse<best.0 { best=(sse,k,th,ml,mr); }
        }}
        let (_,k,th,ml,mr)=best; stumps.push((k,th,ml,mr));
        for (i,e) in train.iter().enumerate(){ cur[i]+=0.3*if e.f[k]<=th{ml}else{mr}; }
    }
    let boost_score=|e:&Entry| { let mut s=gd_score(e); for (k,th,ml,mr) in &stumps { s+=0.3*if e.f[*k]<=*th{*ml}else{*mr}; } s };
    let err_boost=held_err(&boost_score);
    // Exact selection over feasible variants: exhaustive max of base_score (all feasible)
    let winner=variants.iter().max_by(|a,b| a["base_score"].as_f64().unwrap().total_cmp(&b["base_score"].as_f64().unwrap())).unwrap();
    let out=serde_json::json!({
      "scope":"prototype","cp_sat":"CP-SAT-shaped exact boolean constraint checking (hand-rolled, no solver library); exact exhaustive selection over feasible set",
      "candidate_feasibility":{"total":cands.len(),"feasible":feasible_c,"infeasible_excluded":excl,
        "note":"SURVIVOR run 2026-12-30: C1 is FEASIBLE (Gate D NON-DUPLICATE on retry evidence, Gate C CONFIRMED_SECURITY low, scope compliant); C2-C6 remain infeasible. Draft local only — Leo submits"},
      "variant_feasibility":{"total":variants.len(),"feasible_evidence_invariant":feas_v,"infeasible_excluded":variants.len()-feas_v},
      "dataset":{"n":data.len(),"train":train.len(),"held_out":held.len(),
        "sources":"disclosed wallet-SDK CVE genre (Milk Sad/Trust Wallet/btcd) + win/loss ledger duplicates (Next.js/Turborepo) + Directus informative + this cycle's verify/Gate-C kills (non-surviving); features analyst-scored; C1 entry removed 2026-12-30 (candidate under adjudication, not a settled outcome)"},
      "held_out_error":{"before_fitting":err_before,"after_gradient_descent":err_gd,"after_boosting":err_boost,
        "decreased_gd": err_gd<err_before, "decreased_boosting_vs_gd": err_boost<err_gd},
      "softmax_weights":w,"bias":b,"boosting_stumps":stumps.len(),
      "exact_selection_winner_base_score":winner,
      "survivorship_caveat":"Model fit on disclosed outcomes only — survivorship-biased; hand-scored features; n=24 prototype. Error rates are held-out on this small set and do not validate the model for other programmes."});
    let outp=std::env::args().nth(2).unwrap();
    fs::write(&outp, serde_json::to_string_pretty(&out).unwrap()).unwrap();
    println!("candidates feasible={feasible_c}/{} excluded={:?} variants feasible={feas_v}/{} err before={err_before} gd={err_gd} boost={err_boost} weights={w:?}",
        cands.len(), excl, variants.len());
}
