//! SURVIVOR-run report-variant Monte Carlo + ranking for candidate C1 (OKG/Tron),
//! rerun 2026-12-30 after Gate D retry (NON-DUPLICATE) and EXECUTED reproduction.
//! Copy of the dry-run harness with updated FIXED FACTS; dry-run original untouched.
//! REAL theLiGI: theligi_graph::{Graph,Node,Edge,NodeKind,EdgeKind}, traversal::bfs,
//! Graph::neighbors, theligi_topic::rank::rank.
//! SUBSTITUTE (labelled, as in survey pack): feature scoring + graph rerank —
//! theLiGI has no rerank function; rerank here uses only graph primitives + documented arithmetic.
//! Factual evidence content is FIXED across all variants; only presentation varies.
use std::collections::{HashMap, HashSet};
use theligi_graph::{Edge, EdgeKind, Graph, Node, NodeId, NodeKind};

const FACTS: &str = "FACTS-FIXED: In coins/tron/tron.go (okx/go-wallet-sdk @ 89c5153f4669b0d81658b37bae902b62d495d574), VerifyMessage (line 493), VerifyMessageWithAddress (line 522) and VerifyMessageV1 (line 550) hex-decode the caller-supplied signature and index sigTemp[64] / slice sigTemp[32:64] with NO length check, so a signature shorter than 65 bytes panics (index out of range) instead of returning an error. Sibling verify paths DO check: coins/ethereum EcRecoverPubKey/EcRecoverPubKeyBytes return 'signature too short' for len<65, coins/solana VerifySignedMessage* check lengths, coins/bitcoin MPCSignedMessage checks len<compactSigSize. Reproduction EXECUTED 2026-12-30 (sandboxed go1.25.5, harness tron_verify_panic_test.go): all 9 short-signature cases (0, 1 and 62 decoded bytes x the three functions) panicked with runtime index/slice-bounds errors; the 65-byte control did not panic. Gate D NON-DUPLICATE (2026-12-30 retry: OSV 0 across 4 queries, deps.dev 0 advisoryKeys across 43 tron versions, GitHub code/issue search negative, local disclosed corpus 0 hits in 34,359 records, HackerOne disclosed search negative, NVD negative; repo-scoped GitHub Advisory REST endpoint still rate-limited and named as the one non-returning source). Gate C CONFIRMED_SECURITY: CWE-248/CWE-754 panic-on-untrusted-input, low-severity availability only, no key/funds impact.";

struct Lcg(u64);
impl Lcg { fn next(&mut self)->f64{ self.0=self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407); ((self.0>>33) as f64)/2147483648.0 } }

#[tokio::main]
async fn main(){
    let out_dir = std::env::args().nth(1).expect("usage: <out_dir>");
    let titles=["Tron VerifyMessage panics on short signature — no length check (reproduced)",
                "coins/tron: VerifyMessage / VerifyMessageWithAddress / VerifyMessageV1 index sigTemp[64] without length validation",
                "[Tron] Signature-verification functions crash on malformed (<65-byte) signatures",
                "go-wallet-sdk Tron verify trio lacks the length check its Ethereum/Solana/Bitcoin siblings have"];
    let impacts=["Impact first: any integrator verifying an attacker-supplied Tron signature can be crashed (panic, process DoS); no key/funds loss claimed.",
                 "Impact bounded: availability only — a malformed signature string crashes the calling process; severity low.",
                 "Impact last: after the executed reproduction output, state plainly that impact is a library-level panic/DoS, reproduced by the harness."];
    let structures=["summary>trace>control>limits","trace>summary>limits>control"];
    let evidences=["code-path first, advisory-difference second","advisory-difference first, code-path second"];
    // Monte Carlo: seeded sampling with replacement of presentation combos
    let mut rng=Lcg(20261230);
    let mut variants:Vec<serde_json::Value>=Vec::new();
    let mut seen=HashSet::new();
    for i in 0..48 {
        let t=(rng.next()*4.0) as usize; let im=(rng.next()*3.0) as usize; let s=(rng.next()*2.0) as usize; let e=(rng.next()*2.0) as usize;
        let key=format!("{t}-{im}-{s}-{e}"); let dup=!seen.insert(key.clone());
        // Feature scoring (substitute model, disclosed-corpus-derived features):
        // triage_clarity: short specific title + summary-first structure score high
        // impact_legibility: bounded impact phrasing scores high, inflated would score low (none inflated here)
        // reproduction_completeness: trace-first structure scores high (full call path present in all)
        // duplicate_differentiation: advisory-difference-first + bounded impact scores high
        let clarity = 0.55 + if t==1 {0.30} else if t==0 {0.20} else {0.05} + if s==0 {0.10} else {0.0};
        let impact_leg = 0.55 + if im==1 {0.35} else if im==0 {0.25} else {0.10};
        let repro = 0.75 + if s==1 {0.25} else {0.15}; // survivor run: reproduction EXECUTED, full harness output on file
        let dedup = 0.50 + if e==1 {0.35} else {0.15} + if im==1 {0.10} else {0.0};
        let jitter=(rng.next()-0.5)*0.02;
        let base=((clarity+impact_leg+repro+dedup)/4.0 + jitter).clamp(0.0,1.0);
        variants.push(serde_json::json!({"id":format!("V{:02}",i+1),"combo":key,"duplicate_sample":dup,
          "title":titles[t],"impact_phrasing":impacts[im],"structure":structures[s],"evidence_order":evidences[e],
          "facts":FACTS,"features":{"triage_clarity":round(clarity),"impact_legibility":round(impact_leg),
          "reproduction_completeness":round(repro),"duplicate_differentiation":round(dedup)},"base_score":round(base)}));
    }
    // Graph: variant -> feature-strength nodes
    let mut g=Graph::new(); let mut vnode:HashMap<String,NodeId>=HashMap::new(); let mut shared:HashMap<String,NodeId>=HashMap::new();
    for v in &variants {
        let mut n=Node::new("custom"); n.kind=NodeKind::Custom("variant".into());
        n.properties.insert("key".into(), serde_json::Value::String(v["id"].as_str().unwrap().into()));
        let id=g.add_node(n); vnode.insert(v["id"].as_str().unwrap().into(), id);
        for (fname,fval) in v["features"].as_object().unwrap() {
            if fval.as_f64().unwrap()>=0.85 {
                let k=format!("strong:{fname}");
                let sid=*shared.entry(k.clone()).or_insert_with(||{ let mut sn=Node::new("custom"); sn.kind=NodeKind::Custom("feature".into()); sn.properties.insert("key".into(), serde_json::Value::String(k)); g.add_node(sn)});
                g.add_edge(Edge::new(id,sid,EdgeKind::RelatedTo)); g.add_edge(Edge::new(sid,id,EdgeKind::RelatedTo));
            }
        }
    }
    let bfs=theligi_graph::traversal::bfs(&g,&vnode["V01"]).unwrap().len();
    // Initial rank: real theLiGI topic rank
    let mut topics:Vec<theligi_topic::Topic>=variants.iter().map(|v|{ let mut t=theligi_topic::Topic::new(v["id"].as_str().unwrap().to_owned()); t.relevance_score=v["base_score"].as_f64().unwrap(); t.saturation=0.0; t}).collect();
    let ranked=theligi_topic::rank::rank(&topics).await.unwrap(); topics.clear();
    let init_rank:HashMap<String,usize>=ranked.iter().enumerate().map(|(i,t)|(t.label.clone(),i+1)).collect();
    // Rerank substitute: variants sharing strong-feature nodes with many peers get small consensus boost
    let mut rows:Vec<serde_json::Value>=Vec::new();
    for v in &variants {
        let id=vnode[v["id"].as_str().unwrap()];
        let neigh=g.neighbors(&id); let strong=neigh.len() as f64;
        let peers:HashSet<NodeId>=neigh.iter().flat_map(|n| g.neighbors(&n.id).into_iter().map(|p|p.id)).collect();
        let reranked=(v["base_score"].as_f64().unwrap()*(1.0+0.03*strong)+0.002*(peers.len() as f64)).clamp(0.0,1.05);
        rows.push(serde_json::json!({"id":v["id"],"title":v["title"],"base_score":v["base_score"],"initial_rank":init_rank[v["id"].as_str().unwrap()],
          "strong_features":strong,"peer_variants":peers.len(),"reranked_score":round(reranked)}));
    }
    rows.sort_by(|a,b| b["reranked_score"].as_f64().unwrap().total_cmp(&a["reranked_score"].as_f64().unwrap()));
    for (i,r) in rows.iter_mut().enumerate(){ r["reranked_rank"]=serde_json::json!(i+1); }
    let margin=round(rows[0]["reranked_score"].as_f64().unwrap()-rows[1]["reranked_score"].as_f64().unwrap());
    let out=serde_json::json!({"dry_run":false,"candidate":"C1-tron-verify-panic","gate_verdict":"SURVIVOR — Gate D NON-DUPLICATE (2026-12-30 retry) + Gate C CONFIRMED_SECURITY (low) + reproduction EXECUTED; draft local only, Leo submits",
      "variant_count":variants.len(),"unique_combos":seen.len(),"seed":20261230,
      "ranking_features":["triage_clarity","impact_legibility","reproduction_completeness","duplicate_differentiation"],
      "winner":rows[0],"winner_margin_over_runner_up":margin,"graph":{"nodes":g.nodes.len(),"edges":g.edges.len(),"bfs_reach_from_V01":bfs},
      "survivorship_caveat":"Performance model features are hand-scored from disclosed-report patterns only; disclosed outcomes are a survivorship-biased sample (paid/surviving reports visible, most duplicates/informatives not fully public). Scores rank presentation, never truth.",
      "rows":rows,"variants":variants});
    std::fs::create_dir_all(&out_dir).unwrap();
    std::fs::write(format!("{out_dir}/variant-ranking.json"), serde_json::to_string_pretty(&out).unwrap()).unwrap();
    // Winner draft text (survivor run — submission draft, local only, NOT submitted)
    let w=&rows[0]; let wv=variants.iter().find(|v| v["id"]==w["id"]).unwrap();
    std::fs::write(format!("{out_dir}/SUBMISSION-winner-draft.md"), format!("# SUBMISSION DRAFT — C1 SURVIVOR — LOCAL ONLY, NOT SUBMITTED (Leo submits via HackerOne okg)\n\n## {}\n\n{}\n\nImpact phrasing: {}\nStructure: {}\nEvidence order: {}\nWinner: {} reranked_score={} margin={}\n", wv["title"], FACTS, wv["impact_phrasing"], wv["structure"], wv["evidence_order"], w["id"], w["reranked_score"], margin)).unwrap();
    println!("variants={} winner={} score={} margin={} graph_nodes={} edges={} bfs={}", variants.len(), w["id"], w["reranked_score"], margin, g.nodes.len(), g.edges.len(), bfs);
}
fn round(x:f64)->f64{ (x*10000.0).round()/10000.0 }
