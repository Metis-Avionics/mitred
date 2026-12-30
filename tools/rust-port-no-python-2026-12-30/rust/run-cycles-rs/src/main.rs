//! CLI for run-cycles-rs.
//!
//! `run`    — live cycle run over repos given as `name=path` (local
//!            clone, full cycle) or `name=none` (CI-evidence cycle).
//!            Writes bronze/silver/quarantine/gold/gold_refused/
//!            receipts/win_loss_ledger + cycle_key.json to --out.
//! `replay` — differential mode: loads a recorded dataset (bronze,
//!            receipts, cycle_key), re-derives silver/quarantine/gold
//!            through the Rust gate + B1 gold producer, and compares
//!            parsed-JSON identity per stream against the recorded
//!            silver/quarantine/gold. Writes replay outputs + a
//!            machine-readable report to --out.

use run_cycles_rs::*;
use serde_json::{Map, Value, json};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

fn arg_value(args: &[String], name: &str) -> Option<String> {
    args.windows(2)
        .find(|w| w[0] == name)
        .map(|w| w[1].clone())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mode = args.first().map(|s| s.as_str()).unwrap_or("");
    match mode {
        "run" => run(&args[1..]),
        "replay" => replay(&args[1..]),
        _ => {
            eprintln!("usage: run-cycles-rs run --out DIR [--ci-evidence FILE] name=path|name=none ...");
            eprintln!("       run-cycles-rs replay --dataset DIR --out DIR");
            ExitCode::FAILURE
        }
    }
}

fn run(args: &[String]) -> ExitCode {
    let out_dir = match arg_value(args, "--out") {
        Some(d) => PathBuf::from(d),
        None => {
            eprintln!("--out required");
            return ExitCode::FAILURE;
        }
    };
    let ci: Value = match arg_value(args, "--ci-evidence") {
        Some(f) => std::fs::read_to_string(&f)
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or(json!({})),
        None => json!({}),
    };
    let specs: Vec<&String> = args
        .iter()
        .filter(|a| a.contains('=') && !a.starts_with("--"))
        .collect();
    if specs.is_empty() {
        eprintln!("no repo specs (name=path|name=none)");
        return ExitCode::FAILURE;
    }
    let key = fresh_key();
    let run_started = now_iso();
    let mut cyc = Cycle::new(key.clone(), run_started.clone());
    let mut outcomes = Vec::new();
    for spec in specs {
        let (name, p) = spec.split_once('=').expect("spec has =");
        let path = if p == "none" {
            None
        } else {
            Some(Path::new(p))
        };
        outcomes.push(run_repo_cycle(&mut cyc, name, path, &ci));
    }
    let chain_ok = bronze_chain_ok(&cyc.bronze);
    let modes: HashMap<String, String> = outcomes
        .iter()
        .map(|o| (o.repo.clone(), o.mode.clone()))
        .collect();
    let gate = to_silver(
        &cyc.bronze,
        Some(&cyc.receipts),
        Some(&key),
        Some(&modes),
    );
    let producer_modes: HashMap<String, String> = modes.clone();
    let (gold, gold_refused) = to_gold(&gate.silver, &producer_modes);
    let violations = daf_medallion::quarantine::gold_lineage_violations(&gold, &gate.silver);
    let ledger = build_ledger(&outcomes);
    if std::fs::create_dir_all(&out_dir).is_err() {
        return ExitCode::FAILURE;
    }
    let _ = write_jsonl(&out_dir.join("bronze.jsonl"), &cyc.bronze);
    let _ = write_jsonl(&out_dir.join("silver.jsonl"), &gate.silver);
    let _ = write_jsonl(&out_dir.join("quarantine.jsonl"), &gate.quarantine);
    let _ = write_jsonl(&out_dir.join("gold.jsonl"), &gold);
    let _ = write_jsonl(&out_dir.join("gold_refused.jsonl"), &gold_refused);
    let _ = write_jsonl(&out_dir.join("receipts.jsonl"), &cyc.receipts);
    let _ = write_jsonl(&out_dir.join("win_loss_ledger.jsonl"), &ledger);
    let key_doc = json!({
        "label": "PROTOTYPE HMAC — NOT production",
        "algorithm": "HMAC-SHA256 (prototype signer; production: ML-DSA-65, custody = Leo gate)",
        "key_hex": hex::encode(&key),
        "run_started": run_started,
        "scope": "this dataset only",
    });
    let _ = std::fs::write(
        out_dir.join("cycle_key.json"),
        serde_json::to_string_pretty(&key_doc).unwrap_or_default(),
    );
    let summary = json!({
        "bronze": cyc.bronze.len(),
        "silver": gate.silver.len(),
        "quarantine": gate.quarantine.len(),
        "gold": gold.len(),
        "receipts": cyc.receipts.len(),
        "bronze_chain_ok": chain_ok,
        "gold_refused_no_silver_parent": gold_refused.len(),
        "gold_subset_of_silver_violations": violations.len(),
        "run_started": run_started,
        "cycle_ids": outcomes.iter().map(|o| (o.repo.clone(), Value::String(o.cycle_id.clone()))).collect::<Map<_,_>>(),
    });
    println!(
        "{}",
        serde_json::to_string(&json!({
            "bronze": summary["bronze"], "silver": summary["silver"],
            "quarantine": summary["quarantine"], "gold": summary["gold"],
            "receipts": summary["receipts"], "bronze_chain_ok": chain_ok,
        }))
        .unwrap_or_default()
    );
    let _ = std::fs::write(
        out_dir.join("run.json"),
        serde_json::to_string_pretty(&summary).unwrap_or_default(),
    );
    ExitCode::SUCCESS
}

/// Field-level divergence detail for one mismatched record pair.
fn field_diffs(recorded: &Value, replayed: &Value) -> Vec<Value> {
    let mut diffs = Vec::new();
    let keys: std::collections::BTreeSet<&String> = match (recorded.as_object(), replayed.as_object()) {
        (Some(a), Some(b)) => a.keys().chain(b.keys()).collect(),
        _ => {
            return vec![json!({"field": "<record>", "recorded": recorded, "replayed": replayed})];
        }
    };
    for k in keys {
        let a = recorded.get(k);
        let b = replayed.get(k);
        if a != b {
            diffs.push(json!({
                "field": k,
                "recorded": a.cloned().unwrap_or(Value::Null),
                "replayed": b.cloned().unwrap_or(Value::Null),
            }));
        }
    }
    diffs
}

fn compare_stream(name: &str, recorded: &[Value], replayed: &[Value]) -> Value {
    let n = recorded.len().max(replayed.len());
    let mut identical = 0usize;
    let mut divergences = Vec::new();
    for i in 0..n {
        match (recorded.get(i), replayed.get(i)) {
            (Some(a), Some(b)) if a == b => identical += 1,
            (a, b) => divergences.push(json!({
                "index": i,
                "repo": a.or(b).and_then(|r| r.get("repo")).cloned().unwrap_or(Value::Null),
                "stage": a.or(b).and_then(|r| r.get("stage")).cloned().unwrap_or(Value::Null),
                "field_diffs": match (a, b) {
                    (Some(a), Some(b)) => field_diffs(a, b),
                    _ => vec![json!({"field": "<presence>", "recorded": a.is_some(), "replayed": b.is_some()})],
                },
            })),
        }
    }
    json!({
        "stream": name,
        "recorded_records": recorded.len(),
        "replayed_records": replayed.len(),
        "compared": n,
        "identical": identical,
        "divergences": divergences,
    })
}

fn replay(args: &[String]) -> ExitCode {
    let dataset = match arg_value(args, "--dataset") {
        Some(d) => PathBuf::from(d),
        None => {
            eprintln!("--dataset required");
            return ExitCode::FAILURE;
        }
    };
    let out_dir = match arg_value(args, "--out") {
        Some(d) => PathBuf::from(d),
        None => {
            eprintln!("--out required");
            return ExitCode::FAILURE;
        }
    };
    let load = |name: &str| -> Vec<Value> {
        read_jsonl(&dataset.join(name)).unwrap_or_else(|e| {
            eprintln!("cannot load {name}: {e}");
            Vec::new()
        })
    };
    let bronze = load("bronze.jsonl");
    let receipts = load("receipts.jsonl");
    let rec_silver = load("silver.jsonl");
    let rec_quarantine = load("quarantine.jsonl");
    let rec_gold = load("gold.jsonl");
    let key_doc: Value = std::fs::read_to_string(dataset.join("cycle_key.json"))
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or(Value::Null);
    let key = key_doc
        .get("key_hex")
        .and_then(|v| v.as_str())
        .and_then(|h| hex::decode(h).ok())
        .unwrap_or_default();

    // Derivation (documented in RESULTS.md): the producer mode map for
    // to_silver stamping is derived from the RECORDED silver records'
    // stamped `mode` per repo (full -> full_local_static,
    // ci_evidence -> ci_evidence_only); the to_gold outcomes' producer
    // mode per repo is taken from the RECORDED gold records'
    // `producer_mode`.
    let mut modes: HashMap<String, String> = HashMap::new();
    for rec in &rec_silver {
        if let (Some(repo), Some(mode)) = (
            rec.get("repo").and_then(|v| v.as_str()),
            rec.get("mode").and_then(|v| v.as_str()),
        ) {
            let producer = match mode {
                "ci_evidence" => "ci_evidence_only",
                _ => "full_local_static",
            };
            modes.insert(repo.to_string(), producer.to_string());
        }
    }
    let mut outcomes: HashMap<String, String> = HashMap::new();
    for g in &rec_gold {
        if let (Some(repo), Some(pm)) = (
            g.get("repo").and_then(|v| v.as_str()),
            g.get("producer_mode").and_then(|v| v.as_str()),
        ) {
            outcomes.insert(repo.to_string(), pm.to_string());
        }
    }

    let gate = to_silver(&bronze, Some(&receipts), Some(&key), Some(&modes));
    let (gold, gold_refused) = to_gold(&gate.silver, &outcomes);

    let chain_ok = bronze_chain_ok(&bronze);
    let (receipts_ok, receipts_total) = verify_receipts(&receipts, &bronze, &key);
    let violations = daf_medallion::quarantine::gold_lineage_violations(&gold, &gate.silver);
    let cycle_id_present = bronze
        .iter()
        .filter(|r| r.get("cycle_id").and_then(|v| v.as_str()).is_some_and(|s| !s.is_empty()))
        .count();
    // Extra check: recompute each repo's cycle_id from the recorded
    // run_started + scope payload head (or "no-local-clone").
    let run_started = key_doc
        .get("run_started")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let mut cycle_id_recomputed_ok = 0usize;
    let cycle_id_repos;
    {
        let mut seen: HashMap<String, String> = HashMap::new();
        for rec in &bronze {
            if rec.get("stage").and_then(|v| v.as_str()) == Some("scope") {
                let repo = rec
                    .get("repo")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let tip = rec
                    .get("payload")
                    .and_then(|p| p.get("head"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("no-local-clone")
                    .to_string();
                seen.insert(repo, tip);
            }
        }
        cycle_id_repos = seen.len();
        for (repo, tip) in &seen {
            let expect = make_cycle_id(repo, &run_started, tip);
            let present = bronze.iter().any(|r| {
                r.get("repo").and_then(|v| v.as_str()) == Some(repo.as_str())
                    && r.get("cycle_id").and_then(|v| v.as_str()) == Some(expect.as_str())
            });
            if present {
                cycle_id_recomputed_ok += 1;
            }
        }
    }

    let report = json!({
        "scope": "replay differential over the recorded lane1 dataset (parsed-JSON record identity, positional)",
        "streams": [
            compare_stream("silver", &rec_silver, &gate.silver),
            compare_stream("quarantine", &rec_quarantine, &gate.quarantine),
            compare_stream("gold", &rec_gold, &gold),
        ],
        "gold_refused_replayed": gold_refused.len(),
        "verifications": {
            "bronze_chain_ok": chain_ok,
            "bronze_records": bronze.len(),
            "receipts_verified": receipts_ok,
            "receipts_total": receipts_total,
            "gold_subset_of_silver_violations": violations.len(),
            "cycle_id_present_bronze": cycle_id_present,
            "cycle_id_total_bronze": bronze.len(),
            "cycle_ids_recomputed_match_repos": cycle_id_recomputed_ok,
            "cycle_id_repos": cycle_id_repos,
            "gate_meta": gate.meta,
        },
    });
    if std::fs::create_dir_all(&out_dir).is_err() {
        return ExitCode::FAILURE;
    }
    let _ = write_jsonl(&out_dir.join("replay-silver.jsonl"), &gate.silver);
    let _ = write_jsonl(&out_dir.join("replay-quarantine.jsonl"), &gate.quarantine);
    let _ = write_jsonl(&out_dir.join("replay-gold.jsonl"), &gold);
    let _ = write_jsonl(&out_dir.join("replay-gold_refused.jsonl"), &gold_refused);
    let _ = std::fs::write(
        out_dir.join("replay-report.json"),
        serde_json::to_string_pretty(&report).unwrap_or_default(),
    );
    println!(
        "{}",
        serde_json::to_string_pretty(&report).unwrap_or_default()
    );
    ExitCode::SUCCESS
}
