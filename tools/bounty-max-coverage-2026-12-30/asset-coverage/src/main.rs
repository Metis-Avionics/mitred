// Asset inventory builder — bounty max-coverage, asset-level run (2026-12-30).
// Reads the pulled HackerOne directory dataset plus the candidate set (56)
// and the widening re-entries (17), and emits one record per in-scope asset
// for those programmes, typed and classified:
//   asset_class = "code_pipeline"  for SOURCE_CODE assets
//               | "triage_only"    for every other asset type
// prior_coverage is programme-level state carried from cycles/CYCLES.md:
//   fully_cycled | partial_enumeration | queued_reentry | not_started
// Nothing here claims an asset was attacked: inventoried != cycled.
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashSet};
use std::env;
use std::fs;
use std::process::exit;

#[derive(Deserialize)]
struct RawProgramme {
    handle: String,
    name: String,
    url: String,
    offers_bounties: bool,
    targets: Targets,
}

#[derive(Deserialize)]
struct Targets {
    in_scope: Vec<RawAsset>,
}

#[derive(Deserialize)]
struct RawAsset {
    asset_identifier: String,
    asset_type: String,
    eligible_for_bounty: Option<bool>,
    eligible_for_submission: Option<bool>,
    max_severity: Option<String>,
    instruction: Option<String>,
}

fn csv_escape(s: &str) -> String {
    if s.contains(',') || s.contains('"') || s.contains('\n') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() != 3 {
        eprintln!("usage: asset-inventory <pack_dir> <out_dir>");
        exit(2);
    }
    let pack = args[1].clone();
    let out = args[2].clone();
    fs::create_dir_all(&out).expect("create out dir");

    let raw: Vec<RawProgramme> = serde_json::from_str(
        &fs::read_to_string(format!("{pack}/dataset/hackerone_data_raw.json")).expect("read raw"),
    )
    .expect("parse raw");
    let candidates: Vec<Value> = serde_json::from_str(
        &fs::read_to_string(format!("{pack}/dataset/candidates.json")).expect("read candidates"),
    )
    .expect("parse candidates");
    let reentries: Vec<Value> = serde_json::from_str(
        &fs::read_to_string(format!("{pack}/cycles/widening/reentries.json")).expect("read reentries"),
    )
    .expect("parse reentries");

    let cand_handles: HashSet<String> = candidates
        .iter()
        .filter_map(|c| c["handle"].as_str().map(str::to_string))
        .collect();
    let reentry_handles: HashSet<String> = reentries
        .iter()
        .filter_map(|c| c["handle"].as_str().map(str::to_string))
        .collect();

    // Programme-level prior coverage, from cycles/CYCLES.md (2026-12-30).
    let fully_cycled: HashSet<&str> = [
        // round 1 (top 10)
        "arc-bbp", "circle-bbp", "chia_network", "plaid", "spotify", "exodus",
        "toolsforhumanity", "okg", "anthropic", "airtable",
        // batch 2 (positions 11-18) — funnels claimed from per-programme records
        "omarchy", "security", "moonpay", "databricks", "tron_dao", "privy-bbp",
        "netflix", "nebius_ai_vdp",
    ]
    .into_iter()
    .collect();
    // Swarm lanes 19-56 reached P1 pulls / Rust enumeration inventories for
    // these before the survivor stop; the rest are clones-only or untouched.
    let partial: HashSet<&str> = [
        "chainlink", "deriv", "doppler", "basecamp", "pagerduty", "kubernetes",
        "wordpress",
    ]
    .into_iter()
    .collect();

    let mut by_handle: BTreeMap<String, &RawProgramme> = BTreeMap::new();
    for p in &raw {
        by_handle.insert(p.handle.clone(), p);
    }

    let mut wanted: Vec<String> = cand_handles.iter().cloned().collect();
    for h in &reentry_handles {
        if !cand_handles.contains(h) {
            wanted.push(h.clone());
        }
    }
    wanted.sort();

    let mut jsonl = String::new();
    let mut csv = String::from(
        "handle,programme,offers_bounties,cohort,prior_coverage,asset_type,asset_class,asset_identifier,eligible_for_bounty,eligible_for_submission,max_severity\n",
    );
    let mut total_assets = 0usize;
    let mut programmes_found = 0usize;
    let mut missing: Vec<String> = Vec::new();
    let mut by_type: BTreeMap<String, usize> = BTreeMap::new();
    let mut by_class: BTreeMap<String, usize> = BTreeMap::new();
    let mut by_coverage: BTreeMap<String, usize> = BTreeMap::new();
    let mut by_cohort: BTreeMap<String, usize> = BTreeMap::new();

    for h in &wanted {
        let cohort = if cand_handles.contains(h) && reentry_handles.contains(h) {
            "candidate+reentry"
        } else if cand_handles.contains(h) {
            "candidate56"
        } else {
            "reentry17"
        };
        let prog = match by_handle.get(h) {
            Some(p) => *p,
            None => {
                missing.push(h.clone());
                continue;
            }
        };
        programmes_found += 1;
        let coverage = if fully_cycled.contains(h.as_str()) {
            "fully_cycled"
        } else if partial.contains(h.as_str()) {
            "partial_enumeration"
        } else if reentry_handles.contains(h) {
            "queued_reentry"
        } else {
            "not_started"
        };
        *by_cohort.entry(format!("{cohort}:{coverage}")).or_default() += 1;
        for a in &prog.targets.in_scope {
            total_assets += 1;
            let class = if a.asset_type == "SOURCE_CODE" {
                "code_pipeline"
            } else {
                "triage_only"
            };
            *by_type.entry(a.asset_type.clone()).or_default() += 1;
            *by_class.entry(class.to_string()).or_default() += 1;
            *by_coverage.entry(coverage.to_string()).or_default() += 1;
            let instruction = a.instruction.clone().unwrap_or_default();
            let rec = json!({
                "handle": prog.handle,
                "programme": prog.name,
                "programme_url": prog.url,
                "offers_bounties": prog.offers_bounties,
                "cohort": cohort,
                "prior_coverage": coverage,
                "asset_type": a.asset_type,
                "asset_class": class,
                "asset_identifier": a.asset_identifier,
                "eligible_for_bounty": a.eligible_for_bounty,
                "eligible_for_submission": a.eligible_for_submission,
                "max_severity": a.max_severity,
                "instruction_excerpt": if instruction.len() > 400 { format!("{}...", &instruction[..400]) } else { instruction },
                "suppression_allowed": false
            });
            jsonl.push_str(&serde_json::to_string(&rec).unwrap());
            jsonl.push('\n');
            csv.push_str(&format!(
                "{},{},{},{},{},{},{},{},{},{},{}\n",
                csv_escape(&prog.handle),
                csv_escape(&prog.name),
                prog.offers_bounties,
                cohort,
                coverage,
                csv_escape(&a.asset_type),
                class,
                csv_escape(&a.asset_identifier),
                a.eligible_for_bounty.map(|b| b.to_string()).unwrap_or_default(),
                a.eligible_for_submission.map(|b| b.to_string()).unwrap_or_default(),
                csv_escape(a.max_severity.as_deref().unwrap_or("")),
            ));
        }
    }

    fs::write(format!("{out}/asset-inventory.jsonl"), &jsonl).expect("write jsonl");
    fs::write(format!("{out}/asset-inventory.csv"), &csv).expect("write csv");
    let summary = json!({
        "generated": "2026-12-30",
        "source_dataset": "dataset/hackerone_data_raw.json (421 programmes, 42,163 in-scope assets directory-wide)",
        "programmes_wanted": wanted.len(),
        "programmes_found_in_dataset": programmes_found,
        "programmes_missing_from_dataset": missing,
        "assets_inventoried": total_assets,
        "assets_by_type": by_type,
        "assets_by_class": by_class,
        "assets_by_prior_coverage": by_coverage,
        "programmes_by_cohort_and_coverage": by_cohort,
        "honesty_note": "Inventoried is NOT attacked. prior_coverage is programme-level state from cycles/CYCLES.md; asset-level cycle outcomes are reported per lane, never inferred from this inventory."
    });
    fs::write(
        format!("{out}/inventory-summary.json"),
        serde_json::to_string_pretty(&summary).unwrap(),
    )
    .expect("write summary");
    println!("{}", serde_json::to_string_pretty(&summary).unwrap());
}
