//! validate-polars-rs — Rust port of validate_polars.py, the medallion
//! dataset validation verdict (bronze/silver/quarantine/gold + win/loss
//! ledger) from the mitred cycles pack.
//!
//! The Python original resolves its dataset from its own file location
//! (parent of `src/`). The port takes `--root <dir>` (default: current
//! directory) naming the pack root that contains `dataset/` and
//! `evidence/` — the one deliberate CLI adaptation, recorded in the pack
//! README. Checks, output JSON shape and exit codes are the original's.
//!
//! The `polars_version` field reports the Rust Polars crate version
//! (the Python original reports its own library's version string); every
//! other field of validation.json is byte-identical on the recorded
//! dataset — see the pack's differential record.

use pyjson::{Json, dumps, dumps_pretty, parse};
use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;

const STAGES: [&str; 9] = [
    "scope", "enumerate", "assess", "intel", "framework", "scan", "verify", "quantify", "report",
];

fn load_jsonl(root: &PathBuf, name: &str) -> Result<Vec<Json>, String> {
    let path = root.join("dataset").join(name);
    let text = std::fs::read_to_string(&path)
        .map_err(|e| format!("cannot read {}: {}", path.display(), e))?;
    let mut rows = Vec::new();
    for line in text.split('\n') {
        if line.trim().is_empty() {
            continue; // Python: `if l.strip()`
        }
        rows.push(parse(line).map_err(|e| e.display())?);
    }
    Ok(rows)
}

fn field<'a>(row: &'a Json, key: &str) -> Result<&'a Json, String> {
    row.get(key).ok_or_else(|| format!("KeyError: {:?}", key))
}

fn field_str(row: &Json, key: &str) -> Result<String, String> {
    match field(row, key)? {
        Json::Str(s) => Ok(s.clone()),
        other => Ok(pyjson::py_str(other)),
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Profile {
    /// The cycles-pack validate_polars.py.
    Canonical,
    /// The build-list lane-1 adaptation (B1/B2 + gold-lineage ruling):
    /// extra checks, gold_refused count, wider gold parquet schema.
    Lane1,
}

const CI_EVIDENCE_REPOS: [&str; 3] = ["theMQL", "seven", "Metis-Avionics"];

fn run(root: &PathBuf, profile: Profile) -> Result<bool, String> {
    let bronze = load_jsonl(root, "bronze.jsonl")?;
    let silver = load_jsonl(root, "silver.jsonl")?;
    let quarantine = load_jsonl(root, "quarantine.jsonl")?;
    let gold = load_jsonl(root, "gold.jsonl")?;
    let ledger = load_jsonl(root, "win_loss_ledger.jsonl")?;

    let mut checks: Vec<(String, Json)> = Vec::new();
    checks.push((
        "bronze_eq_silver_plus_quarantine".into(),
        Json::Bool(bronze.len() == silver.len() + quarantine.len()),
    ));

    // Bronze hash chain, in frame (file) order.
    let mut chain = true;
    for (i, row) in bronze.iter().enumerate() {
        let expected = if i == 0 {
            "GENESIS".to_string()
        } else {
            field_str(&bronze[i - 1], "content_hash")?
        };
        if field_str(row, "prev_hash")? != expected {
            chain = false;
        }
    }
    checks.push(("bronze_chain_intact".into(), Json::Bool(chain)));

    // Stage coverage: silver + quarantine (repo, stage) pairs.
    let mut covered: HashSet<(String, String)> = HashSet::new();
    for row in silver.iter().chain(quarantine.iter()) {
        covered.insert((field_str(row, "repo")?, field_str(row, "stage")?));
    }
    let mut repos: Vec<String> = Vec::new();
    for row in &bronze {
        let repo = field_str(row, "repo")?;
        if !repos.contains(&repo) {
            repos.push(repo);
        }
    }
    repos.sort();
    let mut coverage_entries: Vec<(String, Json)> = Vec::new();
    let mut all_covered = true;
    for repo in &repos {
        let mut missing: Vec<String> = STAGES
            .iter()
            .filter(|stage| !covered.contains(&(repo.clone(), stage.to_string())))
            .map(|stage| stage.to_string())
            .collect();
        missing.sort();
        if !missing.is_empty() {
            all_covered = false;
        }
        coverage_entries.push((
            repo.clone(),
            Json::Arr(missing.into_iter().map(Json::Str).collect()),
        ));
    }
    checks.push(("all_repos_all_stages".into(), Json::Bool(all_covered)));
    checks.push(("missing_stages".into(), Json::Obj(coverage_entries)));

    let report_silver = silver
        .iter()
        .filter(|row| matches!(row.get("stage"), Some(Json::Str(s)) if s == "report"))
        .count();
    checks.push(("gold_eq_report_stage".into(), Json::Bool(gold.len() == report_silver)));
    checks.push((
        "gold_all_named".into(),
        Json::Bool(gold.iter().all(|g| g.get("report_ready").is_some())),
    ));
    if profile == Profile::Lane1 {
        let silver_hashes: HashSet<String> = silver
            .iter()
            .map(|r| field_str(r, "content_hash"))
            .collect::<Result<_, _>>()?;
        checks.push((
            "gold_subset_of_silver".into(),
            Json::Bool(gold.iter().all(|g| {
                matches!(g.get("silver_parent_hash"), Some(h) if matches!(h, Json::Str(s) if silver_hashes.contains(s)))
            })),
        ));
        let refused = if root.join("dataset").join("gold_refused.jsonl").exists() {
            load_jsonl(root, "gold_refused.jsonl")?
        } else {
            Vec::new()
        };
        checks.push(("gold_refused_count".into(), Json::Int(refused.len() as i64)));
        let receipts = load_jsonl(root, "receipts.jsonl")?;
        let cycle_id_present = |rows: &[Json]| {
            rows.iter().all(|r| r.get("cycle_id").map(|v| v.truthy()).unwrap_or(false))
        };
        checks.push(("cycle_id_on_bronze".into(), Json::Bool(cycle_id_present(&bronze))));
        checks.push(("cycle_id_on_silver".into(), Json::Bool(cycle_id_present(&silver))));
        checks.push(("cycle_id_on_gold".into(), Json::Bool(cycle_id_present(&gold))));
        checks.push(("cycle_id_on_receipts".into(), Json::Bool(cycle_id_present(&receipts))));
        let distinct: HashSet<String> = bronze
            .iter()
            .map(|r| field_str(r, "cycle_id"))
            .collect::<Result<_, _>>()?;
        checks.push((
            "cycle_ids_distinct_per_repo".into(),
            Json::Bool(distinct.len() == repos.len()),
        ));
        // silver_mode: repo -> mode, later silver rows overwrite earlier.
        let mut silver_mode: Vec<(String, Option<Json>)> = Vec::new();
        for row in &silver {
            let repo = field_str(row, "repo")?;
            let mode = row.get("mode").cloned();
            if let Some(slot) = silver_mode.iter_mut().find(|(r, _)| *r == repo) {
                slot.1 = mode;
            } else {
                silver_mode.push((repo, mode));
            }
        }
        let mode_of = |repo: &str| -> Result<Option<Json>, String> {
            silver_mode
                .iter()
                .find(|(r, _)| r == repo)
                .map(|(_, mode)| mode.clone())
                .ok_or_else(|| format!("KeyError: {:?}", repo))
        };
        let mode_is = |repo: &str, want: &str| -> Result<bool, String> {
            Ok(matches!(mode_of(repo)?, Some(Json::Str(s)) if s == want))
        };
        checks.push((
            "silver_typed_ci_evidence".into(),
            Json::Bool(
                CI_EVIDENCE_REPOS
                    .iter()
                    .map(|repo| mode_is(repo, "ci_evidence"))
                    .collect::<Result<Vec<_>, _>>()?
                    .into_iter()
                    .all(|b| b),
            ),
        ));
        checks.push((
            "silver_typed_full".into(),
            Json::Bool(
                repos
                    .iter()
                    .filter(|repo| !CI_EVIDENCE_REPOS.contains(&repo.as_str()))
                    .map(|repo| mode_is(repo, "full"))
                    .collect::<Result<Vec<_>, _>>()?
                    .into_iter()
                    .all(|b| b),
            ),
        ));
        let mut gold_mode_matches = true;
        for g in &gold {
            let repo = field_str(g, "repo")?;
            let parent_mode = mode_of(&repo)?;
            let gold_mode = g.get("mode").cloned();
            if gold_mode != parent_mode {
                gold_mode_matches = false;
            }
        }
        checks.push(("gold_mode_matches_silver_parent".into(), Json::Bool(gold_mode_matches)));
        checks.push((
            "gold_ci_mode_distinct".into(),
            Json::Bool(gold.iter().filter(|g| {
                matches!(g.get("repo"), Some(Json::Str(r)) if CI_EVIDENCE_REPOS.contains(&r.as_str()))
            }).all(|g| {
                matches!(g.get("mode"), Some(Json::Str(m)) if m == "ci_evidence")
                    && matches!(g.get("gold_type"), Some(Json::Str(t)) if t == "ci_evidence")
            })),
        ));
        checks.push((
            "gold_full_report_ready_has_substance".into(),
            Json::Bool(gold.iter().filter(|g| {
                matches!(g.get("mode"), Some(Json::Str(m)) if m == "full")
            }).all(|g| {
                let ready = g.get("report_ready").map(|v| v.truthy()).unwrap_or(false);
                !ready || matches!(g.get("substance"), Some(Json::Bool(true)))
            })),
        ));
    }
    checks.push((
        "ledger_settled_only".into(),
        Json::Bool(ledger.iter().all(|row| {
            matches!(row.get("settled"), Some(s) if s.py_eq(&Json::Bool(true)) || s.py_eq(&Json::Bool(false)))
                && row.get("outcome").is_some()
        })),
    ));
    checks.push((
        "ledger_suppression_false".into(),
        Json::Bool(
            ledger
                .iter()
                .all(|row| matches!(row.get("suppression_allowed"), Some(Json::Bool(false)))),
        ),
    ));

    // Python: all(v for v in checks.values() if isinstance(v, bool)).
    let all_pass = checks
        .iter()
        .filter(|(_, value)| matches!(value, Json::Bool(_)))
        .all(|(_, value)| matches!(value, Json::Bool(true)));

    // Parquet outputs (written before the verdict file, as in the original).
    write_parquet(root, &silver, &gold, profile)?;

    let mut per_repo: BTreeMap<String, usize> = BTreeMap::new();
    for row in &bronze {
        *per_repo.entry(field_str(row, "repo")?).or_insert(0) += 1;
    }
    let mut stage_pairs: HashSet<(String, String)> = HashSet::new();
    for row in &silver {
        stage_pairs.insert((field_str(row, "repo")?, field_str(row, "stage")?));
    }

    let result = Json::Obj(vec![
        ("polars_version".into(), Json::Str(polars_version())),
        ("checks".into(), Json::Obj(checks)),
        (
            "counts".into(),
            Json::Obj(vec![
                ("bronze".into(), Json::Int(bronze.len() as i64)),
                ("silver".into(), Json::Int(silver.len() as i64)),
                ("quarantine".into(), Json::Int(quarantine.len() as i64)),
                ("gold".into(), Json::Int(gold.len() as i64)),
                ("ledger".into(), Json::Int(ledger.len() as i64)),
            ]),
        ),
        (
            "per_repo_bronze".into(),
            Json::Obj(
                per_repo
                    .into_iter()
                    .map(|(repo, count)| (repo, Json::Int(count as i64)))
                    .collect(),
            ),
        ),
        ("stage_rows".into(), Json::Int(stage_pairs.len() as i64)),
        ("all_pass".into(), Json::Bool(all_pass)),
    ]);

    let evidence = root.join("evidence").join("polars_validation.json");
    std::fs::write(&evidence, dumps_pretty(&result, 1))
        .map_err(|e| format!("cannot write {}: {}", evidence.display(), e))?;

    let summary = Json::Obj(vec![
        ("all_pass".into(), Json::Bool(all_pass)),
        (
            "counts".into(),
            Json::Obj(vec![
                ("bronze".into(), Json::Int(bronze.len() as i64)),
                ("silver".into(), Json::Int(silver.len() as i64)),
                ("quarantine".into(), Json::Int(quarantine.len() as i64)),
                ("gold".into(), Json::Int(gold.len() as i64)),
                ("ledger".into(), Json::Int(ledger.len() as i64)),
            ]),
        ),
        ("polars".into(), Json::Str(polars_version())),
    ]);
    println!("{}", dumps(&summary));
    Ok(all_pass)
}

fn polars_version() -> String {
    // The Rust Polars crate version (this package's version is pinned to it
    // in Cargo.toml so the provenance field cannot drift from the library).
    env!("CARGO_PKG_VERSION").to_string()
}

fn write_parquet(root: &PathBuf, silver: &[Json], gold: &[Json], profile: Profile) -> Result<(), String> {
    use polars::io::parquet::write::ParquetWriter;
    use polars::prelude::*;

    let dataset = root.join("dataset");
    let silver_df = DataFrame::new(
        silver.len(),
        vec![
            Series::new(
                "repo".into(),
                silver.iter().map(|r| field_str(r, "repo")).collect::<Result<Vec<_>, _>>()?,
            )
            .into(),
            Series::new(
                "stage".into(),
                silver.iter().map(|r| field_str(r, "stage")).collect::<Result<Vec<_>, _>>()?,
            )
            .into(),
            Series::new(
                "content_hash".into(),
                silver
                    .iter()
                    .map(|r| field_str(r, "content_hash"))
                    .collect::<Result<Vec<_>, _>>()?,
            )
            .into(),
        ],
    )
    .map_err(|e| format!("polars: {}", e))?;
    let silver_path = dataset.join("silver.parquet");
    let mut file = std::fs::File::create(&silver_path)
        .map_err(|e| format!("cannot create {}: {}", silver_path.display(), e))?;
    let mut silver_df = silver_df;
    ParquetWriter::new(&mut file)
        .finish(&mut silver_df)
        .map_err(|e| format!("polars: {}", e))?;

    if !gold.is_empty() {
        let report_ready: Vec<bool> = gold
            .iter()
            .map(|r| field(r, "report_ready").map(|v| matches!(v, Json::Bool(true))))
            .collect::<Result<Vec<_>, _>>()?;
        let mut columns: Vec<Column> = vec![
            Series::new(
                "repo".into(),
                gold.iter().map(|r| field_str(r, "repo")).collect::<Result<Vec<_>, _>>()?,
            )
            .into(),
            Series::new("report_ready".into(), report_ready).into(),
            Series::new(
                "mode".into(),
                gold.iter().map(|r| field_str(r, "mode")).collect::<Result<Vec<_>, _>>()?,
            )
            .into(),
        ];
        if profile == Profile::Lane1 {
            for name in ["gold_type", "cycle_id", "silver_parent_hash"] {
                columns.push(
                    Series::new(
                        name.into(),
                        gold.iter().map(|r| field_str(r, name)).collect::<Result<Vec<_>, _>>()?,
                    )
                    .into(),
                );
            }
        }
        columns.push(
            Series::new(
                "content_hash".into(),
                gold.iter()
                    .map(|r| field_str(r, "content_hash"))
                    .collect::<Result<Vec<_>, _>>()?,
            )
            .into(),
        );
        let gold_df = DataFrame::new(gold.len(), columns).map_err(|e| format!("polars: {}", e))?;
        let gold_path = dataset.join("gold.parquet");
        let mut file = std::fs::File::create(&gold_path)
            .map_err(|e| format!("cannot create {}: {}", gold_path.display(), e))?;
        let mut gold_df = gold_df;
        ParquetWriter::new(&mut file)
            .finish(&mut gold_df)
            .map_err(|e| format!("polars: {}", e))?;
    }
    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut root = PathBuf::from(".");
    let mut profile = Profile::Canonical;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--root" => {
                if i + 1 >= args.len() {
                    eprintln!("validate-polars-rs: --root requires a directory argument");
                    std::process::exit(2);
                }
                root = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--profile" => {
                if i + 1 >= args.len() {
                    eprintln!("validate-polars-rs: --profile requires canonical|lane1");
                    std::process::exit(2);
                }
                profile = match args[i + 1].as_str() {
                    "canonical" => Profile::Canonical,
                    "lane1" => Profile::Lane1,
                    other => {
                        eprintln!("validate-polars-rs: unknown profile {:?}", other);
                        std::process::exit(2);
                    }
                };
                i += 2;
            }
            other => {
                eprintln!("validate-polars-rs: unrecognized argument {:?}", other);
                std::process::exit(2);
            }
        }
    }
    match run(&root, profile) {
        Ok(true) => std::process::exit(0),
        Ok(false) => std::process::exit(1),
        Err(error) => {
            eprintln!("validate-polars-rs: {}", error);
            std::process::exit(1);
        }
    }
}
