//! Parquet read-back differential: the parquet files this port writes must
//! contain the same schema and the same rows as the parquet files the
//! Python original recorded (byte-identity of the parquet container is NOT
//! claimed — polars writer versions differ; row/schema equality is).
//!
//! Scope: integration test, validate-polars-rs crate; datasets are the two
//! recorded medallion datasets (cycles pack + build-list lane 1).

use std::path::{Path, PathBuf};
use std::process::Command;

use polars::io::SerReader;
use polars::io::parquet::read::ParquetReader;
use polars::prelude::*;

fn copy_dir(src: &Path, dst: &Path) {
    std::fs::create_dir_all(dst).unwrap();
    for entry in std::fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let target = dst.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), &target).unwrap();
        }
    }
}

fn read_parquet(path: &Path) -> DataFrame {
    ParquetReader::new(std::fs::File::open(path).unwrap())
        .finish()
        .unwrap()
}

fn frames_equal(a: &DataFrame, b: &DataFrame) -> bool {
    if a.shape() != b.shape() {
        return false;
    }
    let a_names: Vec<&str> = a.get_column_names().iter().map(|s| s.as_str()).collect();
    let b_names: Vec<&str> = b.get_column_names().iter().map(|s| s.as_str()).collect();
    if a_names != b_names {
        return false;
    }
    for name in &a_names {
        let ca = a.column(name).unwrap();
        let cb = b.column(name).unwrap();
        if ca.dtype() != cb.dtype() {
            return false;
        }
        // Row-order-insensitive comparison via sorted string rendering.
        let mut ra: Vec<String> = (0..a.height()).map(|i| format!("{:?}", ca.get(i).unwrap())).collect();
        let mut rb: Vec<String> = (0..b.height()).map(|i| format!("{:?}", cb.get(i).unwrap())).collect();
        ra.sort();
        rb.sort();
        if ra != rb {
            return false;
        }
    }
    true
}

fn check_dataset(source_root: &Path, profile: &str) {
    let scratch = std::env::temp_dir().join(format!(
        "validate-polars-readback-{}-{}",
        profile,
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&scratch);
    copy_dir(&source_root.join("dataset"), &scratch.join("dataset"));
    std::fs::create_dir_all(scratch.join("evidence")).unwrap();

    let recorded_silver = read_parquet(&source_root.join("dataset").join("silver.parquet"));
    let recorded_gold = read_parquet(&source_root.join("dataset").join("gold.parquet"));

    let output = Command::new(env!("CARGO_BIN_EXE_validate-polars-rs"))
        .arg("--root")
        .arg(&scratch)
        .arg("--profile")
        .arg(profile)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "validator failed on {}: {}",
        source_root.display(),
        String::from_utf8_lossy(&output.stderr)
    );

    let new_silver = read_parquet(&scratch.join("dataset").join("silver.parquet"));
    let new_gold = read_parquet(&scratch.join("dataset").join("gold.parquet"));
    assert!(
        frames_equal(&recorded_silver, &new_silver),
        "silver.parquet read-back differs ({})",
        profile
    );
    assert!(
        frames_equal(&recorded_gold, &new_gold),
        "gold.parquet read-back differs ({})",
        profile
    );
    let _ = std::fs::remove_dir_all(&scratch);
}

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

#[test]
fn parquet_readback_canonical_dataset() {
    let cycles = workspace_root()
        .parent()
        .unwrap()
        .join("mitred-cycles-medallion-polars-2026-12-29");
    check_dataset(&cycles, "canonical");
}

#[test]
fn parquet_readback_lane1_dataset() {
    let lane1 = workspace_root()
        .parent()
        .unwrap()
        .join("build-list-execution-2026-12-30")
        .join("lane1-medallion");
    check_dataset(&lane1, "lane1");
}
