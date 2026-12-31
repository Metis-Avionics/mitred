//! security-pipeline-rs — Rust port of mitred's Python security-pipeline
//! scripts (the P0 residue of the no-Python programme):
//!
//! - `validate_findings`  <- validate_findings.py
//! - `normalize_findings` <- normalize_findings.py
//! - `aggregate_findings` <- aggregate_findings.py
//! - `baseline_diff`      <- baseline_diff.py
//! - `sqlmap_targets`     <- sqlmap_targets.py
//!
//! (`validate_polars` lives in the sibling `validate-polars-rs` crate.)
//!
//! Each port reproduces the Python original's CLI, stdout/stderr text and
//! exit codes on the recorded corpora; divergences are named in the pack
//! README. Originals are in `../../originals/` (copies; nothing deleted).

pub mod aggregate;
pub mod argparse;
pub mod baseline;
pub mod help;
pub mod normalize;
pub mod sqlmap_targets;
pub mod util;
pub mod validate;
