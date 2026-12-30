#!/usr/bin/env bash
# Differential harness for the run_cycles Rust port (replay mode).
# Loads the recorded lane1 dataset (READ-ONLY), re-derives silver /
# quarantine / gold in Rust through the daf-medallion gate + B1 gold
# producer, and compares parsed-JSON record identity per stream.
# Outputs land beside this script. Usage: ./run_differential.sh
set -euo pipefail
export PATH="$HOME/.cargo/bin:$PATH"
HERE="$(cd "$(dirname "$0")" && pwd)"
CRATE="$HERE/../rust/run-cycles-rs"
DATASET="$HOME/workspace/metis/finish/build-list-execution-2026-12-30/lane1-medallion/dataset"
cd "$CRATE"
cargo build --offline 2>/dev/null
cargo test --offline 2>/dev/null | grep 'test result' || true
./target/debug/run-cycles-rs replay --dataset "$DATASET" --out "$HERE"
echo "report: $HERE/replay-report.json"
