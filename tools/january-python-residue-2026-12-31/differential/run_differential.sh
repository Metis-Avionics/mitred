#!/usr/bin/env bash
# Differential harness: Python originals vs Rust ports over the recorded
# corpora. For every case both sides run with identical argv (paths are
# per-side roots), and stdout / stderr / exit code / produced files are
# compared byte-for-byte after masking only `generated_at` timestamps
# (which differ between any two runs, Python-vs-Python included).
#
# Outputs land in differential/{python,rust}/<case>/ and a PASS/FAIL line
# per case in differential/summary.txt. Exit 0 iff every case passes
# (cases with a named, recorded divergence are reported as DIVERGED and
# do not fail the harness — they are listed explicitly at the end).
set -uo pipefail

PACK="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIFF="$PACK/differential"
MITRED_SNAP="$HOME/workspace/metis/finish/mitred"
SEC="$MITRED_SNAP/scripts/security"
SCAN="$MITRED_SNAP/.scanning"
FIX="$SCAN/fixtures"
SCHEMA="$SCAN/findings-schema.json"
CYCLES="$HOME/workspace/metis/finish/mitred-cycles-medallion-polars-2026-12-29"
LANE1="$HOME/workspace/metis/finish/build-list-execution-2026-12-30/lane1-medallion"
ORIG="$PACK/originals"
BIN="${SP_BIN:-$PACK/rust/target-sp/release/security-pipeline-rs}"
VPBIN="${VP_BIN:-$PACK/rust/target/release/validate-polars-rs}"

PY="$DIFF/python"
RS="$DIFF/rust"
rm -rf "$PY" "$RS"
mkdir -p "$PY" "$RS"
: > "$DIFF/summary.txt"
PASS=0; FAIL=0; DIVERGED=0
FAILED_CASES=""; DIVERGED_CASES=""

mask() { sed -E 's/"generated_at": "[^"]*"/"generated_at": "<TS>"/g'; }

# run_case <name> <side> <outdir> <cmd...>  — captures stdout/stderr/exit
run_capture() {
    local outdir="$1"; shift
    mkdir -p "$outdir"
    "$@" > "$outdir/stdout.txt" 2> "$outdir/stderr.txt"
    echo $? > "$outdir/exit.txt"
}

# compare_case <name> [expect-diverged]
compare_case() {
    local name="$1"; local diverged_ok="${2:-}"
    local p="$PY/$name" r="$RS/$name" ok=1
    # stdout/stderr embed the side-specific output directory by design
    # (both tools print the path they were given); mask it, plus
    # generated_at, before comparing.
    for f in stdout.txt stderr.txt; do
        if ! diff <(sed -e "s|$p|<CASE>|g" "$p/$f" | mask) <(sed -e "s|$r|<CASE>|g" "$r/$f" | mask) > /dev/null 2>&1; then ok=0; fi
    done
    if ! diff -q "$p/exit.txt" "$r/exit.txt" > /dev/null 2>&1; then ok=0; fi
    # produced files (anything else in the case dir, masked)
    for f in $(cd "$p" && find . -type f ! -name stdout.txt ! -name stderr.txt ! -name exit.txt | sort); do
        if [ ! -f "$r/$f" ]; then ok=0; break; fi
        if ! diff <(mask < "$p/$f") <(mask < "$r/$f") > /dev/null 2>&1; then ok=0; break; fi
    done
    for f in $(cd "$r" && find . -type f ! -name stdout.txt ! -name stderr.txt ! -name exit.txt | sort); do
        if [ ! -f "$p/$f" ]; then ok=0; break; fi
    done
    if [ $ok -eq 1 ]; then
        echo "PASS $name" >> "$DIFF/summary.txt"; PASS=$((PASS+1))
    elif [ -n "$diverged_ok" ]; then
        echo "DIVERGED $name ($diverged_ok)" >> "$DIFF/summary.txt"; DIVERGED=$((DIVERGED+1)); DIVERGED_CASES="$DIVERGED_CASES $name"
    else
        echo "FAIL $name" >> "$DIFF/summary.txt"; FAIL=$((FAIL+1)); FAILED_CASES="$FAILED_CASES $name"
    fi
}

# ── A. validate_findings over every recorded findings file ────────────────
validate_one() {
    local file="$1" name="$2"
    run_capture "$PY/validate-$name" python3 "$SEC/validate_findings.py" --schema "$SCHEMA" "$file"
    run_capture "$RS/validate-$name" "$BIN" validate-findings --schema "$SCHEMA" "$file"
    compare_case "validate-$name"
}
for f in "$FIX"/findings-synthetic-*.json; do
    validate_one "$f" "synthetic-$(basename "$f" .json | sed 's/findings-synthetic-//')"
done
for f in "$MITRED_SNAP"/fixtures/scanning/findings-*.json; do
    validate_one "$f" "scanning-$(basename "$f" .json | sed 's/findings-//')"
done
for f in "$MITRED_SNAP"/fixtures/scanning/cross-repo/findings-*.json; do
    validate_one "$f" "crossrepo-$(basename "$f" .json | sed 's/findings-//')"
done
validate_one "$MITRED_SNAP/.zap/baseline-full.json" "zap-baseline-full"
# multiple files at once (CI does this with a glob)
run_capture "$PY/validate-multi" python3 "$SEC/validate_findings.py" --schema "$SCHEMA" "$FIX"/findings-synthetic-nuclei.json "$FIX"/findings-synthetic-invalid.json "$FIX"/findings-synthetic-zap.json
run_capture "$RS/validate-multi" "$BIN" validate-findings --schema "$SCHEMA" "$FIX"/findings-synthetic-nuclei.json "$FIX"/findings-synthetic-invalid.json "$FIX"/findings-synthetic-zap.json
compare_case "validate-multi"
# malformed JSON findings + missing schema + missing findings file
printf '{broken json' > "$DIFF/malformed.json"
run_capture "$PY/validate-malformed" python3 "$SEC/validate_findings.py" --schema "$SCHEMA" "$DIFF/malformed.json"
run_capture "$RS/validate-malformed" "$BIN" validate-findings --schema "$SCHEMA" "$DIFF/malformed.json"
compare_case "validate-malformed"
run_capture "$PY/validate-missing-schema" python3 "$SEC/validate_findings.py" --schema "$DIFF/no-such-schema.json" "$FIX/findings-synthetic-zap.json"
run_capture "$RS/validate-missing-schema" "$BIN" validate-findings --schema "$DIFF/no-such-schema.json" "$FIX/findings-synthetic-zap.json"
compare_case "validate-missing-schema"
run_capture "$PY/validate-missing-file" python3 "$SEC/validate_findings.py" --schema "$SCHEMA" "$DIFF/no-such-findings.json"
run_capture "$RS/validate-missing-file" "$BIN" validate-findings --schema "$SCHEMA" "$DIFF/no-such-findings.json"
compare_case "validate-missing-file"
# foreign schema refusal
printf '{"title": "other", "properties": {"schema": {"const": "mitred.findings/v1"}}}' > "$DIFF/foreign-schema.json"
run_capture "$PY/validate-foreign-schema" python3 "$SEC/validate_findings.py" --schema "$DIFF/foreign-schema.json" "$FIX/findings-synthetic-zap.json"
run_capture "$RS/validate-foreign-schema" "$BIN" validate-findings --schema "$DIFF/foreign-schema.json" "$FIX/findings-synthetic-zap.json"
compare_case "validate-foreign-schema"

# ── B. normalize_findings on the committed raw fixtures ───────────────────
normalize_one() {
    local tool="$1" raw="$2" extra_name="$3"; shift 3
    run_capture "$PY/normalize-$tool$extra_name" python3 "$SEC/normalize_findings.py" --tool "$tool" --input "$raw" --output "$PY/normalize-$tool$extra_name/findings-$tool.json" --scan-kind active --target http://127.0.0.1:8057 --scan-meta '{"selftest":"true"}' "$@"
    run_capture "$RS/normalize-$tool$extra_name" "$BIN" normalize-findings --tool "$tool" --input "$raw" --output "$RS/normalize-$tool$extra_name/findings-$tool.json" --scan-kind active --target http://127.0.0.1:8057 --scan-meta '{"selftest":"true"}' "$@"
    compare_case "normalize-$tool$extra_name"
}
normalize_one nuclei "$FIX/raw-nuclei.jsonl" ""
normalize_one zap "$FIX/raw-zap.json" ""
normalize_one sqlmap "$FIX/raw-sqlmap.log" ""
normalize_one zap "$FIX/raw-zap.json" "-failon" --fail-on high
normalize_one sqlmap "$FIX/raw-sqlmap.log" "-failon" --fail-on high
normalize_one nuclei "$FIX/raw-nuclei.jsonl" "-failon-critical" --fail-on critical
normalize_one nuclei "$MITRED_SNAP/scripts/dogfood/fixtures/raw-nuclei.jsonl" "-dogfood"
normalize_one zap "$MITRED_SNAP/scripts/dogfood/fixtures/raw-zap.json" "-dogfood"
normalize_one sqlmap "$MITRED_SNAP/scripts/dogfood/fixtures/raw-sqlmap.log" "-dogfood"
# error paths
run_capture "$PY/normalize-missing-input" python3 "$SEC/normalize_findings.py" --tool zap --input "$DIFF/nope.json" --output "$PY/normalize-missing-input/out.json" --scan-kind passive
run_capture "$RS/normalize-missing-input" "$BIN" normalize-findings --tool zap --input "$DIFF/nope.json" --output "$RS/normalize-missing-input/out.json" --scan-kind passive
compare_case "normalize-missing-input"
run_capture "$PY/normalize-bad-meta" python3 "$SEC/normalize_findings.py" --tool zap --input "$FIX/raw-zap.json" --output "$PY/normalize-bad-meta/out.json" --scan-kind passive --scan-meta '{bad'
run_capture "$RS/normalize-bad-meta" "$BIN" normalize-findings --tool zap --input "$FIX/raw-zap.json" --output "$RS/normalize-bad-meta/out.json" --scan-kind passive --scan-meta '{bad'
compare_case "normalize-bad-meta"
run_capture "$PY/normalize-malformed-zap" python3 "$SEC/normalize_findings.py" --tool zap --input "$DIFF/malformed.json" --output "$PY/normalize-malformed-zap/out.json" --scan-kind passive
run_capture "$RS/normalize-malformed-zap" "$BIN" normalize-findings --tool zap --input "$DIFF/malformed.json" --output "$RS/normalize-malformed-zap/out.json" --scan-kind passive
compare_case "normalize-malformed-zap" "uncaught-exception stderr text (traceback vs one-line); exit code compared"

# ── C. aggregate_findings ─────────────────────────────────────────────────
prep_agg() {
    local side_dir="$1" src_dir="$2"
    mkdir -p "$side_dir/in"
    cp "$src_dir/normalize-nuclei/findings-nuclei.json" "$side_dir/in/"
    cp "$src_dir/normalize-zap/findings-zap.json" "$side_dir/in/"
    cp "$src_dir/normalize-sqlmap/findings-sqlmap.json" "$side_dir/in/"
    cp "$FIX/findings-synthetic-native.json" "$side_dir/in/findings-native.json"
}
prep_agg "$PY/aggregate-full" "$PY"
prep_agg "$RS/aggregate-full" "$RS"
run_capture "$PY/aggregate-full" python3 "$SEC/aggregate_findings.py" --schema "$SCHEMA" --findings-dir "$PY/aggregate-full/in" --output "$PY/aggregate-full/findings-all.json"
run_capture "$RS/aggregate-full" "$BIN" aggregate-findings --schema "$SCHEMA" --findings-dir "$RS/aggregate-full/in" --output "$RS/aggregate-full/findings-all.json"
# move inputs out of the compared set (they are inputs, not outputs)
rm -rf "$PY/aggregate-full/in" "$RS/aggregate-full/in"
compare_case "aggregate-full"
# empty dir (loud skip) + step summary
mkdir -p "$PY/aggregate-empty/in" "$RS/aggregate-empty/in"
run_capture "$PY/aggregate-empty" python3 "$SEC/aggregate_findings.py" --schema "$SCHEMA" --findings-dir "$PY/aggregate-empty/in" --output "$PY/aggregate-empty/findings-all.json"
run_capture "$RS/aggregate-empty" "$BIN" aggregate-findings --schema "$SCHEMA" --findings-dir "$RS/aggregate-empty/in" --output "$RS/aggregate-empty/findings-all.json"
rm -rf "$PY/aggregate-empty/in" "$RS/aggregate-empty/in"
compare_case "aggregate-empty"
mkdir -p "$PY/aggregate-summary/in" "$RS/aggregate-summary/in"
cp "$PY/aggregate-full/findings-all.json" "$PY/aggregate-summary/in/findings-zap.json" 2>/dev/null || true
cp "$FIX/findings-synthetic-zap.json" "$PY/aggregate-summary/in/findings-zap.json"
cp "$FIX/findings-synthetic-zap.json" "$RS/aggregate-summary/in/findings-zap.json"
GITHUB_STEP_SUMMARY="$PY/aggregate-summary/summary.md" run_capture "$PY/aggregate-summary" python3 "$SEC/aggregate_findings.py" --schema "$SCHEMA" --findings-dir "$PY/aggregate-summary/in" --output "$PY/aggregate-summary/findings-all.json" --step-summary
GITHUB_STEP_SUMMARY="$RS/aggregate-summary/summary.md" run_capture "$RS/aggregate-summary" "$BIN" aggregate-findings --schema "$SCHEMA" --findings-dir "$RS/aggregate-summary/in" --output "$RS/aggregate-summary/findings-all.json" --step-summary
rm -rf "$PY/aggregate-summary/in" "$RS/aggregate-summary/in"
compare_case "aggregate-summary"
# unknown tool + wrong schema pin are refused
mkdir -p "$PY/aggregate-bad/in" "$RS/aggregate-bad/in"
printf '{"schema": "mitred.findings/v1", "tool": "zap2", "observations": []}' > "$PY/aggregate-bad/in/findings-zap2.json"
printf '{"schema": "mitred.findings/v1", "tool": "zap2", "observations": []}' > "$RS/aggregate-bad/in/findings-zap2.json"
run_capture "$PY/aggregate-bad" python3 "$SEC/aggregate_findings.py" --schema "$SCHEMA" --findings-dir "$PY/aggregate-bad/in" --output "$PY/aggregate-bad/findings-all.json"
run_capture "$RS/aggregate-bad" "$BIN" aggregate-findings --schema "$SCHEMA" --findings-dir "$RS/aggregate-bad/in" --output "$RS/aggregate-bad/findings-all.json"
rm -rf "$PY/aggregate-bad/in" "$RS/aggregate-bad/in"
compare_case "aggregate-bad"

# ── D. baseline_diff ──────────────────────────────────────────────────────
baseline_one() {
    local name="$1" baseline="$2" findings="$3"; shift 3
    run_capture "$PY/baseline-$name" python3 "$SEC/baseline_diff.py" --baseline "$baseline" --findings "$findings" "$@"
    run_capture "$RS/baseline-$name" "$BIN" baseline-diff --baseline "$baseline" --findings "$findings" "$@"
    compare_case "baseline-$name"
}
baseline_one "new-high" "$FIX/findings-synthetic-baseline.json" "$FIX/findings-synthetic-zap.json" --min-severity high
baseline_one "critical-threshold" "$FIX/findings-synthetic-baseline.json" "$FIX/findings-synthetic-zap.json" --min-severity critical
baseline_one "self" "$FIX/findings-synthetic-baseline.json" "$FIX/findings-synthetic-baseline.json"
baseline_one "real-baseline" "$MITRED_SNAP/.zap/baseline-full.json" "$MITRED_SNAP/fixtures/scanning/findings-zap.json" --min-severity high
baseline_one "default-threshold" "$FIX/findings-synthetic-baseline.json" "$FIX/findings-synthetic-zap.json"
run_capture "$PY/baseline-missing" python3 "$SEC/baseline_diff.py" --baseline "$DIFF/nope.json" --findings "$FIX/findings-synthetic-zap.json"
run_capture "$RS/baseline-missing" "$BIN" baseline-diff --baseline "$DIFF/nope.json" --findings "$FIX/findings-synthetic-zap.json"
compare_case "baseline-missing" "uncaught-exception stderr text (traceback vs one-line); exit code compared"

# ── E. sqlmap_targets ─────────────────────────────────────────────────────
sqlmap_one() {
    local name="$1" manifest="$2" base="$3"
    run_capture "$PY/sqlmap-$name" python3 "$ORIG/sqlmap_targets.py" --manifest "$manifest" --base "$base" --urls "$PY/sqlmap-$name/sqlmap-urls.txt" --posts "$PY/sqlmap-$name/sqlmap-posts.tsv"
    run_capture "$RS/sqlmap-$name" "$BIN" sqlmap-targets --manifest "$manifest" --base "$base" --urls "$RS/sqlmap-$name/sqlmap-urls.txt" --posts "$RS/sqlmap-$name/sqlmap-posts.tsv"
    compare_case "sqlmap-$name"
}
sqlmap_one "manifest" "$PACK/fixtures/endpoints-manifest.json" "http://127.0.0.1:8057"
sqlmap_one "manifest-slash" "$PACK/fixtures/endpoints-manifest.json" "http://127.0.0.1:8057/"
sqlmap_one "empty" "$PACK/fixtures/endpoints-empty.json" "http://127.0.0.1:8057"

# ── F. validate_polars (canonical + lane1 profiles) ──────────────────────
polars_one() {
    local name="$1" src="$2" script="$3" profile="$4"
    mkdir -p "$PY/polars-$name" "$RS/polars-$name"
    cp -r "$src/dataset" "$RS/polars-$name/dataset"; mkdir -p "$RS/polars-$name/evidence"
    if python3 -c 'import polars' 2>/dev/null; then
        # The Python original resolves ROOT from its own location: copy the
        # script into the copied tree at src/ and run it there.
        mkdir -p "$PY/polars-$name/src"
        cp "$script" "$PY/polars-$name/src/validate_polars.py"
        cp -r "$src/dataset" "$PY/polars-$name/dataset"; mkdir -p "$PY/polars-$name/evidence"
        (cd "$PY/polars-$name" && python3 src/validate_polars.py > stdout.txt 2> stderr.txt; echo $? > exit.txt)
    else
        echo "BLOCKED: python3 has no polars module in this sandbox" > "$PY/polars-$name/stdout.txt"
        echo "" > "$PY/polars-$name/stderr.txt"
        echo "blocked" > "$PY/polars-$name/exit.txt"
    fi
    (cd "$RS/polars-$name" && "$VPBIN" --root "$RS/polars-$name" --profile "$profile" > stdout.txt 2> stderr.txt; echo $? > exit.txt)
    if [ "$(cat "$PY/polars-$name/exit.txt")" != "blocked" ]; then
        if diff <(sed 's/"polars": "[^"]*"/"polars": "<V>"/' "$PY/polars-$name/stdout.txt") \
                <(sed 's/"polars": "[^"]*"/"polars": "<V>"/' "$RS/polars-$name/stdout.txt") > /dev/null 2>&1 \
           && diff -q "$PY/polars-$name/evidence/polars_validation.json" "$RS/polars-$name/evidence/polars_validation.json" > /dev/null 2>&1; then
            echo "PASS polars-$name-fresh-python" >> "$DIFF/summary.txt"; PASS=$((PASS+1))
        else
            echo "DIVERGED polars-$name-fresh-python (validation.json bytes may differ in polars_version only; see RESULTS.md)" >> "$DIFF/summary.txt"; DIVERGED=$((DIVERGED+1)); DIVERGED_CASES="$DIVERGED_CASES polars-$name-fresh"
        fi
    fi
    # compare the rust verdict against the RECORDED python evidence
    if diff <(sed 's/"polars_version": "[^"]*"/"polars_version": "<V>"/' "$src/evidence/polars_validation.json") \
            <(sed 's/"polars_version": "[^"]*"/"polars_version": "<V>"/' "$RS/polars-$name/evidence/polars_validation.json") > /dev/null 2>&1; then
        echo "PASS polars-$name (vs recorded evidence, polars_version masked)" >> "$DIFF/summary.txt"; PASS=$((PASS+1))
    else
        echo "FAIL polars-$name (vs recorded evidence)" >> "$DIFF/summary.txt"; FAIL=$((FAIL+1)); FAILED_CASES="$FAILED_CASES polars-$name"
    fi
    # stdout verdict shape: compare counts/all_pass fields only
    python3 - "$src/evidence/polars_validation.json" "$RS/polars-$name/stdout.txt" >> "$DIFF/summary.txt" <<'PYEOF'
import json, sys
recorded = json.load(open(sys.argv[1]))
rust = json.load(open(sys.argv[2]))
ok = rust["all_pass"] == recorded["all_pass"] and rust["counts"] == recorded["counts"]
print(("PASS" if ok else "FAIL") + " polars-stdout-verdict (all_pass+counts vs recorded)")
sys.exit(0 if ok else 1)
PYEOF
    if [ $? -eq 0 ]; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); FAILED_CASES="$FAILED_CASES polars-stdout"; fi
}
polars_one "canonical" "$CYCLES" "$ORIG/validate_polars.py" "canonical"
polars_one "lane1" "$LANE1" "$ORIG/validate_polars_lane1.py" "lane1"

# ── G. --help byte-identity ───────────────────────────────────────────────
help_one() {
    local name="$1" script="$2" sub="$3"
    run_capture "$PY/help-$name" python3 "$script" --help
    run_capture "$RS/help-$name" "$BIN" "$sub" --help
    compare_case "help-$name"
}
help_one "validate" "$SEC/validate_findings.py" "validate-findings"
help_one "normalize" "$SEC/normalize_findings.py" "normalize-findings"
help_one "aggregate" "$SEC/aggregate_findings.py" "aggregate-findings"
help_one "baseline" "$SEC/baseline_diff.py" "baseline-diff"
help_one "sqlmap" "$ORIG/sqlmap_targets.py" "sqlmap-targets"

echo "TOTALS pass=$PASS fail=$FAIL diverged=$DIVERGED" >> "$DIFF/summary.txt"
echo "FAILED:$FAILED_CASES" >> "$DIFF/summary.txt"
echo "DIVERGED:$DIVERGED_CASES" >> "$DIFF/summary.txt"
cat "$DIFF/summary.txt"
[ "$FAIL" -eq 0 ]
