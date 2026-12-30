#!/usr/bin/env bash
# Differential harness: Python originals (lane3-corpus) vs Rust port
# (corpus-tools-rs) on the same inputs. Recorded files are never written:
# the Python build script resolves its output relative to its own location,
# so it is run from a scratch copy under python/build-src/.
set -uo pipefail
export PATH="$HOME/.cargo/bin:$PATH"

HERE="$(cd "$(dirname "$0")" && pwd)"
LANE="$HOME/workspace/metis/finish/build-list-execution-2026-12-30/lane3-corpus"
V8="$HOME/workspace/metis/finish/dec-streams-corpus-v8-2026-12-29/corpus-v8.jsonl"
V81_RECORDED="$LANE/corpus-v8.1.jsonl"
CRATE="$HOME/workspace/metis/finish/rust-port-no-python-2026-12-30/rust/corpus-tools-rs"
PY="$HERE/python"; RS="$HERE/rust"
mkdir -p "$PY" "$RS"
SUMMARY="$HERE/summary.txt"; : > "$SUMMARY"
note() { echo "$1" | tee -a "$SUMMARY"; }
FAILURES=0
check() { # check <label> <0=pass>
  if [ "$2" -eq 0 ]; then note "PASS  $1"; else note "FAIL  $1"; FAILURES=$((FAILURES+1)); fi
}

# --- build the Rust port -----------------------------------------------------
(cd "$CRATE" && cargo build --offline >/dev/null 2>&1)
BIN="$CRATE/target/debug/corpus-tools-rs"
[ -x "$BIN" ]; check "rust build (cargo build --offline)" $?

# --- Python build (scratch copy; recorded corpus-v8.1.jsonl untouched) -------
rm -rf "$PY/build-src"; mkdir -p "$PY/build-src"
cp -r "$LANE/src" "$PY/build-src/src"
python3 "$PY/build-src/src/build_v81.py" > "$PY/build_stats_stdout.json" 2>"$PY/build_stderr.txt"
check "python build_v81.py run" $?
PY81="$PY/build-src/corpus-v8.1.jsonl"

# --- Rust build ---------------------------------------------------------------
"$BIN" build-v81 "$V8" "$RS/corpus-v8.1.jsonl" "$RS/build_stats.json" > "$RS/build_stdout.txt" 2>&1
check "rust build-v81 run" $?
RS81="$RS/corpus-v8.1.jsonl"

# --- build comparisons ---------------------------------------------------------
REC_SHA="$(sha256sum "$V81_RECORDED" | cut -d' ' -f1)"
PY_SHA="$(sha256sum "$PY81" | cut -d' ' -f1)"
RS_SHA="$(sha256sum "$RS81" | cut -d' ' -f1)"
note "sha256 recorded v8.1 : $REC_SHA"
note "sha256 python-built   : $PY_SHA"
note "sha256 rust-built     : $RS_SHA"
[ "$RS_SHA" = "$REC_SHA" ]; check "rust v8.1 sha256 == recorded sha256" $?
cmp -s "$RS81" "$V81_RECORDED"; check "rust v8.1 byte-identical to recorded corpus-v8.1.jsonl" $?
cmp -s "$RS81" "$PY81"; check "rust v8.1 byte-identical to fresh python build" $?
python3 - "$PY/build_stats_stdout.json" "$RS/build_stats.json" <<'EOF'
import json, sys
a = json.load(open(sys.argv[1])); b = json.load(open(sys.argv[2]))
assert a == b, f"stats differ:\npython={a}\nrust={b}"
print("build stats field-identical:", json.dumps(b, sort_keys=True))
EOF
check "build stats field-identity (python vs rust)" $?

# --- validator runs -------------------------------------------------------------
# Corpus path arguments are exactly the recorded reports' "corpus" strings.
python3 "$LANE/src/validate_corpus.py" "$V8" "$PY/validation_report_v8.json" >/dev/null
check "python validate v8" $?
python3 "$LANE/src/validate_corpus.py" "$V81_RECORDED" "$PY/validation_report_v81.json" >/dev/null
check "python validate v8.1 (recorded)" $?
"$BIN" validate "$V8" "$RS/validation_report_v8.json" >/dev/null
check "rust validate v8" $?
"$BIN" validate "$V81_RECORDED" "$RS/validation_report_v81.json" >/dev/null
check "rust validate v8.1 (recorded)" $?
"$BIN" validate "$RS81" "$RS/validation_report_rust81.json" >/dev/null
check "rust validate rust-built v8.1" $?

# --- validator comparisons -------------------------------------------------------
cmp -s "$RS/validation_report_v8.json" "$LANE/validation_report_v8.json"
check "rust v8 report byte-identical to recorded validation_report_v8.json" $?
cmp -s "$RS/validation_report_v81.json" "$LANE/validation_report_v81.json"
check "rust v8.1 report byte-identical to recorded validation_report_v81.json" $?
cmp -s "$RS/validation_report_v8.json" "$PY/validation_report_v8.json"
check "rust v8 report byte-identical to fresh python report" $?
cmp -s "$RS/validation_report_v81.json" "$PY/validation_report_v81.json"
check "rust v8.1 report byte-identical to fresh python report" $?
python3 - "$LANE/validation_report_v8.json" "$RS/validation_report_v8.json" \
         "$LANE/validation_report_v81.json" "$RS/validation_report_v81.json" <<'EOF'
import json, sys
for rec_path, rs_path in [(sys.argv[1], sys.argv[2]), (sys.argv[3], sys.argv[4])]:
    rec, rs = json.load(open(rec_path)), json.load(open(rs_path))
    assert rec == rs, f"field diff {rec_path} vs {rs_path}"
    per = {k: v["failures"] for k, v in rs["rules"].items()}
    print(f"{rs_path.split('/')[-1]}: scope_rows={rs['scope_rows']} "
          f"passing={rs['rows_passing_all_rules']} failing={rs['rows_failing_any_rule']} per-rule={per}")
EOF
check "validator reports field-identity vs recorded (v8 and v8.1)" $?

# --- eligibility census of the rust-built v8.1 -----------------------------------
python3 - "$RS81" <<'EOF'
import json, sys, collections
rows = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
c = collections.Counter(r["training"]["eligible"] for r in rows)
assert len(rows) == 325 and c[False] == 317 and c[True] == 8, (len(rows), c)
assert all(isinstance(r["provenance"], dict) for r in rows)
print(f"rust-built v8.1 census: rows=325 eligible False=317 True=8 provenance dicts=325")
EOF
check "rust-built v8.1 eligibility census 317 False / 8 True, 325 rows" $?

note ""
if [ "$FAILURES" -eq 0 ]; then note "DIFFERENTIAL VERDICT: ALL CHECKS PASS"; else note "DIFFERENTIAL VERDICT: $FAILURES CHECK(S) FAILED"; fi
exit "$FAILURES"
