#!/usr/bin/env bash
# Differential harness: policy_check.py (reference) vs policy-check-rs (port)
# over the recorded 9-repo evidence set, same spec (v1.1), same starting
# ledger, same repo clones at the commits the original run checked.
# Sanctioned divergences: ledger_entry hash + certificate issued_utc /
# signature / cert_hash (run-time timestamps in BOTH implementations), and
# the three new be-* rules, which exist only in the Rust checker (spec v1.1).
set -u
export PATH="$HOME/.cargo/bin:$PATH"
WORK=/tmp/rsport-diff
PACK_RS="$HOME/workspace/metis/finish/rust-port-no-python-2026-12-30"
POLICY_PACK="$HOME/workspace/metis/finish/policy-complexity-poweroften-release-2026-12-30"
BIN="$PACK_RS/rust/policy-check-rs/target/debug/policy-check-rs"
rm -rf "$WORK"
mkdir -p "$WORK/py-pack" "$WORK/rs-pack"
for p in py-pack rs-pack; do
  mkdir -p "$WORK/$p/spec" "$WORK/$p/reports" "$WORK/$p/certificates"
  cp "$PACK_RS/spec/org-baseline.spec.toml" "$WORK/$p/spec/"
  cp "$POLICY_PACK/maintenance-ledger.jsonl" "$WORK/$p/maintenance-ledger.jsonl"
done

# theSix at the originally checked commit 18d4fb8, via a scratch worktree.
git -C "$HOME/workspace/metis/theSix" worktree add --detach "$WORK/theSix-18d4fb8" 18d4fb8 >/dev/null 2>&1

run_all() {
  # $1 = py|rs
  local mode=$1
  local pack="$WORK/$1-pack"
  while IFS='|' read -r name path; do
    local ev="$POLICY_PACK/evidence/$name.evidence.json"
    if [ "$mode" = py ]; then
      if [ -n "$path" ]; then
        python3 "$POLICY_PACK/src/policy_check.py" --repo-path "$path" --repo-name "$name" --evidence "$ev" --pack "$pack" >/dev/null
      else
        python3 "$POLICY_PACK/src/policy_check.py" --repo-name "$name" --evidence "$ev" --pack "$pack" >/dev/null
      fi
    else
      if [ -n "$path" ]; then
        "$BIN" --repo-path "$path" --repo-name "$name" --evidence "$ev" --pack "$pack" >/dev/null
      else
        "$BIN" --repo-name "$name" --evidence "$ev" --pack "$pack" >/dev/null
      fi
    fi
  done <<EOF
mitred|$HOME/workspace/metis/mitred
theDAF|$HOME/workspace/metis/finish/thedaf-major-2026-12-25
theSix|$WORK/theSix-18d4fb8
directus-rs|$HOME/workspace/metis/finish/directus-rs
theLiGI|$HOME/workspace/metis/finish/theLiGI
economic-prv|$HOME/workspace/metis/economic-prv
theMQL|
seven|
Metis-Avionics|
EOF
}
run_all py
run_all rs

echo "=== report diffs (excluding ledger_entry; be-* shown separately) ==="
for name in mitred theDAF theSix directus-rs theLiGI economic-prv theMQL seven Metis-Avionics; do
  jq 'del(.ledger_entry) | .rules |= with_entries(select(.key | startswith("be-") | not))' "$WORK/py-pack/reports/$name.report.json" > "$WORK/$name.py.json"
  jq 'del(.ledger_entry) | .rules |= with_entries(select(.key | startswith("be-") | not))' "$WORK/rs-pack/reports/$name.report.json" > "$WORK/$name.rs.json"
  if diff -q "$WORK/$name.py.json" "$WORK/$name.rs.json" >/dev/null; then
    echo "$name: IDENTICAL (v1.0 rule set)"
  else
    echo "$name: DIVERGENT"
    diff "$WORK/$name.py.json" "$WORK/$name.rs.json" | head -40
  fi
  echo "$name be-*: $(jq -c '.rules | with_entries(select(.key | startswith("be-"))) | map_values(.status)' "$WORK/rs-pack/reports/$name.report.json")"
done

echo "=== certificate diffs (excluding issued_utc/signature/cert_hash) ==="
for name in mitred theDAF theSix directus-rs theLiGI economic-prv theMQL seven Metis-Avionics; do
  jq 'del(.issued_utc, .signature, .cert_hash)' "$WORK/py-pack/certificates/$name.certificate.json" > "$WORK/$name.py.cert"
  jq 'del(.issued_utc, .signature, .cert_hash)' "$WORK/rs-pack/certificates/$name.certificate.json" > "$WORK/$name.rs.cert"
  if diff -q "$WORK/$name.py.cert" "$WORK/$name.rs.cert" >/dev/null; then
    echo "$name cert: IDENTICAL (decision + binding fields)"
  else
    echo "$name cert: DIVERGENT"
    diff "$WORK/$name.py.cert" "$WORK/$name.rs.cert" | head -20
  fi
done

git -C "$HOME/workspace/metis/theSix" worktree remove --force "$WORK/theSix-18d4fb8" >/dev/null 2>&1
cp -r "$WORK/py-pack/reports" "$PACK_RS/differential/python-reports"
cp -r "$WORK/rs-pack/reports" "$PACK_RS/differential/rust-reports"
cp -r "$WORK/py-pack/certificates" "$PACK_RS/differential/python-certificates"
cp -r "$WORK/rs-pack/certificates" "$PACK_RS/differential/rust-certificates"
echo "copies saved under $PACK_RS/differential/"
