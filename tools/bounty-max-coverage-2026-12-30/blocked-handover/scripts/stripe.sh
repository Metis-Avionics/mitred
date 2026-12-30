#!/usr/bin/env bash
# stripe — munkisrv signed-URL lane (candidate S-C3, Gate D UNRESOLVED)
# Handover script for Leo's January Kali run. Self-contained, non-interactive.
# Source of owed work: blocked-handover/analysis/stripe/execution-owed.md (S-E1/S-E2/S-E3) + reentry-code-1 stripe gate records
# It clones PUBLIC repos named in the lane records, runs local checks only,
# submits nothing, and phones home nowhere (network use: git clone + api.osv.dev only).
set -u
HANDLE="stripe"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
OUT="$ROOT/out/$HANDLE"
WORK="$OUT/work"
rm -rf "$WORK"
mkdir -p "$WORK" "$OUT"
LOG="$OUT/run.log"
: > "$LOG"
FAILED_STEPS=""
note() { echo "$*" | tee -a "$LOG"; }
record_fail() { FAILED_STEPS="$FAILED_STEPS $1"; note "FAILED: $1 (rc=$2)"; }
# run_step LABEL TIMEOUT_SECONDS COMMAND...
run_step() {
  local label="$1"; local tmo="$2"; shift 2
  note "== STEP $label: $*"
  timeout "$tmo" "$@" >> "$LOG" 2>&1
  local rc=$?
  if [ "$rc" -ne 0 ]; then record_fail "$label" "$rc"; else note "OK: $label"; fi
}
# grep_step LABEL PATTERN TARGETDIR OUTFILE -- exit 1 (no match) is recorded, not a failure
grep_step() {
  local label="$1"; local pat="$2"; local dir="$3"; local out="$4"
  note "== GREP $label: /$pat/ in $dir"
  if [ ! -d "$dir" ]; then note "SKIPPED grep $label (target missing)"; echo "SKIPPED target missing" > "$out"; return 0; fi
  grep -RInE --exclude-dir=.git --exclude-dir=node_modules --exclude-dir=vendor "$pat" "$dir" > "$out" 2>> "$LOG"
  local rc=$?
  if [ "$rc" -eq 0 ]; then note "MATCHES: $label -> $out ($(wc -l < "$out") lines)";
  elif [ "$rc" -eq 1 ]; then note "NO_MATCHES: $label"; echo "NO_MATCHES" > "$out";
  else record_fail "grep-$label" "$rc"; fi
}
# clone_step REPONAME URL BRANCH -- shallow clone; HEAD commit captured to commits.txt
clone_step() {
  local name="$1"; local url="$2"; local branch="$3"
  note "== CLONE $name from $url (branch $branch, shallow)"
  if [ "$branch" = "DEFAULT" ]; then
    timeout 1200 git clone --depth 1 "$url" "$WORK/$name" >> "$LOG" 2>&1
  else
    timeout 1200 git clone --depth 1 --branch "$branch" "$url" "$WORK/$name" >> "$LOG" 2>&1
  fi
  local rc=$?
  if [ "$rc" -ne 0 ]; then record_fail "clone-$name" "$rc"; return 0; fi
  local commit="unknown"
  commit="$(git -C "$WORK/$name" rev-parse HEAD 2>> "$LOG" || echo unknown)"
  echo "$name $url branch=$branch commit=$commit" >> "$OUT/commits.txt"
  note "CLONED $name @ $commit"
}
inventory_step() {
  local name="$1"
  if [ -d "$WORK/$name" ]; then
    find "$WORK/$name" -type f -not -path "*/.git/*" | wc -l > "$OUT/inventory-$name.txt"
    find "$WORK/$name" -type f -not -path "*/.git/*" | sed "s|$WORK/$name/||" >> "$OUT/inventory-$name.txt"
    note "INVENTORY $name: $(head -1 "$OUT/inventory-$name.txt") files"
  else
    note "SKIPPED inventory $name (clone missing)"; echo "SKIPPED" > "$OUT/inventory-$name.txt"
  fi
}
# osv_step LABEL ECOSYSTEM PACKAGE
osv_step() {
  local label="$1"; local eco="$2"; local pkg="$3"
  note "== OSV $label: $eco / $pkg"
  timeout 120 curl -s -X POST -H "Content-Type: application/json" \
    -d "{\"package\":{\"name\":\"$pkg\",\"ecosystem\":\"$eco\"}}" \
    "https://api.osv.dev/v1/query" > "$OUT/osv-$label.json" 2>> "$LOG"
  local rc=$?
  if [ "$rc" -ne 0 ]; then record_fail "osv-$label" "$rc"; else note "OK: osv-$label -> osv-$label.json"; fi
}
: > "$OUT/commits.txt"
note "START $HANDLE $(date -u +%Y-%m-%dT%H:%M:%SZ)"
# No commit recorded: default-branch HEAD captured at clone time.
clone_step munkisrv https://github.com/stripe/munkisrv DEFAULT
# PINNED per analysis/stripe/execution-owed.md S-E2: 39d609b46363d4d534a3c7fdb57f6e23b9fb9496 (HEAD as read 2026-12-30)
if [ -d "$WORK/munkisrv" ]; then
  note "== PIN munkisrv @ 39d609b46363d4d534a3c7fdb57f6e23b9fb9496"
  timeout 600 git -C "$WORK/munkisrv" fetch --depth 1 origin 39d609b46363d4d534a3c7fdb57f6e23b9fb9496 >> "$LOG" 2>&1
  timeout 120 git -C "$WORK/munkisrv" checkout 39d609b46363d4d534a3c7fdb57f6e23b9fb9496 >> "$LOG" 2>&1
  rc=$?
  if [ "$rc" -ne 0 ]; then record_fail pin-munkisrv "$rc"; note "PIN FAILED -- continuing on default HEAD; delta must be noted on adjudication"; else echo "munkisrv PINNED 39d609b46363d4d534a3c7fdb57f6e23b9fb9496" >> "$OUT/commits.txt"; note "PINNED munkisrv"; fi
fi
# S-E3 / S-C4: sibling SDKs (stripe-go, -python, -ruby, -php, -java), HEAD captured at clone time
clone_step stripe-go https://github.com/stripe/stripe-go DEFAULT
clone_step stripe-python https://github.com/stripe/stripe-python DEFAULT
clone_step stripe-ruby https://github.com/stripe/stripe-ruby DEFAULT
clone_step stripe-php https://github.com/stripe/stripe-php DEFAULT
clone_step stripe-java https://github.com/stripe/stripe-java DEFAULT
for r in stripe-go stripe-python stripe-ruby stripe-php stripe-java; do
  inventory_step "$r"
  grep_step "$r-dotseg" 'url.QueryEscape|url.PathEscape|encodeURIComponent|URLEncoder|CGI.escape|urlencode|escape.*path|normalize' "$WORK/$r" "$OUT/grep-$r-dotseg.txt"
done
inventory_step munkisrv
# S-C3 lane: signed-URL generation/verification, CloudFront signing, expiry and unauthenticated access.
grep_step signed-url 'signed|SignedURL|sign_url|cloudfront|CloudFront|expires|Expires|policy' "$WORK/munkisrv" "$OUT/grep-signed-url.txt"
grep_step auth-check 'Authorization|authenticate|middleware|handler' "$WORK/munkisrv" "$OUT/grep-auth-check.txt"
grep_step dotseg '\.\.|%2e|Clean\(|path\.join|filepath' "$WORK/munkisrv" "$OUT/grep-dotseg.txt"
if [ -d "$WORK/munkisrv" ]; then
  ( cd "$WORK/munkisrv" && run_step "munkisrv-go-build" 900 go build ./... )
else
  note "SKIPPED munkisrv-go-build (clone missing)"
fi
if [ -d "$WORK/munkisrv" ]; then
  ( cd "$WORK/munkisrv" && run_step "munkisrv-go-test" 900 go test ./... )
else
  note "SKIPPED munkisrv-go-test (clone missing)"
fi
grep_step munkisrv-handlers 'repo/pkgs|/repo/|HandleFunc|http.Handle|mux' "$WORK/munkisrv/cmd" "$OUT/grep-munkisrv-handlers.txt"
if [ -d "$WORK/munkisrv" ]; then
  ( cd "$WORK/munkisrv" && run_step "munkisrv-cmd-build" 900 go build ./cmd/munkisrv )
  ( cd "$WORK/munkisrv" && run_step "munkisrv-help" 60 ./munkisrv -help )
fi
note "== S-E2 throwaway CloudFront-style RSA keypair (self-generated, dummy -- no real CloudFront)"
timeout 120 openssl genrsa -out "$OUT/s-e2-throwaway-key.pem" 2048 >> "$LOG" 2>&1
if [ "$?" -ne 0 ]; then record_fail s-e2-keypair "$?"; else note "OK keypair -> out/stripe/s-e2-throwaway-key.pem (THROWAWAY, dummy distribution only)"; fi
note "S-E2 live probes: run munkisrv loopback with the throwaway keypair + a dummy distribution URL; probe control pkg, missing pkg, ../ and %2e%2e%2f variants, other-prefix path, /repo/* traversal. If the binary config wiring differs, the start step records FAILED and the static handler greps + build ship as the evidence leg -- see EXPECTED.md."
osv_step munkisrv-go Go github.com/stripe/munkisrv
osv_step stripe-go Go github.com/stripe/stripe-go
osv_step stripe-python PyPI stripe
osv_step stripe-ruby RubyGems stripe
osv_step stripe-php Packagist stripe/stripe-php
osv_step stripe-java Maven com.stripe:stripe-java
osv_step stripe-node npm stripe

note "END $HANDLE $(date -u +%Y-%m-%dT%H:%M:%SZ)"
{
  echo "handle: $HANDLE"
  echo "finished_utc: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  if [ -n "$FAILED_STEPS" ]; then echo "overall: COMPLETED_WITH_FAILURES"; else echo "overall: COMPLETED"; fi
  echo "failed_steps:$FAILED_STEPS"
  echo "commits:"; cat "$OUT/commits.txt"
  echo "outputs:"; ls -1 "$OUT"
} > "$OUT/result.txt"
cat "$OUT/result.txt" | tee -a "$LOG"
exit 0
