#!/usr/bin/env bash
# automattic — fresh clone + enumeration of Jetpack (execution_blocked in candidates-code: .git-only clone, 0 files enumerated)
# Handover script for Leo's January Kali run. Self-contained, non-interactive.
# Source of owed work: cycles/asset-coverage/candidates-code/LANE.md + automattic/README.md (analysis/automattic/execution-owed.md)
# It clones PUBLIC repos named in the lane records, runs local checks only,
# submits nothing, and phones home nowhere (network use: git clone + api.osv.dev only).
set -u
HANDLE="automattic"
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
# Recorded clone: https://github.com/Automattic/jetpack branch trunk (.git/config fetch spec of the blocked clone).
clone_step jetpack https://github.com/Automattic/jetpack trunk

# PINNED per analysis/automattic/execution-owed.md: 045d9bf6eed0b4c018c240bbcd63891aea495104 (fresh clone -- never reuse the blocked .git-only clone)
if [ -d "$WORK/jetpack" ]; then
  note "== PIN jetpack @ 045d9bf6eed0b4c018c240bbcd63891aea495104"
  timeout 900 git -C "$WORK/jetpack" fetch --depth 1 origin 045d9bf6eed0b4c018c240bbcd63891aea495104 >> "$LOG" 2>&1
  timeout 120 git -C "$WORK/jetpack" checkout 045d9bf6eed0b4c018c240bbcd63891aea495104 >> "$LOG" 2>&1
  rc=$?
  if [ "$rc" -ne 0 ]; then record_fail pin-jetpack "$rc"; note "PIN FAILED -- continuing on branch HEAD; delta must be noted on adjudication"; else echo "jetpack PINNED 045d9bf6eed0b4c018c240bbcd63891aea495104" >> "$OUT/commits.txt"; note "PINNED jetpack"; fi
fi

inventory_step jetpack
grep_step authz 'current_user_can|check_admin_referer|wp_verify_nonce|permission_callback' "$WORK/jetpack/projects" "$OUT/grep-authz.txt"
grep_step ssrf 'wp_remote_get|wp_remote_post|file_get_contents\( *\$|curl_exec' "$WORK/jetpack/projects" "$OUT/grep-ssrf.txt"
grep_step rest-routes 'register_rest_route' "$WORK/jetpack/projects" "$OUT/grep-rest-routes.txt"
grep_step deser 'unserialize\(|maybe_unserialize|eval\(' "$WORK/jetpack/projects" "$OUT/grep-deser.txt"
osv_step jetpack WordPress automattic/jetpack

note "A-E1 instance leg: local WordPress + Jetpack (wp-env/Docker) with SSO enabled, unauthenticated SSO/connection flows adjacent to #2037902 -- attempted only on a host with Docker/Podman; the enumeration + authz evidence above is what this script settles unattended. If no container runtime is present, A-C2 stays open on the instance leg; that is recorded here, not passed over. Local instance only."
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
