#!/usr/bin/env bash
# bitwarden — server sibling-authz lane (candidate B-C6, Gate D UNRESOLVED; VDP, no bounties)
# Handover script for Leo's January Kali run. Self-contained, non-interactive.
# Source of owed work: blocked-handover/analysis/bitwarden/execution-owed.md (B-E1/B-E2/B-E3) + reentry-code-1 bitwarden gate records
# It clones PUBLIC repos named in the lane records, runs local checks only,
# submits nothing, and phones home nowhere (network use: git clone + api.osv.dev only).
set -u
HANDLE="bitwarden"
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
clone_step server https://github.com/bitwarden/server DEFAULT
inventory_step server
# B-C6 lane: sibling endpoints next to the killed duplicates --
# B-C1 provider clients (POST /providers/{id}/clients), B-C2 admin auth-requests,
# B-C3 IntegrationTemplateProcessor.ReplaceTokens JSON injection, B-C6 icon-service SSRF range checks
# (the icon-SSRF class itself is Gate D duplicate CVE-2020-15879; siblings are the open question).
grep_step provider-authz 'ProvidersController|clients/existing|Authorize' "$WORK/server/src/Api/AdminConsole/Controllers" "$OUT/grep-provider-authz.txt"
grep_step auth-requests 'AuthRequestsController|admin-request|AdminAuthRequest' "$WORK/server" "$OUT/grep-auth-requests.txt"
grep_step template-injection 'IntegrationTemplateProcessor|ReplaceTokens' "$WORK/server" "$OUT/grep-template-injection.txt"
grep_step icon-ssrf 'IconService|IsValidIconUrl|private.*range|IPAddress|IsLoopback|ssrf' "$WORK/server" "$OUT/grep-icon-ssrf.txt"
grep_step sibling-authz-missing '\[Authorize|RequirePermission|CurrentContext.*Organization' "$WORK/server/src/Api" "$OUT/grep-sibling-authz.txt"
if [ -d "$WORK/server" ]; then
  ( cd "$WORK/server" && run_step "server-dotnet-build" 1800 dotnet build src/Api/Api.csproj -v q --nologo )
else
  note "SKIPPED server-dotnet-build (clone missing)"
fi
# B-E1 (analysis/bitwarden/execution-owed.md): endpoint/guard matrix + latest release tag.
note "== B-E1 endpoint/guard matrix"
timeout 300 git ls-remote --tags https://github.com/bitwarden/server > "$OUT/release-tags.txt" 2>> "$LOG"
if [ -d "$WORK/server" ]; then
  { echo "controller | authorize_hits | route_hits"
    for f in $(find "$WORK/server/src" -name "*Controller.cs" 2>/dev/null); do
      echo "$f | $(grep -c 'Authorize' "$f" 2>/dev/null) | $(grep -cE 'Http(Get|Post|Put|Delete|Patch)' "$f" 2>/dev/null)"
    done
  } > "$OUT/endpoint-guard-matrix.txt" 2>> "$LOG"
  note "OK matrix -> out/bitwarden/endpoint-guard-matrix.txt ($(wc -l < "$OUT/endpoint-guard-matrix.txt") lines)"
fi
grep_step ef-vs-nonef 'I.*Repository|EntityFramework|Repositories\\.' "$WORK/server/src/Infrastructure" "$OUT/grep-ef-backends.txt"
# B-E2: current Icons service code check, line-recorded (IconFetchingService.cs at the pinned HEAD).
note "== B-E2 IconFetchingService checks"
ICONF="$(find "$WORK/server/src/Icons" -name "IconFetchingService.cs" 2>/dev/null | head -1)"
if [ -n "$ICONF" ]; then
  grep -nE 'Redirect|AllowAutoRedirect|Handler' "$ICONF" > "$OUT/b-e2-redirect-check.txt" 2>> "$LOG" || echo "NO_MATCHES redirect handling" > "$OUT/b-e2-redirect-check.txt"
  grep -nE 'IPAddress|TryParse|IsLoopback|private|169\\.254|0\\.0\\.0\\.0' "$ICONF" > "$OUT/b-e2-ip-literal-check.txt" 2>> "$LOG" || echo "NO_MATCHES ip checks" > "$OUT/b-e2-ip-literal-check.txt"
  grep -nE 'favicon|icon.*href|Fetch.*Icon|GetAsync' "$ICONF" > "$OUT/b-e2-favicon-fetch.txt" 2>> "$LOG" || echo "NO_MATCHES favicon fetch" > "$OUT/b-e2-favicon-fetch.txt"
  note "OK B-E2 check files written (pass/fail per check is adjudicated from these line citations)"
else
  note "SKIPPED B-E2 (IconFetchingService.cs not found at this HEAD)"; echo "NOT_FOUND" > "$OUT/b-e2-redirect-check.txt"
fi
note "B-E3 (self-hosted two-org replay) runs ONLY if B-E1/B-E2 produce a named candidate; it is a loopback local harness in analysis/bitwarden/execution-owed.md -- no candidate is pre-claimed, so no self-host instance is started by this script."
osv_step bitwarden-server GitHub bitwarden/server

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
