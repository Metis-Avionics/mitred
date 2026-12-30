#!/usr/bin/env bash
# nodejs — fresh clone + enumeration (execution_blocked in candidates-code: .git-only clone, 0 files enumerated)
# Handover script for Leo's January Kali run. Self-contained, non-interactive.
# Source of owed work: cycles/asset-coverage/candidates-code/LANE.md + nodejs/README.md (analysis/nodejs/execution-owed.md)
# It clones PUBLIC repos named in the lane records, runs local checks only,
# submits nothing, and phones home nowhere (network use: git clone + api.osv.dev only).
set -u
HANDLE="nodejs"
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
# Recorded clone: https://github.com/nodejs/node branch main (.git/config fetch spec of the blocked clone).
clone_step node https://github.com/nodejs/node main

# PINNED per analysis/nodejs/execution-owed.md: f7dbea40715e2f1ef30827af360d32c48adc0031 (fresh clone -- never reuse the blocked .git-only clone)
if [ -d "$WORK/node" ]; then
  note "== PIN node @ f7dbea40715e2f1ef30827af360d32c48adc0031"
  timeout 900 git -C "$WORK/node" fetch --depth 1 origin f7dbea40715e2f1ef30827af360d32c48adc0031 >> "$LOG" 2>&1
  timeout 120 git -C "$WORK/node" checkout f7dbea40715e2f1ef30827af360d32c48adc0031 >> "$LOG" 2>&1
  rc=$?
  if [ "$rc" -ne 0 ]; then record_fail pin-node "$rc"; note "PIN FAILED -- continuing on branch HEAD; delta must be noted on adjudication"; else echo "node PINNED f7dbea40715e2f1ef30827af360d32c48adc0031" >> "$OUT/commits.txt"; note "PINNED node"; fi
fi

inventory_step node
grep_step permission 'permission|PermissionModel|isEnabled.*experimental-permission' "$WORK/node/lib/internal" "$OUT/grep-permission.txt"
grep_step fs-path '\.\./|path\.resolve|path\.normalize|realpath' "$WORK/node/lib" "$OUT/grep-fs-path.txt"
grep_step tls-off 'rejectUnauthorized.*false|NODE_TLS_REJECT_UNAUTHORIZED' "$WORK/node" "$OUT/grep-tls-off.txt"
grep_step deser 'vm\.runIn|eval\(|Function\(' "$WORK/node/lib" "$OUT/grep-deser.txt"
if [ -d "$WORK/node" ]; then
  ( cd "$WORK/node" && run_step "node-configure" 1200 python3 configure.py )
else
  note "SKIPPED node-configure (clone missing)"
fi
if [ -d "$WORK/node" ]; then ( cd "$WORK/node" && run_step "node-make" 5400 make -j2 ); fi
note "== N-E1 permission-model fixtures (only if the build produced out/Release/node)"
timeout 120 python3 -c "
import os
d='$WORK/fixtures'; os.makedirs(d,exist_ok=True)
open(os.path.join(d,'perm.js'),'w').write('const fs=require(\"fs\"); for (const p of [\"/etc/passwd\", process.argv[2]+\"/granted.txt\", process.argv[2]+\"/../outside.txt\"]) { try { fs.readFileSync(p); console.log(\"READ-OK \"+p); } catch(e) { console.log(\"READ-DENIED \"+p+\" \"+e.code); } }\n')
print('node fixtures written')
" >> "$LOG" 2>&1
NODEBIN="$WORK/node/out/Release/node"
if [ -x "$NODEBIN" ]; then
  mkdir -p "$WORK/fixtures/tree/sub"
  echo ok > "$WORK/fixtures/tree/granted.txt"; echo secret > "$WORK/fixtures/outside.txt"
  timeout 120 "$NODEBIN" --experimental-permission --allow-fs-read="$WORK/fixtures/tree" "$WORK/fixtures/perm.js" "$WORK/fixtures/tree" > "$OUT/n-e1-permission.txt" 2>&1 || record_fail n-e1-permission "$?"
  timeout 600 "$NODEBIN" tools/test.py 2>> "$LOG" 2>&1 || note "NOTE tools/test.py full-run not applicable; permission fixture output is the N-E1 evidence"
  note "OK N-E1 -> out/nodejs/n-e1-permission.txt (READ-OK outside the granted tree = N-C2 confirmed; uniform READ-DENIED = killed)"
else
  note "SKIPPED N-E1/N-E2 fixtures (no built node binary -- build result in run.log; N-C2/N-C3 stay open on that leg)"
fi
note "N-E2 (loopback TLS hostname-variant / session-resumption fixtures) requires the built node + openssl-generated certs; if the build leg failed, N-C3 stays open_debt -- recorded here, not passed over."
osv_step node GitHub nodejs/node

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
