#!/usr/bin/env bash
# defectdojo — fresh clone + enumeration (execution_blocked in candidates-code: .git-only clone, 0 files enumerated)
# Handover script for Leo's January Kali run. Self-contained, non-interactive.
# Source of owed work: cycles/asset-coverage/candidates-code/LANE.md + analysis/defectdojo/execution-owed.md
# It clones PUBLIC repos named in the lane records, runs local checks only,
# submits nothing, and phones home nowhere (network use: git clone + api.osv.dev only).
set -u
HANDLE="defectdojo"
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
# Recorded clone: https://github.com/DefectDojo/django-DefectDojo branch master (.git/config of the blocked clone).
# No commit recorded (clone never materialised): HEAD captured at clone time.
clone_step django-DefectDojo https://github.com/DefectDojo/django-DefectDojo master

# PINNED per analysis/defectdojo/execution-owed.md: 49676ee666f1a0053df6ef4d72f0f90dad8bf50a (fresh clone -- never reuse the blocked .git-only clone)
if [ -d "$WORK/django-DefectDojo" ]; then
  note "== PIN django-DefectDojo @ 49676ee666f1a0053df6ef4d72f0f90dad8bf50a"
  timeout 900 git -C "$WORK/django-DefectDojo" fetch --depth 1 origin 49676ee666f1a0053df6ef4d72f0f90dad8bf50a >> "$LOG" 2>&1
  timeout 120 git -C "$WORK/django-DefectDojo" checkout 49676ee666f1a0053df6ef4d72f0f90dad8bf50a >> "$LOG" 2>&1
  rc=$?
  if [ "$rc" -ne 0 ]; then record_fail pin-django-DefectDojo "$rc"; note "PIN FAILED -- continuing on branch HEAD; delta must be noted on adjudication"; else echo "django-DefectDojo PINNED 49676ee666f1a0053df6ef4d72f0f90dad8bf50a" >> "$OUT/commits.txt"; note "PINNED django-DefectDojo"; fi
fi

inventory_step django-DefectDojo
grep_step deser 'pickle|yaml\.load\(|marshal|deserialize|eval\(|exec\(' "$WORK/django-DefectDojo" "$OUT/grep-deser.txt"
grep_step archive 'zipfile|tarfile|extractall|ZipInputStream|shutil\.unpack_archive' "$WORK/django-DefectDojo" "$OUT/grep-archive.txt"
grep_step ssrf-url 'requests\.(get|post|request)|urllib|urlopen|httpx\.' "$WORK/django-DefectDojo" "$OUT/grep-ssrf-url.txt"
grep_step authz 'permission_required|login_required|PermissionDenied|api_view|IsAuthenticated' "$WORK/django-DefectDojo/dojo" "$OUT/grep-authz.txt"
grep_step upload 'request\.FILES|UploadedFile|FileField|import.*parser' "$WORK/django-DefectDojo/dojo" "$OUT/grep-upload.txt"
note "== FIXTURES DD-E2 scanner-report fixtures (XXE / zip-slip / deserialisation) for the local-instance importer leg"
timeout 120 python3 -c "
import zipfile,os
d='$WORK/fixtures'; os.makedirs(d,exist_ok=True)
open(os.path.join(d,'xxe.xml'),'w').write('<?xml version=\"1.0\"?><!DOCTYPE r [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]><r>&xxe;</r>')
z=zipfile.ZipFile(os.path.join(d,'zipslip.zip'),'w'); z.writestr('../escape.txt','x'); z.writestr('benign.txt','x'); z.close()
open(os.path.join(d,'deser.bin'),'wb').write(b'\\x80\\x04\\x95\\x03\\x00\\x00\\x00\\x00\\x00\\x00\\x00K\\x01.')
print('fixtures written')
" >> "$LOG" 2>&1
rc=$?
if [ "$rc" -ne 0 ]; then record_fail fixtures-dd-e2 "$rc"; else cp -r "$WORK/fixtures" "$OUT/fixtures"; note "OK fixtures -> out/defectdojo/fixtures"; fi
grep_step importers 'class.*Parser|def get_parser|import.*scan|Importer' "$WORK/django-DefectDojo/dojo/importers" "$OUT/grep-importers.txt"
note "DD-E1/DD-E2 instance leg: fixtures ship with this run; the two-low-privilege-account local instance (docker-compose / Django test settings) replay is attempted only on a host with Docker/Podman -- if unavailable it is NOT silently passed: adjudicate DD-C2/DD-C3 from the fixture + importer evidence and keep the instance leg open_debt. Nothing external is tested; loopback only."
osv_step defectdojo PyPI DefectDojo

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
