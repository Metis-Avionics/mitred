#!/usr/bin/env bash
# files — Files.com SDK path/URL lane (candidate F-C2, Gate D UNRESOLVED)
# Handover script for Leo's January Kali run. Self-contained, non-interactive.
# Source of owed work: blocked-handover/analysis/files/execution-owed.md (F-E1/F-E2) + reentry-code-1 files gate records
# It clones PUBLIC repos named in the lane records, runs local checks only,
# submits nothing, and phones home nowhere (network use: git clone + api.osv.dev only).
set -u
HANDLE="files"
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
# No commit was recorded in the lane record: default-branch HEAD is captured at clone time into commits.txt.
clone_step files-sdk-go https://github.com/Files-com/files-sdk-go DEFAULT
clone_step files-sdk-javascript https://github.com/Files-com/files-sdk-javascript DEFAULT
clone_step files-sdk-python https://github.com/Files-com/files-sdk-python DEFAULT
clone_step files-sdk-ruby https://github.com/Files-com/files-sdk-ruby DEFAULT
clone_step files-sdk-java https://github.com/Files-com/files-sdk-java DEFAULT
clone_step files-sdk-php https://github.com/Files-com/files-sdk-php DEFAULT
clone_step files-sdk-dotnet https://github.com/Files-com/files-sdk-dotnet DEFAULT
for r in files-sdk-go files-sdk-javascript files-sdk-python files-sdk-ruby files-sdk-java files-sdk-php files-sdk-dotnet; do inventory_step "$r"; done
# F-C2 lane: path / file-name handling and URL construction in upload/download paths.
for r in files-sdk-go files-sdk-javascript files-sdk-python files-sdk-ruby files-sdk-java files-sdk-php files-sdk-dotnet; do
  grep_step "$r-path" '\.\./|%2e%2e|path traversal|\.\.' "$WORK/$r" "$OUT/grep-$r-path.txt"
  grep_step "$r-urlbuild" 'url\.Parse|new URL|UriBuilder|URLEncoder|encodeURIComponent|filepath\.Join|path\.join|os\.path\.join' "$WORK/$r" "$OUT/grep-$r-urlbuild.txt"
  grep_step "$r-apikey" 'api[_-]?key|X-Filesapi-Key|Authorization' "$WORK/$r" "$OUT/grep-$r-apikey.txt"
done
osv_step files-sdk-npm npm @files/files-sdk
osv_step files-sdk-npm-alt npm @files-com/files-sdk
osv_step files-sdk-pypi PyPI files_sdk
osv_step files-sdk-rubygems RubyGems files.com
osv_step files-sdk-go Go github.com/Files-com/files-sdk-go
# F-E2 (analysis/files/execution-owed.md): crafted-ZIP path-escape fixture + extraction sinks.
note "== FIXTURE f-e2-crafted-zip"
timeout 120 python3 -c "import zipfile; z=zipfile.ZipFile('$WORK/f-e2-crafted.zip','w'); [z.writestr(n,'x') for n in ['../escape.txt','a/../../escape2.txt','benign.txt']]; z.close()" >> "$LOG" 2>&1
rc=$?
if [ "$rc" -ne 0 ]; then record_fail fixture-zip "$rc"; else cp "$WORK/f-e2-crafted.zip" "$OUT/f-e2-crafted.zip"; note "OK fixture zip -> out/files/f-e2-crafted.zip"; fi
for r in files-sdk-go files-sdk-javascript files-sdk-python files-sdk-ruby files-sdk-java files-sdk-php files-sdk-dotnet; do
  grep_step "$r-zipextract" 'archive/zip|ZipArchive|zipfile|extractall|java.util.zip|Compression|Downloader|unzip' "$WORK/$r" "$OUT/grep-$r-zipextract.txt"
done
note "NOTE: Files.com MCP repo name is NOT confirmed in the records -- not cloned (no guessing). F-E1 MCP leg stays open until the repo name is confirmed from Files.com developer docs."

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
