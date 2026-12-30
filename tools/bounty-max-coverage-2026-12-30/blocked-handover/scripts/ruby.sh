#!/usr/bin/env bash
# ruby — fresh clone + enumeration (execution_blocked in candidates-code: .git-only clone, 0 files enumerated)
# Handover script for Leo's January Kali run. Self-contained, non-interactive.
# Source of owed work: cycles/asset-coverage/candidates-code/LANE.md + ruby/README.md (analysis/ruby/execution-owed.md)
# It clones PUBLIC repos named in the lane records, runs local checks only,
# submits nothing, and phones home nowhere (network use: git clone + api.osv.dev only).
set -u
HANDLE="ruby"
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
# Recorded clone: https://github.com/ruby/ruby.git branch master (.git/config of the blocked clone).
clone_step ruby https://github.com/ruby/ruby.git master

# PINNED per analysis/ruby/execution-owed.md: 01b99842a907236d81c09fb829d9cb8da91cd8cc (fresh clone -- never reuse the blocked .git-only clone)
if [ -d "$WORK/ruby" ]; then
  note "== PIN ruby @ 01b99842a907236d81c09fb829d9cb8da91cd8cc"
  timeout 900 git -C "$WORK/ruby" fetch --depth 1 origin 01b99842a907236d81c09fb829d9cb8da91cd8cc >> "$LOG" 2>&1
  timeout 120 git -C "$WORK/ruby" checkout 01b99842a907236d81c09fb829d9cb8da91cd8cc >> "$LOG" 2>&1
  rc=$?
  if [ "$rc" -ne 0 ]; then record_fail pin-ruby "$rc"; note "PIN FAILED -- continuing on branch HEAD; delta must be noted on adjudication"; else echo "ruby PINNED 01b99842a907236d81c09fb829d9cb8da91cd8cc" >> "$OUT/commits.txt"; note "PINNED ruby"; fi
fi

inventory_step ruby
grep_step deser 'Marshal\.load|YAML\.load|Psych\.load|ERB\.new|instance_eval|class_eval' "$WORK/ruby" "$OUT/grep-deser.txt"
grep_step archive 'extract|TarReader|Zip::|unpack' "$WORK/ruby/lib" "$OUT/grep-archive.txt"
grep_step tls-off 'VERIFY_NONE|verify_mode.*0|verify_hostname.*false' "$WORK/ruby" "$OUT/grep-tls-off.txt"
grep_step path 'expand_path|realpath|\.\./|File\.join' "$WORK/ruby/lib" "$OUT/grep-path.txt"
if [ -d "$WORK/ruby" ]; then
  ( cd "$WORK/ruby" && run_step "ruby-autogen" 600 ./autogen.sh )
else
  note "SKIPPED ruby-autogen (clone missing)"
fi
if [ -d "$WORK/ruby" ]; then
  ( cd "$WORK/ruby" && run_step "ruby-configure" 1200 ./configure --disable-install-doc )
else
  note "SKIPPED ruby-configure (clone missing)"
fi
if [ -d "$WORK/ruby" ]; then ( cd "$WORK/ruby" && run_step "ruby-make" 3600 make -j2 ); fi
note "== R-E1 timed parser / deserialisation fixtures (only if the build produced ./ruby or ./miniruby)"
timeout 120 python3 -c "
import os
d='$WORK/fixtures'; os.makedirs(d,exist_ok=True)
for n in (1,2,4,8,16):
    open(os.path.join(d,'nested-%d.rb'%n),'w').write('x = '+'['*200*n+'1'+']'*200*n+'\n')
open(os.path.join(d,'deser.rb'),'w').write('require \"yaml\"; require \"json\"; puts YAML.safe_load(\"--- 1\"); begin; Marshal.load(\"\\x04\\b\\x00\"); rescue => e; puts e.class; end\n')
print('ruby fixtures written')
" >> "$LOG" 2>&1
if [ -x "$WORK/ruby/ruby" ] || [ -x "$WORK/ruby/miniruby" ]; then
  BIN="$WORK/ruby/ruby"; [ -x "$BIN" ] || BIN="$WORK/ruby/miniruby"
  for f in "$WORK"/fixtures/nested-*.rb; do timeout 120 /usr/bin/time -f "%e s" "$BIN" "$f" >> "$OUT/r-e1-timing.txt" 2>&1 || echo "fixture $f rc=$?" >> "$OUT/r-e1-timing.txt"; done
  timeout 120 "$BIN" "$WORK/fixtures/deser.rb" > "$OUT/r-e1-deser.txt" 2>&1 || record_fail r-e1-deser "$?"
  note "OK R-E1 timing -> out/ruby/r-e1-timing.txt ; deser -> r-e1-deser.txt"
else
  note "SKIPPED R-E1 fixtures (no built ruby binary -- build step result is in run.log; R-C2/R-C3 stay open on that leg)"
fi
osv_step ruby-gem RubyGems rubygems-update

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
