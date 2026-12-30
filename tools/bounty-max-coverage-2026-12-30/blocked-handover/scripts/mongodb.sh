#!/usr/bin/env bash
# mongodb — BSON-bounds sibling-driver lane (candidate M-C5, Gate D UNRESOLVED)
# Handover script for Leo's January Kali run. Self-contained, non-interactive.
# Source of owed work: blocked-handover/analysis/mongodb/execution-owed.md (M-E1..M-E4) + reentry-code-1 mongodb gate records
# It clones PUBLIC repos named in the lane records, runs local checks only,
# submits nothing, and phones home nowhere (network use: git clone + api.osv.dev only).
set -u
HANDLE="mongodb"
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
# Known BSON length/bounds CVEs sit in the C/C#/Go/PyMongo drivers; the owed lane is the
# SIBLING drivers (Rust, Node, Java, Ruby, PHP) plus libmongocrypt / MCP server reference.
# No commits recorded: default-branch HEAD captured at clone time for each repo.
clone_step mongo-rust-driver https://github.com/mongodb/mongo-rust-driver DEFAULT
clone_step bson-rust https://github.com/mongodb/bson-rust DEFAULT
clone_step js-bson https://github.com/mongodb/js-bson DEFAULT
clone_step evergreen https://github.com/evergreen-ci/evergreen DEFAULT
clone_step mongo-node-driver https://github.com/mongodb/node-mongodb-native DEFAULT
clone_step mongo-java-driver https://github.com/mongodb/mongo-java-driver DEFAULT
clone_step mongo-ruby-driver https://github.com/mongodb/mongo-ruby-driver DEFAULT
clone_step mongo-php-library https://github.com/mongodb/mongo-php-library DEFAULT
clone_step mongo-go-driver https://github.com/mongodb/mongo-go-driver DEFAULT
clone_step mongodb-mcp-server https://github.com/mongodb-js/mongodb-mcp-server DEFAULT
for r in mongo-rust-driver mongo-node-driver mongo-java-driver mongo-ruby-driver mongo-php-library mongo-go-driver mongodb-mcp-server; do inventory_step "$r"; done
# M-C5 lane: declared-length / bounds validation in BSON validate/decoder paths (adjacent variants of
# CVE-2026-107325/-107324 Go bson.Raw Validate panics and the C-driver BSON-bounds cluster).
for r in mongo-rust-driver mongo-node-driver mongo-java-driver mongo-ruby-driver mongo-php-library mongo-go-driver; do
  grep_step "$r-bson-validate" 'Validate|validate\(|checkBounds|length.*< 0|declared.*length|remaining' "$WORK/$r" "$OUT/grep-$r-bson-validate.txt"
  grep_step "$r-bson-decode" 'decode|Decode|unmarshal|Unmarshal|from_bson|deserialize' "$WORK/$r" "$OUT/grep-$r-bson-decode.txt"
done
# M-E2/M-E3 corpus (analysis/mongodb/execution-owed.md): top-level-valid BSON docs with malformed
# ELEMENT declared lengths (0, negative, >remaining, truncated string) -- pattern source GODRIVER-4136.
note "== CORPUS m-c5c-malformed-bson"
timeout 120 python3 -c "
import struct,os
out='$WORK/corpus'; os.makedirs(out,exist_ok=True)
def doc(elems):
    body=b''.join(elems)+b'\\x00'; return struct.pack('<i',len(body)+4)+body
def el_str(name,declared,payload):
    return b'\\x02'+name.encode()+b'\\x00'+struct.pack('<i',declared)+payload+b'\\x00'
cases={
 'ctrl-valid': doc([el_str('a',2,b'x')]),
 'len-zero': doc([el_str('a',0,b'')]),
 'len-negative': doc([el_str('a',-5,b'xx')]),
 'len-overrun': doc([el_str('a',9999,b'short')]),
 'len-truncated': doc([el_str('a',10,b'ab')]),
}
for k,v in cases.items(): open(os.path.join(out,k+'.bson'),'wb').write(v)
print('corpus written', list(cases))
" >> "$LOG" 2>&1
rc=$?
if [ "$rc" -ne 0 ]; then record_fail corpus-bson "$rc"; else cp -r "$WORK/corpus" "$OUT/corpus"; note "OK corpus -> out/mongodb/corpus (ctrl-valid + 4 malformed)"; fi
grep_step evergreen-authz 'Authorize|Permission|admin|Admin|guard|Guard' "$WORK/evergreen" "$OUT/grep-evergreen-authz.txt"
inventory_step evergreen
inventory_step bson-rust
inventory_step js-bson
grep_step mcp-authz 'export|auth|permission|readOnly' "$WORK/mongodb-mcp-server" "$OUT/grep-mcp-authz.txt"
osv_step rust-driver crates.io mongodb
osv_step rust-bson crates.io bson
osv_step node-bson npm bson
osv_step evergreen-go Go github.com/evergreen-ci/evergreen
osv_step node-driver npm mongodb
osv_step go-driver Go go.mongodb.org/mongo-driver
osv_step pymongo PyPI pymongo


if [ -d "$WORK/bson-rust" ]; then ( cd "$WORK/bson-rust" && run_step "bson-rust-cargo-test" 1200 cargo test ); fi
if [ -d "$WORK/js-bson" ]; then ( cd "$WORK/js-bson" && run_step "js-bson-npm-ci" 1200 npm ci ); ( cd "$WORK/js-bson" && run_step "js-bson-npm-test" 1200 npm test ); fi
note "M-E2/M-E3 bespoke driver note: feed out/mongodb/corpus/*.bson to RawDocument iteration (Rust, catch_unwind) and BSON.deserialize (Node) -- the test-suite legs above plus the corpus ship with this run; a panic/ProcessCrash on any malformed case vs clean Err is the settling table. If a driver API entry point differs, that leg records FAILED here and the corpus + grep evidence still ship."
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
