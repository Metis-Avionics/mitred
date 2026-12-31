#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
# run_sqlmap.sh — the sqlmap driver shared by CI (.github/workflows/
# security.yml SQLMAP job) and the local equivalent (scripts/security/
# run-scans.sh), so neither can drift.
#
# TARGET CONTRACT (loud, by construction):
#   the target is ALWAYS `cargo xtask scan-target` — a THROWAWAY fixture-seeded
#   sqlite on 127.0.0.1 that is created and destroyed per boot. sqlmap's write
#   probes (POST creates) hit only that disposable instance; NO shared state
#   is harmed: the :8055 program instance, the :8060 capture reference and any
#   postgres persistence belong to other rungs and are never in scope.
#
# BUDGET: one hard wall-clock budget for the WHOLE run (default 600s = the
#   documented 10-minute cap), enforced by re-execing under `timeout`. The
#   GET pass and every POST probe together must fit it.
#
# usage:
#   run_sqlmap.sh <base-url> <urls-file> <posts-tsv> <token> <output-dir> <log-file> [budget-secs]
#
# posts-tsv line: "<id>\t<url>\t<json-body>" (from scripts/security/sqlmap_targets.py)
# ─────────────────────────────────────────────────────────────────────────────
set -uo pipefail

deny_usage() { echo "run_sqlmap.sh: usage: run_sqlmap.sh <base-url> <urls-file> <posts-tsv> <token> <output-dir> <log-file> [budget-secs]" >&2; exit 2; }
[ $# -ge 6 ] || deny_usage

base_url="$1"; urls_file="$2"; posts_tsv="$3"; token="$4"
out_dir="$5"; log_file="$6"; budget="${7:-600}"

for req in "$urls_file" "$posts_tsv"; do
    [ -f "$req" ] || { echo "run_sqlmap.sh: missing $req (did sqlmap_targets.py run?)" >&2; exit 2; }
done

command -v sqlmap >/dev/null 2>&1 || {
    echo "run_sqlmap.sh: SKIPPED — sqlmap not installed (loud skip, no fake success; provision with: uv tool run --from sqlmap==1.10.12 sqlmap (uv from Astral; CI puts that behind a sqlmap shim on PATH))" >&2
    exit 2
}
command -v timeout >/dev/null 2>&1 || {
    echo "run_sqlmap.sh: SKIPPED — GNU timeout not available for the hard budget" >&2
    exit 2
}

# Single-budget re-exec: everything below runs under `timeout` exactly once.
if [ "${_RUN_SQLMAP_BUDGETED:-}" != "1" ]; then
    exec timeout "$budget" env _RUN_SQLMAP_BUDGETED=1 RUN_SQLMAP_BUDGET="$budget" "$0" \
        "$base_url" "$urls_file" "$posts_tsv" "$token" "$out_dir" "$log_file"
fi

mkdir -p "$out_dir"
log="$log_file"
echo "== sqlmap against $base_url — throwaway seeded sqlite, whole-run budget ${RUN_SQLMAP_BUDGET}s ==" >> "$log"

# ── EXIT-CODE CLASSIFICATION (fix, 2026-12-31) ─────────────────────────────
# sqlmap's exit code is NOT a findings verdict. Evidence: scheduled-full
# run 52299632942 (2026-12-28) — the scan COMPLETED in ~14s of its 600s
# budget and printed "all tested parameters do not appear to be injectable",
# the desired clean result against our own code, yet sqlmap exited rc=1 for
# that outcome and the old driver failed the job on rc alone. So classify
# EACH invocation from its rc AND its own output:
#   rc=0                                            → pass
#   rc=1 AND the invocation's output carries the clean-scan outcome
#        ("do not appear to be injectable") AND no "injection point" /
#        ("is vulnerable") marker anywhere in the invocation's output
#                                                   → pass (clean scan)
#   anything else (rc=1 otherwise, rc>=2, budget kill rc=124, injection
#        indicated)                                 → FAIL, output kept
# rc=1 is never blanket-swallowed: an invocation that prints nothing clean
# and nothing vulnerable is still a failure (it crashed / was blocked / the
# target never got tested), and a genuine injection is never a pass — it is
# adjudicated downstream by the normalize step's --fail-on high gate; this
# classification only decides whether the scan itself ran clean.)
fail_rc=0
run_one() {
    # run_one <label> <sqlmap-args...> — runs sqlmap, logs everything to
    # the log (and captures a per-invocation copy for classification).
    local label="$1"; shift
    local tmp_out rc_one
    tmp_out="$(mktemp)"
    sqlmap "$@" 2>&1 | tee -a "$log" | tee "$tmp_out" >/dev/null
    rc_one="${PIPESTATUS[0]}"
    if [ "$rc_one" -eq 0 ]; then
        :
    elif [ "$rc_one" -eq 1 ] \
        && grep -q "do not appear to be injectable" "$tmp_out" \
        && ! grep -Eq "injection point|is vulnerable" "$tmp_out"; then
        echo "run_sqlmap.sh: $label — sqlmap rc=1 with the clean-scan outcome (\"do not appear to be injectable\"); recorded as a clean scan" | tee -a "$log"
    else
        echo "run_sqlmap.sh: $label — sqlmap FAILED (rc=$rc_one); output preserved in $log" | tee -a "$log" >&2
        [ "$fail_rc" -eq 0 ] && fail_rc="$rc_one"
    fi
    rm -f "$tmp_out"
}

# One multi-target pass over every GET fixture endpoint (filters, search,
# paths, server slices, sort/aggregate grammar).
run_one "GET pass (-m $urls_file)" \
    --batch --level=2 --risk=2 --timeout=15 --threads=4 \
    --output-dir="$out_dir" -m "$urls_file" \
    --headers="Authorization: Bearer $token" \
    --flush-session

# POST endpoints one at a time (create probes land on the throwaway DB).
while IFS=$'\t' read -r ident url body; do
    [ -n "$ident" ] || continue
    echo "== sqlmap POST probe: $ident $url ==" | tee -a "$log"
    run_one "POST probe $ident" \
        --batch --level=2 --risk=2 --timeout=15 --threads=2 \
        --output-dir="$out_dir" -u "$url" --data="$body" \
        --headers="Authorization: Bearer $token" \
        --flush-session
done < "$posts_tsv"

if [ "$fail_rc" -ne 0 ]; then
    echo "run_sqlmap.sh: sqlmap run FAILED (rc=$fail_rc) — see the per-invocation classification above; full output preserved in $log" >&2
    exit "$fail_rc"
fi
echo "run_sqlmap.sh: sqlmap pass complete (every invocation clean: rc=0, or rc=1 with the clean-scan outcome)" >> "$log"
exit 0
