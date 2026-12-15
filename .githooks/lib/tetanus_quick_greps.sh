# ─────────────────────────────────────────────────────────────────────────────
# tetanus_quick_greps.sh — the Power-of-Ten quick-rules on the staged diff.
#
# Sourced by .githooks/pre-commit (and runnable standalone: `source
# .githooks/lib/tetanus_quick_greps.sh && tetanus_quick_greps` in any git
# checkout — the negative cases are provable without a staged commit).
#
# This is the grep-level port of .githooks rules from directus-rs, the cheap
# subset of scripts/power_of_ten_rust.py (the full battery ships in-repo at
# .githooks/lib/power_of_ten_rust.py) — rules cheap enough to run per commit:
#
#   rule 7 — no `.unwrap()` added in crates/ app code outside tests/ffi
#            (exempt paths, exactly the matcher's scopes: any path containing
#            "test" or "ffi"; comment lines are inert);
#   rule 1 — no `unsafe {` added outside crates/*ffi* (the ffi boundary; any
#            .rs path containing "ffi" is the boundary).
#
# Records of ADDED lines as "path:newline:text" (hunk headers carry the new
# line numbers; added lines and context lines advance them — deleted lines do
# NOT, so a mixed hunk reports the true added-line number).
#
# Violations are denied with file:line and exit 1. The offending VALUE is
# printed (code lines need file:line to act on), but nothing is attributed.
# The full power_of_ten_rust.py battery remains the complete tool; these are
# the rules cheap enough to run per commit.
# ─────────────────────────────────────────────────────────────────────────────
set -u

tetanus_quick_greps() {
    local violations
    violations=$(
        git diff --cached --unified=0 --no-color -- |
            awk '
                /^diff --git/ { next }
                /^--- /       { next }
                /^\+\+\+ /    { file = substr($0, 7); next }
                /^@@ / {
                    if (match($0, /[+][0-9]+(,[0-9]+)?/)) {
                        start = substr($0, RSTART + 1, RLENGTH - 1)
                        sub(/,.*/, "", start)
                        newln = start - 1
                    }
                    next
                }
                /^\\/  { next }
                /^\+/  { newln++; print file ":" newln ":" substr($0, 2) }
                /^ /   { newln++ }
            ' |
            awk '
                {
                    first  = index($0, ":")
                    file   = substr($0, 1, first - 1)
                    rest   = substr($0, first + 1)
                    second = index(rest, ":")
                    lineno = substr(rest, 1, second - 1) + 0
                    text   = substr(rest, second + 1)
                    path   = tolower(file)
                    # matcher scopes: test files and ffi-boundary files are
                    # exempt from rule 7; ffi files from rule 1. Comments are
                    # inert.
                    exempt = (index(path, "test") || index(path, "ffi"))
                    bare   = text !~ /^[[:space:]]*\/\//
                    if (!exempt && bare && index(path, "crates/") == 1 && text ~ /\.unwrap\(\)/) {
                        printf "%s:%d: rule 7 — no .unwrap() on added lines in crates/ app code outside tests/ffi\n", file, lineno
                        bad = 1
                    }
                    if (bare && !index(path, "ffi") && path ~ /\.rs$/ && text ~ /unsafe[[:space:]]*\{/) {
                        printf "%s:%d: rule 1 — no unsafe { outside crates/*ffi*\n", file, lineno
                        bad = 1
                    }
                }
                END { exit (bad ? 1 : 0) }
            '
    ) || {
        printf '%s\n' "$violations" >&2
        echo "tetanus quick-rules (power_of_ten_rust.py 1/7 quick mirror): the staged diff adds violations — fix them or route the code through the ffi/test exemption honestly." >&2
        return 1
    }
    return 0
}
