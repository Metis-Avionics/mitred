#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
# ci-battery.sh — THE one declaration of the mitred battery.
#
# This is mitred's port of the directus-rs gate doctrine (xtask/src/main.rs,
# GATE_FULL): the battery is declared ONCE here, and both entry points are
# projections of this one list —
#
#   pre-push hook  →  scripts/ci-battery.sh full   (the eight-step battery)
#   pre-commit     →  scripts/ci-battery.sh fast   (the compilation prefix)
#   CI (.github/workflows/ci.yml, job `gate`) runs the SAME eight steps —
#   this script and the workflow steps are line-identical on purpose, so
#   "green locally" and "green remotely" cannot drift (see PIPELINE_PARITY.md).
#
# Scopes:
#   full (default) — the ci.yml `gate` job's eight steps, in order, --locked
#                    exactly as CI runs them (the sibling-triangle discipline):
#       1. metadata     cargo metadata --locked --format-version 1
#       2. fmt-check    cargo fmt --all -- --check
#       3. clippy       cargo clippy --workspace --all-targets --locked -- -D warnings
#       4. test         cargo test --workspace --locked
#       5. rustdoc      RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked
#       6. deny         cargo deny --locked check
#       7. machete      cargo machete
#       8. contract     cargo test --locked -p mitred-matchgorithm --test validated_use_case
#
#   fast — the compilation prefix of the same list (the directus-rs
#          `xtask ci --fast` semantics: slots 1–2 verbatim, slot 3 — `test` —
#          in its compile-only form, `cargo check --workspace --all-targets`,
#          because `cargo test --workspace` must first build exactly those
#          targets: one build, two scopes). No --locked here, mirroring the
#          reference fast lane; the lock discipline is the full scope's.
#
# Fail-fast: the first red step stops the battery with the step's name and
# line. Usage:
#
#   bash scripts/ci-battery.sh [full|fast]
# ─────────────────────────────────────────────────────────────────────────────
set -u

REPO_ROOT="$(git rev-parse --show-toplevel)" \
    || { echo "battery: not inside a git repository" >&2; exit 1; }
cd "$REPO_ROOT" || { echo "battery: cannot cd to repo root $REPO_ROOT" >&2; exit 1; }

scope="${1:-full}"
case "$scope" in
    full | fast) ;;
    *)
        echo "usage: bash scripts/ci-battery.sh [full|fast]" >&2
        exit 2
        ;;
esac

# ci.yml installs these through taiki-e/install-action; locally they must be
# on PATH. Fail closed, loudly, with the fix — never a silent skip.
for tool in cargo-deny cargo-machete; do
    command -v "$tool" > /dev/null || {
        echo "battery: '$tool' not on PATH — cargo install $tool --locked (or taiki-e/install-action on CI)" >&2
        exit 1
    }
done

battery_i=0
step() { # step <label> <cmd...>
    local label="$1"
    shift
    battery_i=$((battery_i + 1))
    printf 'battery[%s %d]: %s\n' "$scope" "$battery_i" "$label"
    if ! "$@"; then
        printf 'battery[%s %d]: FAILED — %s\n' "$scope" "$battery_i" "$label" >&2
        exit 1
    fi
}

# The lock discipline: any cargo step that would rewrite Cargo.lock dies here
# (the sibling-pin triangle holds, or nothing runs). Mirror of ci.yml's
# "Resolve --locked" step.
case "$scope" in
    full)
        # The eight steps, line-identical to .github/workflows/ci.yml `gate`.
        step "metadata --locked"    cargo metadata --locked --format-version 1
        step "fmt (--check)"        cargo fmt --all -- --check
        step "clippy -D warnings"   cargo clippy --workspace --all-targets --locked -- -D warnings
        step "test --workspace"     cargo test --workspace --locked
        step "rustdoc -D warnings"  env RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked
        step "deny"                 cargo deny --locked check
        step "machete"              cargo machete
        step "contract (validated_use_case)" \
             cargo test --locked -p mitred-matchgorithm --test validated_use_case
        ;;
    fast)
        # The compilation prefix: one build, two scopes (directus-rs `ci --fast`).
        step "fmt (--check)"        cargo fmt --all -- --check
        step "clippy -D warnings"   cargo clippy --workspace --all-targets -- -D warnings
        step "compile (check, the full test slot's build)" \
             cargo check --workspace --all-targets
        ;;
esac

printf 'battery[%s]: PASS — all %d steps green (%s scope)\n' "$scope" "$battery_i" "$REPO_ROOT"
