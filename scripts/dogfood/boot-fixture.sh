#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
# boot-fixture.sh — boot the mitred-serve loopback fixture for one dogfood
# lane runner, wait for health, assert the two-run determinism gate.
#
# GitHub Actions jobs do not share a loopback, so EVERY scan lane boots its
# own copy of the same deterministic fixture on its own runner (the
# security.yml runner-locality doctrine). This script is that boot step,
# shared so lanes cannot drift.
#
# TARGET CONTRACT: http://127.0.0.1:8857 only — the reserved self-scan
# address mitred-serve binds by construction. A non-loopback
# SCAN_TARGET_URL is refused before anything boots (fail-closed).
#
# usage: boot-fixture.sh [binary] [pid-file] [log-file]
#   binary   default crates/mitred-serve/target/debug/mitred-serve
#   pid-file default ${RUNNER_TEMP:-/tmp}/dogfood-serve.pid
#   log-file default ${RUNNER_TEMP:-/tmp}/dogfood-serve-boot.log
# env: SCAN_TARGET_URL (default http://127.0.0.1:8857)
# ─────────────────────────────────────────────────────────────────────────────
set -euo pipefail

binary="${1:-crates/mitred-serve/target/debug/mitred-serve}"
pid_file="${2:-${RUNNER_TEMP:-/tmp}/dogfood-serve.pid}"
log_file="${3:-${RUNNER_TEMP:-/tmp}/dogfood-serve-boot.log}"
target="${SCAN_TARGET_URL:-http://127.0.0.1:8857}"

case "$target" in
  http://127.0.0.1:*|http://localhost:*|http://\[::1\]:*) ;;
  *)
    echo "boot-fixture: REFUSED (fail-closed): SCAN_TARGET_URL '$target' is not a loopback origin — dogfood targets are loopback fixtures only" >&2
    exit 2
    ;;
esac

if [ ! -x "$binary" ]; then
  echo "boot-fixture: fixture binary not executable: $binary (build it first: cargo build --manifest-path crates/mitred-serve/Cargo.toml --locked)" >&2
  exit 1
fi

# A stale fixture already answering on the target would make every
# health/determinism assertion below pass against the WRONG process —
# refuse to boot over it (fail-closed; teardown the stale one first).
if curl -fsS --max-time 2 "$target/healthz" >/dev/null 2>&1; then
  echo "boot-fixture: REFUSED (fail-closed): $target/healthz already answers before boot — a stale fixture is bound; stop it first" >&2
  exit 2
fi

mkdir -p "$(dirname "$pid_file")" "$(dirname "$log_file")"
nohup "$binary" > "$log_file" 2>&1 &
echo $! > "$pid_file"
echo "boot-fixture: mitred-serve pid $(cat "$pid_file") booting on $target (log: $log_file)"

ok=""
for _ in $(seq 1 150); do
  if curl -fsS --max-time 2 "$target/healthz" | grep -q '"status":"ok"'; then
    ok=1
    break
  fi
  sleep 2
done
if [ -z "$ok" ]; then
  echo "boot-fixture: mitred-serve did not answer $target/healthz — boot log tail:" >&2
  tail -40 "$log_file" >&2 || true
  exit 1
fi

# The process answering must be OURS: if our pid died (e.g. bind
# failure) while health answered, something else owns the port.
if ! kill -0 "$(cat "$pid_file")" 2>/dev/null; then
  echo "boot-fixture: fixture pid $(cat "$pid_file") died but $target answers — another process owns the port; boot log tail:" >&2
  tail -40 "$log_file" >&2 || true
  exit 1
fi

# The two-run determinism gate (same as security.yml): rendered routes are
# byte-identical across runs — no clock, no randomness reaches a response.
for route in /interchange/summary /heat/scan-probe; do
  a="$(curl -fsS --max-time 2 "$target$route")"
  b="$(curl -fsS --max-time 2 "$target$route")"
  if [ "$a" != "$b" ]; then
    echo "boot-fixture: DETERMINISM GATE FAILED on $route" >&2
    exit 1
  fi
done
curl -fsS --max-time 2 "$target/interchange/summary" \
  | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["contract"] == "mitred.interchange.v1", d.get("contract")'

echo "boot-fixture: boot proof — /healthz ok, interchange contract ok, two-run render byte-identical ($target)"
