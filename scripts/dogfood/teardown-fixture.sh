#!/usr/bin/env bash
# teardown-fixture.sh — the serve seam never outlives its lane.
# usage: teardown-fixture.sh [pid-file]
set -uo pipefail

pid_file="${1:-${RUNNER_TEMP:-/tmp}/dogfood-serve.pid}"
if [ -f "$pid_file" ]; then
  pid="$(cat "$pid_file")"
  if kill "$pid" 2>/dev/null; then
    echo "teardown-fixture: serve seam stopped (pid $pid)"
  else
    echo "teardown-fixture: serve seam pid $pid already gone"
  fi
  rm -f "$pid_file"
else
  echo "teardown-fixture: no pid file at $pid_file — nothing to stop (recorded, not silent)"
fi
