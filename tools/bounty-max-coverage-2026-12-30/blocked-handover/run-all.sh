#!/usr/bin/env bash
# run-all.sh -- master runner for the blocked-set handover pack.
# ONE command:  bash run-all.sh
# Runs all 11 per-programme scripts in sequence (each exits 0 even on step
# failures, recording FAILED steps in its own out/<handle>/result.txt), then
# bundles every out/ directory into ONE archive in the current directory:
#   blocked-handover-results.tar.gz
# Nothing here submits anything or phones home; the per-programme scripts only
# clone public repos, query api.osv.dev, and run local checks.
set -u
cd "$(dirname "$0")"
HANDLES="files stripe mongodb bitwarden defectdojo ruby valve nodejs automattic concretecms discourse"
echo "== blocked-handover master runner: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
for h in $HANDLES; do
  echo "== RUN $h"
  bash "scripts/$h.sh"
  echo "== DONE $h (rc=$?)"
done
ARCHIVE="blocked-handover-results.tar.gz"
tar -czf "$ARCHIVE" out
echo "== ARCHIVE CREATED"
ls -lh "$ARCHIVE"
echo "Archive path: $(pwd)/$ARCHIVE"
echo "Archive size: $(du -h "$ARCHIVE" | cut -f1) ($(stat -c %s "$ARCHIVE") bytes)"
echo "Return this one archive. Per-programme verdicts: out/<handle>/result.txt inside it."
