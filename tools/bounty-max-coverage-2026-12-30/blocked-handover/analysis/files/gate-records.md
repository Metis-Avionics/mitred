# Gate records — Files.com (files) — 2026-12-30 (analysis completion)

## F-C1 — files-sdk .meta.json sidecar overwrite (CVE-2026-158890)
Gate D: matches CVE-2026-158890 / GHSA-cqxm-fxgj-p356 — in haydenbleasel/files-sdk, not Files.com (confirmed again in refreshed sources, NVD 2026-12-23).
Gate C / scope: **KILLED — out-of-scope product (name collision).** Settled, unchanged.
suppression_allowed=false

## F-C2 — SDK local-path / download-URI construction adjacent variant
Gate D: **UNRESOLVED on advisory evidence** (0 Files.com advisories found; no OSV bulk pull run — owed, execution-side). No known CVE/GHSA or disclosed H1 report matches this hypothesis in any searched source.
Gate C: **NOT KILLED.** Static trace (verification.md) shows the three relevant joins exist (RemotePath→LocalPath download tree, TempPath move, relative download-URI resolution) and does not show sanitisation; it also does not show its absence in the implementing bodies, which were not readable in this pass. Minimum-privilege reachability not proven statically.
Outcome: **EXECUTION-PENDING** — the only missing legs are (a) reading the implementing bodies at a pinned commit and (b) running the download harness. It is not killed for lacking the execution leg. It is **not a finding.** Owed steps: execution-owed.md (F-E1, F-E2).
suppression_allowed=false

## Funnel — files
Candidates 2 → killed at Gate D/C on evidence 1 (F-C1, scope) → **EXECUTION-PENDING 1 (F-C2)** → survivors/findings 0. Nothing submitted.
