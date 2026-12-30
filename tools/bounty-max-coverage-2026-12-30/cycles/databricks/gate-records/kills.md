# Gate / kill records — Databricks cycle, 2026-12-30

No candidate was promoted; no Gate D / Gate C record exists (`suppression_allowed: false` throughout). Scope-level kills:

| # | Surface | Stage killed | Reason |
|---|---|---|---|
| K1 | `github.com/databricks/*` wildcard code asset | Scope | Explicitly **no bounty** in the programme's scope table — code findings there cannot be paid; auditing it in a bounty cycle misallocates the lane. |
| K2 | Hosted product assets (accounts/login/ui-assets/Free Edition/Open Scope) | Scope / cycle constraint | Live-target testing forbidden in this local-only batch; product is a closed hosted service (no local code). |
| K3 | Lakebase-Supported extensions | Verify (structural) | Findings pay only on privilege escalation *on the managed platform*; a local code read cannot establish that, and extension code is third-party upstream (out of scope when it affects only the extension outside the platform). |
