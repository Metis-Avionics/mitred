# Gate / kill records — MoonPay cycle, 2026-12-30

No candidate was promoted; no Gate D / Gate C record exists (`suppression_allowed: false` throughout). The cycle stopped at Step 3:

| # | Surface | Stage killed | Reason |
|---|---|---|---|
| K1 | `github.com/moonpay` org code asset (minus excluded moonpay-sign, devops-challenge, moonpay-demo-integrations) | Clone / enumerate | Org listing via unauthenticated GitHub API returned no data in-session; batch clone stage then halted by the runtime execution-risk stop on cloned content. Blocked, not cleared — re-run owed in a cleared environment. |
| K2 | Web/wildcard/app assets (18) | Scope / cycle constraint | Live-target testing forbidden in this local-only batch. |
