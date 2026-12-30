# MoonPay — mitred bounty cycle, 2026-12-30 (batch 2, rerank #13)

Programme: HackerOne `moonpay`. **HUMAN GATE: nothing submitted; Leo submits.** Local-only; no live-target testing.

## Funnel
- Scope verified (`verification.md`): 21 assets, bounty Low $50–$250 → Critical $5,000–$20,000; code asset is the whole `github.com/moonpay` org (3 named repos excluded).
- P1 map (`known-vuln-map.md`): OSV 0 for `@moonpay/web-sdk`; disclosed corpus 0 for the handle, with an explicit completeness gap (org-wide sweep owed; Gate D would be UNRESOLVED for any candidate until then).
- Clone/enumeration: **BLOCKED** — org listing failed via unauthenticated GitHub API, then the batch clone stage halted on the runtime execution-risk stop. 0 files, 0 leads (`enumerate.json`).
- Candidates: **0**. Crossfyre: NOT RUN (no local surface). Survivors: **0**. `drafts/` empty.
- Assessment: the org-wide code surface is genuinely rich and open; this cycle's zero is a tooling/environment outcome, not a surface verdict.
