# Lane reentry-code-2 — SOURCE_CODE re-entry group 2 (semtech, paypal, elastic, notion)

Date: 2026-12-30. All work local-code only, non-destructive, code-traced verification (no third-party code executed; no execution-risk block was encountered — execution was not applicable to firmware/libraries/YAML surfaces). **Nothing submitted anywhere; survivors would be drafts for Leo's hand only. Survivors: 0.**

## Per-programme funnel

| Programme | Status | Assets exercised | Leads → Candidates | Gate kills | Survivors |
|---|---|---|---|---|---|
| semtech (VDP) | **cycled** (local code) | 9/9 named Lora-net repos cloned | pattern scan + protocol/config trace → **S1, S2, S3** | S1 Gate C (documented by-design unauthenticated UDP protocol); S2 Verify kill (sprintf/strcat in same-trust-domain operator tools); S3 Gate C (publicly disclosed reliability issue #115, engineering) | 0 |
| paypal | **triage-only** (scope-unverified repos) | 4 SDK repos cloned (braintree-web, braintree_java, paypal-js, Checkout-PHP-SDK) | innerHTML scan steered by AIKIDO-2026-313132 → **P1** | P1 Verify kill (static templates only in braintree-web; data-bearing variant is the known/fixed drop-in advisory). XXE (braintree_java) and TLS (Checkout-PHP) traced clean | 0 |
| elastic | **triage-only** (sampled) | Software-Supply-Chain asset sampled: 3 repos, 16 workflow files of a several-hundred-repo org | tag-pinning + pull_request_target scans → **E1, E2** | E1 Gate C (mutable-tag pinning = hardening observation, no concrete compromise); E2 Verify kill (pull_request_target in safe form: SHA-pinned labeler, `permissions: {}`, no PR checkout). Dependency-confusion limb unexercised | 0 |
| notion | **cycled** (first-party public repos) | notion-sdk-js, notion-mcp-server, notion-cookbook cloned; org forks excluded by design | path-construction + MCP auth scans → **N1, N2** | N1 **Gate D** (path-injection class known/fixed in @notionhq/client 5.35.2, changelog 2026-12-14; fix verified at HEAD); N2 Gate C (`--unsafe-disable-auth` is a documented, warned opt-in) | 0 |

Totals: 8 candidates, 8 killed (1 Gate D, 4 Gate C, 3 Verify), **0 survivors**.

## P1 / Gate D source status
All Gate D sources **resolved** this lane (no rate-limit UNRESOLVED): OSV queried for every packaged artefact (0 vulns across npm @notionhq/client, @notionhq/notion-mcp-server, braintree-web, @paypal/paypal-js; Maven braintree-java; Packagist paypal-checkout-sdk; Go elastic/go-ucfg); GitHub Advisory API returned 200 with 0 advisories for sx1302_hal, braintree-web, paypal-js, apm-agent-go, notion-sdk-js, notion-mcp-server. Known IDs logged: AIKIDO-2026-313132 (drop-in XSS, fixed 1.47.0), @notionhq/client path-hardening changelog 2026-12-14, sx1302_hal issue #115, Elastic ESA product corpus (out-of-scope exclusion context). Typosquat malware records (MAL-2026-554 etc.) logged as NOT PayPal code.

## Standing-prerequisite compliance / debts
- **P2 Crossfyre: not run in any of the four programmes** — no locally serveable loopback HTTP surface (firmware, client libraries, workflow YAML; notion-mcp-server HTTP transport not stood up). Recorded per-programme in enumerate.json rather than fixture-substituted.
- **P4/P5: no survivors, and the labelled dry run on a gated-out candidate was NOT performed in this lane** — recorded as lane debt for the coordinator, not silently skipped.
- Scope discipline: Elastic product code untouched (supply-chain asset only); PayPal repo identification remains externally derived and unverified because the SDK assets' instructions are empty — flagged in every PayPal artefact; Semtech hardware findings out of lane scope; Notion forks excluded as upstream code.
- Honesty: inventoried ≠ attacked. Elastic is a 3-repo sample; PayPal is triage on unverified-scope repos; only semtech and notion are full local-code cycles of their (narrow) re-entry surfaces.
