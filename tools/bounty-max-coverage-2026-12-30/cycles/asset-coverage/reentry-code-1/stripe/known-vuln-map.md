# Known-vulnerability map — Stripe (handle: stripe) — reentry-code-1, 2026-12-30

P1 pull BEFORE enumeration. Sources queried 2026-12-30 (browser search): OSV (via VeriLatch live OSV page: stripe npm package = **0 advisories**), HackerOne disclosed reports (local corpus 26 per reentries.json), GitHub advisories, project changelogs.
Key known items:
| ID | Component | Class | Fixed / note |
|---|---|---|---|
| H1 #1575014 (disclosed, 2023-10-10, $1,000, Medium) | stripe-node SDK | `.`/`..` identifier → Node http path normalisation → retrieve becomes list, PII disclosure | Disclosed duplicate anchor for ANY dot-segment SDK candidate — Gate D |
| CVE-2026-41432 / GHSA-xff3-5c9p-2mr4 | Downstream "New API" app using Stripe Go SDK webhook code | empty webhook secret HMAC, cross-gateway fulfilment | NOT a Stripe SDK CVE — downstream misuse; Gate D duplicate for that downstream, Gate C observation for SDK-hardening framing |
| (changelog evidence) | stripe-commercetools-checkout-app 1.5.5 (2026-12-16) | webhook secret empty/placeholder now rejected, stripe-node pinned 23.2.0 | Shows Stripe-side connector hardening already shipped — empty-secret candidates in connectors are likely already-fixed |
Gate D for munkisrv, stripe/ai (Agent Toolkit), link-cli/purl/mpp-*, commercetools/SFCC connectors, Metronome SDKs: **UNRESOLVED** (no OSV bulk pull / clone; execution_blocked).
Steering: dot-segment/URL-normalisation in sibling SDKs (adjacent variant of #1575014), signed-URL bypass in munkisrv (named in scope instruction as the example impact), webhook-secret handling in connectors.
