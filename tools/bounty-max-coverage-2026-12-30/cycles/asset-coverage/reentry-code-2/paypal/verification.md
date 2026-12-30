# PayPal — verification

Scope: assets "Braintree SDK" and "PayPal SDK" (OTHER, eligible_for_bounty=true, **empty instructions**). The structured scope does not enumerate repos; the four cloned repos (braintree-web, braintree_java, paypal-js, Checkout-PHP-SDK) were identified externally and are **flagged unverified** as scope, per the re-entry record's own caveat. This cycle is therefore **triage-grade code reading on the identified public SDK repos**, not a confirmed-scope full cycle. Any future survivor would need scope re-confirmation first.

Verification mode: **code-traced only** (pattern scans + targeted tracing of innerHTML sinks, XXE factory settings, TLS options). No SDK code was executed; no execution-risk block was encountered. Candidate P1 died at Verify; XXE and TLS surfaces traced clean (gate-records/P1-kill.md). Gate D sources resolved: OSV 0 for all four package ecosystems queried; GitHub Advisory API 0 for braintree-web and paypal-js; known/fixed sibling advisory AIKIDO-2026-313132 logged in the map. Open debt: braintree-web-drop-in repo (the AIKIDO-affected one) was not cloned — its class is already known/fixed, so cloning it could only produce Gate D duplicates.

Crossfyre (P2): not run — client libraries, no loopback HTTP surface; recorded in enumerate.json.
P4/P5: no survivors; dry run not performed in this lane.

**Result: triage-only (scope-unverified repos). 1 candidate, 0 survivors. Nothing submitted — human gate with Leo.**
