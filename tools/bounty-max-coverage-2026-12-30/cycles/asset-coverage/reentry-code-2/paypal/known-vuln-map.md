# PayPal (HackerOne handle: paypal) — P1 Known-Vulnerability Map

Corpus pull: 2026-12-30. Disclosed-report count in local corpus: **13** (coordinator record) — duplicate-rich field, as warned. Standing rule P1 applies.

## Scope basis and caveat
Re-entry evidence: assets "Braintree SDK" and "PayPal SDK" (OTHER, eligible_for_bounty=true) have **empty instructions** — which exact SDK repos are in scope is NOT enumerated in the structured scope. Repo identification below is external (braintree/* and paypal/* orgs) and **flagged unverified** per the re-entry record. This cycle is code-reading on those public repos only; any survivor would need scope re-confirmation before drafting.

## Corpus-pull record
| Source | Query | Result |
|---|---|---|
| OSV API | npm `braintree-web`, npm `@paypal/paypal-js`, Maven `com.braintreepayments.gateway:braintree-java`, Packagist `paypal/paypal-checkout-sdk` | **0 vulns each** (`{}`) |
| GitHub Advisory API | braintree/braintree-web, paypal/paypal-js security-advisories | **200, 0 advisories each** (resolved) |
| Web corpus (browser.search 2026-12-30) | "Braintree SDK PayPal SDK CVE vulnerability advisory braintree-web" | 1 real SDK-adjacent advisory (AIKIDO-2026-313132, drop-in — below); remainder are **typosquat/malicious-package records against lookalike packages, NOT the official SDKs** (MAL-2026-554 `braintree-web-latest`; `Braintree.Net` NuGet typosquat, July 2026; `braintree-sdk` malicious npm placeholder) |
| Snyk DB (via search) | paypal-braintree-web-sdk / paypal-braintree-client-sdk | No direct vulnerabilities recorded |

## Map
| ID | Component | Affected | Fixed | Class | Relevance |
|---|---|---|---|---|---|
| AIKIDO-2026-313132 | **braintree-web-drop-in** (separate repo, NOT cloned this cycle) | 1.0.0–1.46.1 | 1.47.0 | XSS (CWE-79): innerHTML writes of payment-method details/error strings; sanitizeHtml escaped only `<`/`>` | Steering anchor for the innerHTML pattern scan in braintree-web core (candidate P1). Any drop-in innerHTML candidate is a **Gate D duplicate of this ID** |
| MAL-2026-554 / typosquat records | lookalike packages (`braintree-web-latest`, `Braintree.Net`, `braintree-sdk`) | n/a | n/a | Malicious third-party packages (CWE-506) | NOT vulnerabilities in PayPal/Braintree code; excluded from candidate space. Logged so they are never mis-presented as SDK findings |
| (genre) XXE in SDK XML parsing | braintree_java `SimpleNodeWrapper` | — | — | CWE-611 | Traced at HEAD: DocumentBuilderFactory disallows DOCTYPE and external entities — class absent (see verification.md) |

## Clone HEADs (shallow, /tmp/rc2-clones)
braintree/braintree-web `9672fcf9dcd6100b74ca863e8691bb7bfc019dc6` · paypal/paypal-js `9ff574656b84fb5714c7da7b34f1eb2d6814307d` · paypal/Checkout-PHP-SDK `d072b3e3579faf62c95da8b1ccc2fcddaa1f99cc` · braintree/braintree_java `16d89f322a1fc1a20cdbeaa7e871045a6a35b225`
