# PayPal — gate records

## P1 — innerHTML assignments in braintree-web — KILLED at Verify
Raised by pattern scan (15 hits in `src/`), steered by the known drop-in XSS **AIKIDO-2026-313132** (braintree-web-drop-in ≤1.46.1, fixed 1.47.0 — a *different repo*). Traced at braintree-web HEAD `9672fcf9dcd6100b74ca863e8691bb7bfc019dc6`:
- venmo views (`web-login-backdrop.js`, `qr-code-view.js`, `modal.js`, `error-view.js`, `back-view.js`, `close-icon.js`): innerHTML values are static template strings, an inlined SVG logo constant, and style text — no vaulted-account or server-supplied strings flow into them in the traced code.
- `three-d-secure/external/frameworks/inline-iframe.js`: `container.innerHTML = htmlTemplate` — static template.
- `hosted-fields` expiration-year input: `option.innerHTML = year` — locally generated numeric year values.
- Clearing assignments (`innerHTML = ""`) are not sinks.
No untrusted-data → innerHTML path was traced in braintree-web core. The data-bearing variant of this class lives in the drop-in UI repo and is **already known and fixed (AIKIDO-2026-313132)** — had the same pattern been found there it would be a Gate D duplicate with that ID. Kill reason: pattern false positive in this repo; known/fixed in the sibling repo.

## Also traced clean (no candidate raised)
- braintree_java XXE surface: `SimpleNodeWrapper` sets `disallow-doctype-decl=true`, external general/parameter entities off — the CWE-611 class is hardened at HEAD `16d89f322a1fc1a20cdbeaa7e871045a6a35b225`.
- Checkout-PHP-SDK: no TLS verification disabling (`CURLOPT_SSL_VERIFYPEER`/verify=false) found.
- paypal-js: script-loader URL construction not raised — no candidate-level pattern hit this cycle (triage depth only; see verification.md honesty note).
- Typosquat/malicious-package records (MAL-2026-554 etc.) are third-party packages, not PayPal code — excluded in the known-vuln map, never candidates.
