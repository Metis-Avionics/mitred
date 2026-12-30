# Known-vulnerability map — exodus (P1, Leo 2026-12-30)
Built before/during enumeration. Match = Gate D DUPLICATE.
## Corpus-pull record (2026-12-30)
| Source | Query | Count | Notes |
|---|---|---|---|
| browser.search | ExodusOSS crypto/bytes/hydra CVE/GHSA | 0 applicable | All hits were Python `hydra-core` (facebookresearch/hydra-ecosystem) — DIFFERENT project from ExodusOSS/hydra (JS wallet framework). IDs CVE-2026-68508, CVE-2026-106439, CVE-2026-106442, GHSA-2cp2-2r3c-7p7r etc. recorded as NAME-COLLISION NOISE, explicitly NOT in this map as Exodus entries. |
| browser.search | @exodus/keychain, @exodus/safe-string advisories | 0 CVE/GHSA | Socket.dev package analysis only; documents vendor-acknowledged keychain limitations (below). |
| Local clones | CHANGELOG/SECURITY grep in bytes+crypto | 0 security advisories found in-tree | depth-1 clones, partial (see README blocker) |
| OSV/GitHub Advisory direct query | — | NOT RUN | browser.open service failed; no exec web-scraping used. Corpus gap recorded. |
| HackerOne disclosed | dataset disclosed_reports=3 | 3 (IDs not retrieved) | live page fetch failed; gap recorded |
## Map entries
| ID | Component | Issue | Status |
|---|---|---|---|
| Vendor-known (programme policy, secondary) | Exodus error reporting | Incomplete redaction of recovery phrases in error messages — listed as known/will-not-pay-again | Gate D weight for any @exodus/errors / sentry-client leakage candidate |
| Vendor-acknowledged (Socket/keychain README) | @exodus/keychain | Private keys passable to third-party asset libs; exportKey can export keys; lock()/removeAllSeeds() do not guarantee memory clearing | Documented design limitations — re-report = DUPLICATE/known; Gate C: not a confirmed vuln |
| (none) | @exodus/bytes 1.16.0, @exodus/crypto 1.0.0-rc.18 | No CVE/GHSA naming these packages found in searched corpus | Enumeration steered to adjacent classes: RNG, encoding parsers, secp256k1/curve25519 wrappers — all code-traced clean in cloned scope (see enumerate.json) |
