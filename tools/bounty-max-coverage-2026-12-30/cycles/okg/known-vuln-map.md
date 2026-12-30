# OKG / okx/go-wallet-sdk — P1 Known-Vulnerability Map

Corpus pull: 2026-12-30. Standing rule P1: every candidate is matched against this map; a match is a Gate D DUPLICATE kill with the ID logged.

## Corpus-pull record
| Source | Query | Result |
|---|---|---|
| OSV API (api.osv.dev/v1/query) | Go `github.com/okx/go-wallet-sdk` | **0 vulns** (`{}`) |
| OSV API | Go `github.com/okx/go-wallet-sdk/coins/tron` | **0 vulns** (`{}`) |
| OSV API | Go `github.com/tyler-smith/go-bip39`, `github.com/tyler-smith/go-bip32` (upstream of the SDK's vendored forks) | **0 vulns** each |
| OSV API | Go `github.com/btcsuite/btcd` | 1 advisory: GHSA-27vh-h6mc-q6g8 (below) |
| OSV API | Go `github.com/ethereum/go-ethereum` | 43 advisory IDs returned **unfiltered by version** (GO-2021-0063 … GO-2026-4511 + 26 GHSA); SDK pins v1.16.1 (2025) — the overwhelming majority predate the pin; no version-matched hit was matched to any candidate in this cycle |
| GitHub Advisory API | `GET /repos/okx/go-wallet-sdk/security-advisories` | **UNRESOLVED** — unauthenticated rate limit (104.29.194.190). Not zero. Any future candidate needs this source re-run before a NON-DUPLICATE verdict |
| NVD / web corpus | Wallet-SDK key-handling CVE genre (see genre table) | CVE-2023-39910, CVE-2023-31290 confirmed as the genre anchors |
| Repo itself | CHANGELOG.md / SECURITY.md in clone @ `89c5153f4669b0d81658b37bae902b62d495d574` | SECURITY.md routes reports to HackerOne `okg`; no repo-published security advisories in tree |

## Map — target & pinned dependencies
| ID | Component | Affected range | Fixed | Class | Relevance to this SDK |
|---|---|---|---|---|---|
| GHSA-27vh-h6mc-q6g8 | btcsuite/btcd (FindAndDelete script handling) | btcd 0.10–0.24 | >0.24 line | Consensus divergence (accept invalid block / DoS) | SDK pins btcd **v0.24.2** (crypto/go.mod) and vendors btcd-derived code under `crypto/btcd/`. btcd is used here as a wallet library (key/address/script building), not as a validating node — no candidate in this cycle touches block validation. Logged; no candidate matched |
| (none) | okx/go-wallet-sdk itself | — | — | — | No CVE/GHSA for the SDK found in OSV; GitHub repo advisories UNRESOLVED (rate limit) |

## Map — wallet-SDK genre history (steering, not matches)
Wallet-SDK key-handling is a known CVE genre; these set the classes enumeration was steered toward first (entropy → derivation → signing binding):
| ID | Component | Flaw | Class (CWE) |
|---|---|---|---|
| CVE-2023-39910 ("Milk Sad") | Libbitcoin Explorer `bx` 3.0.0–3.6.0 | MT19937 PRNG seeded with 32-bit system time → all "256-bit" entropy had 32 bits; wallets drained | CWE-338 weak PRNG / CWE-337 predictable seed |
| CVE-2023-31290 | Trust Wallet browser extension 0.0.172–0.0.182 | WASM MT19937 seeded from 32-bit value → account keys derivable from address alone | CWE-338 / CWE-337 |

Steering outcome in this SDK: the vendored `crypto/go-bip39` uses `crypto/rand` (`NewEntropy`, bip39.go:102-108) and `crypto/go-bip32` uses `crypto/rand` for its salt (bip32.go:332) — **the Milk Sad class is NOT present**. Enumeration was steered to adjacent gaps instead: per-chain verify/sign binding and malformed-input handling, which produced candidate C1 (Tron verify trio) — matched against this map: **no ID matches C1**; Gate D verdict for C1 is nevertheless **UNRESOLVED**, because the GitHub Advisory source for the repo itself could not be pulled (rate limit), and per pipeline law an unresolved source cannot support a NON-DUPLICATE verdict.
