# Known-vulnerability map — Chia Network (standing prerequisite, Directus playbook)

Corpus pull date: **2026-12-30**. Rule: any candidate matching an entry here is a Gate D DUPLICATE kill (ID logged in its gate record). Map also steers enumeration to adjacent unpatched variants / inter-advisory gaps.

## Corpus-pull record (sources queried, counts)
| Source | Query | Hits |
|---|---|---|
| OSV (api.osv.dev) | PyPI `chia-blockchain` | 2 records (1 unique vuln: GHSA-pvjg-jwp3-mrj5 = PYSEC-2022-43072) |
| OSV | GIT ecosystem, 5 repo URLs | 0 |
| OSV | crates.io: chia, chia_rs, clvmr, chia-bls, chia-protocol, chia-consensus, chia-puzzles, chiavdf, chiapos, chia-sdk-driver | 0 each |
| OSV | npm `chia-blockchain-gui` | 0 |
| NVD API 2.0 | keywordSearch "chia blockchain" | 4 CVEs total |
| GitHub repo Security Advisories API | 5 repos | BLOCKED — unauthenticated API rate limit exceeded on all 5 (recorded, not retried via another route) |
| chia-blockchain CHANGELOG.md (local clone) | grep security/CVE | CVE-2022-36447 fix note, CVE-2022-0778 (OpenSSL dep), CVE-2020-28477 (GUI dep), aiohttp GHSA-v6wp-4m6f-gcjg (dep) |
| Web search | "Chia Network CVE GHSA advisory" | corroborated CVE-2022-36447 + CVE-2026-3193 (GHSA-4g2q-86h2-35w4) |

Raw pulls saved in `corpus/` (osv-pypi-chia-blockchain.json, osv-CVE-2022-36447.json, nvd-chia.json).

## Map
| ID | Component | Affected | Fixed / status | Class | Steering note |
|---|---|---|---|---|---|
| CVE-2022-36447 = GHSA-pvjg-jwp3-mrj5 = PYSEC-2022-43072 | chia-blockchain, CAT1 standard (CLVM puzzle) | CAT1 1.0.0; OSV PyPI range last_affected 2.4.4rc3 (metadata artefact — vuln is in the CAT1 standard, not the client version) | Mitigated by CAT2 standard; CHANGELOG in clone records "Fixed [CVE-2022-36447]" | Token inflation (CWE-837-ish / improper limitation), CVSS 7.5 | Any CAT1-inflation candidate = DUPLICATE. Adjacent: CAT2/other primitive mint-melt logic is the live surface. |
| CVE-2026-3192 (VulDB 347748; CNA vuldb) | chia-blockchain 2.1.0, RPC credential handler, `rpc_server_base.py:_authenticate` (file since refactored to chia/rpc + chia/server) | 2.1.0 (per NVD) | No patch recorded; **vendor rejected a bug-bounty report of this class: "This is by design. The user is responsible for host security"** | Improper authentication CWE-287/CWE-306 | RPC-auth-bypass candidates = DUPLICATE + vendor by-design. Current HEAD: mTLS CERT_REQUIRED (chia/server/server.py:70,99), RPC binds `self_hostname` = localhost by default. |
| CVE-2026-3193 = GHSA-4g2q-86h2-35w4 (VulDB 347749) | chia-blockchain 2.1.0, RPC `/send_transaction` | 2.1.0 | No patch recorded; same vendor by-design rejection | CSRF CWE-352 (+CWE-862) | Same kill rule as 3192. Note: RPC is HTTPS+mTLS, not a browser-reachable plain-HTTP surface — CSRF framing is weak on its face. |
| CVE-2026-3194 (VulDB 347750) | chia-blockchain 2.1.0, RPC send_transaction/get_private_key, master passphrase handler | 2.1.0, local attack only per NVD | No patch recorded; same vendor by-design rejection | Missing authentication CWE-306/CWE-287 | Same kill rule. Local-only + mTLS in current code. |
| CVE-2022-0778 | dependency (OpenSSL) in Windows installer | <1.3.2-era | Fixed 1.3.2 (CHANGELOG) | Dependency | Not a Chia-code candidate class. |
| CVE-2020-28477 | dependency (GUI) | old GUI | Addressed (CHANGELOG) | Dependency | Not a Chia-code candidate class. |
| GHSA-v6wp-4m6f-gcjg | dependency (aiohttp 3.7.4 bump) | old | Fixed by bump | Dependency | Not a Chia-code candidate class. |

## Negative space (steering)
- chia_rs, clvm_rs, chiapos, chiavdf: **zero** CVE/GHSA/OSV/RustSec records found. Enumeration weight therefore went to Rust/C++ parsing & verifier code, with the caveat that absence of advisories ≠ absence of bugs — but also no prior-art anchor for Gate D in those repos.
- HackerOne disclosed reports for chia_network: 0 (dataset `disclosed_reports: 0`; programme states Informative reports are not disclosed) — Gate D on H1 disclosed alone is weak; NVD/OSV/CHANGELOG carried the weight this cycle.
