# P1 — Known-vulnerability map: Tools for Humanity / worldcoin Orb repos (2026-12-30)

## Corpus pull record
| Source | Query | Hits | Date |
|---|---|---|---|
| OSV (api.osv.dev/v1/querybatch) | 2,578 unique (name, version) packages extracted from all Cargo.lock files in the 8 clones (7 batches of ≤400) | **161 unique vuln IDs** (113 RUSTSEC + 48 GHSA) across dependency packages — full map in `corpus/osv-vulns.json` (ID → affected lockfile package instances) | 2026-12-30 |
| Web search (programme/vendor) | worldcoin orb CVE/GHSA/advisory | No CVE/GHSA names any of the 8 repos themselves. Trail of Bits Orb audit (2023, v3.1.10): no directly exploitable vuln found; 2 recommendations — signup-flow config hardening (implemented) and ZBar QR library memory-safety (TOB-ORB-10 area; vendor replaced ZBar with a pure-Rust QR reader — visible at HEAD in orb-core `qr_scan`) | 2026-12-30 |
| HackerOne disclosed reports (programme, dataset: 4 disclosed) | bugbounty.wiki rendering | 4 disclosed, all web/app-side (IDOR GraphQL $500, race condition verification bypass $3,000/H1 #2110030, OIDC filtering, underage-lock airplane-mode $300) — none in the Orb code repos | 2026-12-30 |
| GitHub Advisory DB per-repo | Not pulled — unauthenticated REST rate limits on shared egress hit in sibling cycles; OSV already aggregates GHSA for crates.io, so coverage for Rust deps is via OSV. **Recorded corpus gap for non-crates advisories.** | — | 2026-12-30 |

## Map (summary — machine-readable full map: corpus/osv-vulns.json)
- **Repo-direct advisories: ZERO.** No CVE/GHSA/advisory names orb-core, orb-firmware, orb-messages, orb-relay-messages, orb-rustzone, orb-secure-element, orb-software or provekit as the affected product.
- **Dependency-level: 161 unique IDs** over lockfile packages (examples: RUSTSEC-2026-0387 crypto-bigint, GHSA-434x-w66g-qw3r / RUSTSEC-2026-0007 bytes, RUSTSEC-2026-0258 h2, heapless RUSTSEC-2026-0574…0582, aws-lc-sys GHSA-65p9-r9h6-22vj). Per programme policy (verification.md), **upstream-dependency vulnerabilities are OUT OF SCOPE** for this programme — these can never be candidates here; they are Gate D / scope-kill data only.
- **Vendor-known design items (steering):** (a) ZBar replacement — done at HEAD; adjacent-variant check: QR parsing in orb-core is Option-based fail-closed (code-traced, no candidate). (b) Trail of Bits signup-config hardening — implemented upstream. (c) orb-relay-messages legacy hash versions (v0/v1) — vendor-managed compat path with explicit downgrade guards + tests; became candidate TFH-1, killed at Gate C (see gate-records/TFH-1.md).

## Gate D usage
Every candidate in this cycle was matched against this map. TFH-1: no map entry matches (no advisory for the legacy-hash behaviour) → Gate D NON-DUPLICATE on the map, with vendor-intentional-design note. Dependency CVE leads (161 IDs): killed at scope/Gate D by the programme's upstream-dependency exclusion, IDs retained in corpus/osv-vulns.json.
