# Known-vulnerability map — Bitwarden (handle: bitwarden) — REFRESHED 2026-12-30 (analysis completion, group 1)

**VDP programme: offers_bounties=false, all assets eligible_for_bounty=false. Any survivor would be a VDP draft for Leo only — no paid-finding value.**
Sources queried 2026-12-30 (this pass): browser search over NVD/CVE aggregators (stack.watch, StraitOfVuln, CVEPOOL, CVE Census, OpenCVE export, Release Alert), Cure53 2023 Network Security Assessment (bitwarden.com), Shielder advisory for CVE-2020-15879, Vulners mirror of H1:925527. Base map: `cycles/asset-coverage/reentry-code-1/bitwarden/known-vuln-map.md`. Base entries (CVE-2026-43639, -60104, -57522, -2023-27706, -2023-38840, -2023-27974, CVE-2020-15879, IOActive BITSR24, ETH Zurich crypto report) all stand.

## Refresh additions — the base map materially undercounted Bitwarden Server 2026 CVEs
| ID | Component | Class |
|---|---|---|
| CVE-2026-43638 (<2026.4.1) | Server | Missing authz: any authenticated user writes ciphers into an arbitrary org via POST /ciphers/import-organization with an empty collections array (permission check skipped) |
| CVE-2026-43640 (<2026.4.1) | Server | SCIM API key retrieval/rotation without master-password re-auth (CWE-303) |
| CVE-2026-57520 (<2026.5.0) | Server | Priv-esc: bulk user-remove endpoint lacks the single-remove role-hierarchy guard → Custom/ManageUsers user removes Admins |
| CVE-2026-57521 (<2026.5.0) | Server | Broken access control: PreviewInvoiceController takes arbitrary organizationId, no membership check → arbitrary org billing data |
| CVE-2026-71959 (<2026.7.2) | Server | Audit log injection via POST /collect |
| CVE-2026-119414 (<2026.10.1, EF backends) | Server | Authz bypass: POST /api/ciphers/create with nulled UserId treated as administrative → add ciphers to collections the caller cannot edit |
| CVE-2026-101878 (2025.6.0 line) | Server | Auth bypass via SSO identifier truncation |
| CVE-2026-144661 (<2026.2.0) | Browser extension (clients) | FIDO2 `isValidRpId()` origin validation: sibling subdomain ending accepted without dot boundary (libs/common fido2 domain-utils.ts) |

## Icon-SSRF lineage (for B-C6)
- CVE-2020-15879 (Server 1.35.1): icon fetch SSRF — incomplete private-range checks (0.0.0.0, 169.254.0.0/16, fc/fd/fe/ff IPv6, :: not covered by PR #812's check). H1:925527 is the underlying disclosed report.
- Cure53 2023 (BWN-07-001): even after range checks, **DNS-rebinding TOCTOU** in `src/Icons/Services/IconFetchingService.cs` — resolve-check-then-fetch-by-name. Vendor resolution recorded in the report: service rewritten to resolve once, validate, and fetch by resolved IP. **Status in that report: fixed post-assessment.**
- Vaultwarden icon CVEs (CVE-2026-47160 decimal/hex/octal IP bypass; CVE-2026-116678 second-stage favicon URL not re-checked) are **Vaultwarden, not Bitwarden** — wrong product, never Gate-D-matched here (they are, however, the pattern checklist for the owed current-code check, B-E2).

Gate D status: the sibling-authz **pattern family** in Bitwarden Server is now heavily anchored (see gate-records B-C7). Endpoints/classes **not** in any list above remain UNRESOLVED pending code enumeration; bitwarden/server publishes no GitHub advisories, so GHSA absence proves nothing.
suppression_allowed=false
