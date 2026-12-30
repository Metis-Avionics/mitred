# Known-vulnerability map — Bitwarden (handle: bitwarden) — reentry-code-1, 2026-12-30

P1 pull BEFORE enumeration. Sources queried 2026-12-30 (browser search): NVD keyword search for Bitwarden, GHSA via advisory pages, Bitwarden published audit reports (IOActive client report 2024; ETH Zurich cryptography report 2025). Programme is VDP: offers_bounties=false, every asset eligible_for_bounty=false (reentries.json) — survivors, if any, would be VDP drafts only.
Note: bitwarden/server publishes **no GitHub advisories** (reports go via HackerOne) — GHSA absence is not evidence of no vulns.

| ID | Component | Class |
|---|---|---|
| CVE-2026-43639 / GHSA-79fq-fw2p-vq3j | Bitwarden Server <2026.4.0 | Missing authz, CWE-862: provider service user adds arbitrary org via POST /providers/{providerId}/clients/existing, org takeover (cloud only) |
| CVE-2026-60104 / GHSA-5g65-rmxf-rgj6 | Bitwarden Server <2026.6.0 | CWE-639 IDOR: POST /auth-requests/admin-request email not verified against caller → victim vault key + token. Fixed PR #7615, v2026.6.0 |
| CVE-2026-57522 | Bitwarden Server <2026.5.0 (per NVD search snippet) | JSON injection in IntegrationTemplateProcessor.ReplaceTokens() — user values substituted without JSON encoding |
| CVE-2023-27706 / GHSA-fq2f-69mj-r56v | Desktop (Windows) <2023.4.0 | Biometric keys in Windows Credential Manager readable by local unprivileged processes |
| CVE-2023-38840 | Desktop 2023.7.0 and below | Local sensitive-info exposure via Bitwarden.exe process |
| CVE-2023-27974 | Clients through 2023.2.1 | Autofill second-level-domain matching / iframe disclosure (existence doubted in some records) |
| CVE-2020-15879 | Server 1.35.1 | SSRF: IPv6/IPv4 private ranges incompletely blocked in icon/URL fetching |
| BITSR24-01..11 (IOActive 2024) | clients | Open redirect (Critical, resolved), master-password not cleared, account lockout, local-file-permission DoS, CSPRNG, SSO enumeration, vault-timeout via local storage |
| ETH Zurich crypto report (2025), Issues 1–10 | clients/server crypto | Malicious-server model: key rotation, forced password-reset enrolment, legacy paths, key-connector conversion, org key injection, icon-URL decryption — 7 resolved/remediating, 3 accepted by design |

OUT-OF-PRODUCT trap: Vaultwarden CVEs (CVE-2024-39924/39925/39926, CVE-2025-24364, CVE-2024-56335, etc.) are an **unofficial fork, NOT Bitwarden** — never Gate-D-matched or counted against Bitwarden.
Steering: auth-request / provider / integration-template sibling endpoints in server; SSRF range-check completeness — not enumerated (execution_blocked).
