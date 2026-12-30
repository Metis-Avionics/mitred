# Gate records — Bitwarden (bitwarden) — 2026-12-30 (analysis completion) — VDP, no bounties

## B-C1 — Provider org-add missing authz
Gate D: **KILLED — DUPLICATE** CVE-2026-43639 / GHSA-79fq-fw2p-vq3j. Settled, unchanged.
## B-C2 — Auth-request admin-request email IDOR
Gate D: **KILLED — DUPLICATE** CVE-2026-60104 / GHSA-5g65-rmxf-rgj6 (fixed 2026.6.0). Settled, unchanged.
## B-C3 — IntegrationTemplateProcessor JSON injection
Gate D: **KILLED — DUPLICATE** CVE-2026-57522 (fixed 2026.5.0). Settled, unchanged.
## B-C4 — Desktop biometric key storage / local exposure
Gate D: **KILLED — DUPLICATE** CVE-2023-27706 / GHSA-fq2f-69mj-r56v, CVE-2023-38840. Settled, unchanged.
## B-C5 — Vaultwarden advisories attributed to Bitwarden
Gate C / scope: **KILLED — wrong product** (unofficial fork). Settled, unchanged. (Refresh re-confirms: CVE-2026-47160 and CVE-2026-116678 are Vaultwarden records.)
suppression_allowed=false for B-C1..B-C5 throughout.

## B-C6 — Server SSRF completeness / sibling authz endpoints — SPLIT by this pass
- **B-C6a Icon-SSRF known classes: KILLED at Gate D** — CVE-2020-15879 / H1:925527 (range-check gaps) and Cure53 BWN-07-001 (DNS-rebinding TOCTOU, recorded fixed post-assessment). Settled on evidence.
- **B-C6b Current Icons service residual checks (redirect re-validation, IP-literal/encoded hosts, second-stage favicon URLs): EXECUTION-PENDING.** No advisory matches these in Bitwarden Server; current code unread. Owed: B-E2.
- **B-C6c Sibling-authz endpoints beyond the published list: EXECUTION-PENDING.** The pattern family is confirmed real by B-C7, but no specific unpublished endpoint is claimed. Gate D unresolved per-endpoint until enumeration checks each against the map. Owed: B-E1 (+ B-E3 run).

## B-C7 — NEW (from refreshed map): the published sibling-authz cluster
Any candidate matching any of these is **KILLED at Gate D**: CVE-2026-43638 (import-organization), CVE-2026-43640 (SCIM key re-auth), CVE-2026-57520 (bulk user-remove), CVE-2026-57521 (PreviewInvoice), CVE-2026-71959 (audit log injection), CVE-2026-119414 (ciphers/create EF), CVE-2026-101878 (SSO identifier truncation), CVE-2026-144661 (clients FIDO2 RP-ID). Recorded as one cluster record so January enumeration adjudicates against it mechanically.
suppression_allowed=false

## Funnel — bitwarden
Candidates 7 (6 base + 1 new cluster) → killed at Gate D/C on evidence 6 (B-C1–B-C4 Gate D, B-C5 scope, B-C7 Gate D cluster) + B-C6a killed at Gate D inside B-C6 → **EXECUTION-PENDING 1 candidate in 2 parts (B-C6b Icons residuals, B-C6c unpublished sibling-authz)** → survivors/findings 0. Nothing submitted; VDP in any case.
