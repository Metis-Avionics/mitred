# Verification (static, analysis-side) — Bitwarden (bitwarden) — 2026-12-30

Status: **EXECUTION-BLOCKED — analysis completed to the static limit. No clone, build, test or execution; no workaround; no live testing. VDP programme.**

## B-C6 source traces

### (a) Icon SSRF sub-lane — the historical bypasses are all accounted for
Traced from primary/near-primary sources this pass:
- Shielder's CVE-2020-15879 write-up quotes the vulnerable 1.35.1 code path: `IconsController.Get(hostname)` → `IconFetchingService.GetIconAsync(domain)`, PR #812's `IsInternal` check missing 0.0.0.0 / 169.254.0.0/16 / several IPv6 ranges. That is the published CVE — duplicate.
- Cure53's 2023 assessment (vendor-published PDF) quotes the later code: resolve via `Dns.GetHostEntry`, `IsInternal` check, then fetch **by the original URI** — the DNS-rebinding TOCTOU — and records the vendor fix: resolve once, validate, fetch by resolved IP.
- What remains genuinely unknown: the **current** `IconFetchingService` — whether (i) redirect targets are re-validated after the resolve-once rewrite, (ii) IP-literal / encoded-IP hosts in the domain parameter are rejected (the Vaultwarden 47160 pattern, as a checklist only), (iii) favicon URLs discovered in fetched HTML are fetched with the same validation (the Vaultwarden 116678 pattern, checklist only). The current file was not read in this pass — no verbatim raw-file URL for it was returned by search, and the GitHub blob URLs in the Shielder write-up point at the **v1.35.1** tag, not current code. Honest limit, recorded.

### (b) Sibling-authz sub-lane — pattern is real, and now mostly published
The refreshed map shows the exact pattern B-C6 hypothesised — *guard present on the single-object path, missing on a sibling/bulk/alternate path* — recurring across Bitwarden Server: bulk-remove vs single-remove (57520), import-organization empty-collections skip (43638), PreviewInvoice arbitrary orgId (57521), ciphers/create nulled-UserId on EF backends (119414). Each named instance is a published CVE (Gate D). The pattern's recurrence **raises** the prior that an unpublished sibling instance exists, and simultaneously means any January enumeration must check the published list first, endpoint by endpoint. Which specific endpoints remain unexamined cannot be settled without the code — that is the execution-pending remainder, not a finding.

### (c) FIDO2 RP-ID (clients) — noted, not a candidate
CVE-2026-144661 documents the dot-boundary flaw in `isValidRpId()` and its fix (<2026.2.0). A sibling domain-validation candidate in clients would be a Gate D duplicate unless it is a **different** function; no second function was identified statically. Recorded in the map only.
suppression_allowed=false
