# C1 — FetchUrlReader redirect SSRF (catalog UrlReader)
- Source→sink story: allowed host redirects to internal URL, reader follows without re-validation.
- Verify (code-traced, HEAD 8c1415048): KILLED at verify. FetchUrlReader.ts now uses redirect:'manual', re-validates EVERY hop against backend.reading.allow predicate, MAX_REDIRECTS=5, codes 301/302/307/308. The fix is present.
- Framework: CWE-918 SSRF; defence: per-hop allowlist re-validation (present).
- Gate D: DUPLICATE / already-fixed — CVE-2026-24048 / GHSA-q2x5-4xjx-c6p9 (fixed backend-defaults 0.12.2/0.13.2/0.14.1). Queries: OSV, GitHub advisories, cve.now.
- Gate C: not reached (dead at verify/Gate D). Matchgorithm feasibility: INFEASIBLE (Gate D fail).
- Engine source: manual pattern lead (crossfyre not run).
