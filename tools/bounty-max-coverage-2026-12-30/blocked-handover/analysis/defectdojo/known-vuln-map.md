# Known-vuln map — defectdojo — 2026-12-30 (blocked-set analysis completion, group 2)

Repo in scope: DefectDojo/django-DefectDojo — pinned HEAD (GitHub API, 2026-12-30): `49676ee666f1a0053df6ef4d72f0f90dad8bf50a`.
Bounty status: VDP/no bounty table on code asset (eligible_for_bounty=false).
Sources: banked P1 OSV pull in cycles/asset-coverage/candidates-code/defectdojo/ (+ cycles/defectdojo/ for defectdojo), fresh OSV query 2026-12-30, disclosed corpus at hackerone-disclosed-corpus-2026-12-30/.
OSV: Banked prior pulls: OSV {} (empty), GHSA repo-scoped API rate-limited (recorded pack-wide, UNRESOLVED), NVD query returned 4 results incl. CVE-2023-48171. Fresh OSV PyPI 'defectdojo' query 2026-12-30: {} (no vulns returned for that package name/query).
Disclosed corpus: 0 feed rows in disclosed corpus (coverage.csv: no-feed-rows; absence is NOT zero attention).
UNRESOLVED: GitHub Advisory repo-scoped API — rate-limited pack-wide in prior lanes; no NON-DUPLICATE verdict in this pack rests on it.

| ID | Component/class | Notes |
|---|---|---|
| CVE-2023-48171 | OWASP DefectDojo < 1.5.3.1, user-permissions component | Privilege escalation, CVSS 8.8 (NVD pull in cycles/defectdojo/nvd-dd.json). Historical version only; current HEAD is far past it — it is a duplicate reference, not a current-code claim. |
| (class) Authz / permission checks in dojo/ API + UI | Adjacent-variant steering | Same class as CVE-2023-48171 in sibling permission paths is the map-steered lead DD-C2. |
| (class) Finding-import parsers (dojo/) | Parser/deserialisation steering | DefectDojo's core function is ingesting untrusted scanner output; parser leads are DD-C3. No specific CVE anchor banked. |

The disclosed corpus is a lower bound: programmes disclose selectively, so absence of a match is not proof of non-duplication.
suppression_allowed=false
