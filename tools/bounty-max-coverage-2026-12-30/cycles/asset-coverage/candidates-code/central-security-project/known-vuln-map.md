# central-security-project — P1 known-vulnerability map (continuation, 2026-12-30)

Corpus evidence: prior corpus in cycles/central-security-project (see known-vuln-map.md).
Source folders: cycles/central-security-project/corpus/ and cycles/central-security-project/*.json (prior lanes, reused — not re-pulled where a pull already existed); new OSV pull where none existed is in this folder's corpus/osv-query.json.
Rule applied: any promoted candidate matching a CVE/GHSA/advisory ID in that corpus is a Gate D duplicate kill with the ID logged. No candidate was promoted in this continuation, so no Gate D kill was issued and no NON-DUPLICATE verdict is claimed for any lead.
UNRESOLVED sources: GitHub Advisory repo-scoped API was rate-limited in prior lanes of this pack (HTTP 403 shared-egress, recorded pack-wide); that source is recorded UNRESOLVED here too — it does not support a non-duplicate claim.
