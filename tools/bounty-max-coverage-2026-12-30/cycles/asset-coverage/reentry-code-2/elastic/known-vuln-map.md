# Elastic (HackerOne handle: elastic) — P1 Known-Vulnerability Map

Corpus pull: 2026-12-30. Disclosed-report count in local corpus: **14** (coordinator record) — duplicate-rich field.

## Scope basis — NARROW, read carefully
Re-entry evidence: the only code surface in scope is the asset **"Software Supply Chain"** (OTHER, eligible_for_bounty=true): *GitHub Workflows in Elastic's repositories (github.com/elastic, `.github/workflows`) and dependency confusion (with verifiable proof of download by Elastic required)*. **Elastic product code (Elasticsearch/Kibana/Logstash/Beats…) is NOT in this lane's scope.** The large ESA product-CVE corpus below is therefore steering/exclusion context only — product candidates would be out of scope AND Gate D duplicates.

## Corpus-pull record
| Source | Query | Result |
|---|---|---|
| OSV API | Go `github.com/elastic/go-ucfg` | **0 vulns** |
| GitHub Advisory API | elastic/apm-agent-go security-advisories | **200, 0 advisories** (resolved) |
| Web corpus (browser.search 2026-12-30) | Elastic security advisories / CVE trackers | Elastic publishes ESA advisories continuously (ESA-2025-03…ESA-2025-20+ in 2025 alone; e.g. CVE-2025-25015 Kibana prototype pollution CVSS 9.9, CVE-2025-25014, CVE-2025-25009/25017/25018 XSS, CVE-2025-37727/37728, CVE-2025-54988). 17 exploited/high-risk Elastic CVEs per third-party tracker, 3 in CISA KEV. **All are product-code issues — out of this lane's scope** |
| Genre corpus (GH Actions supply chain) | workflow attack classes | Known classes used for steering: `pull_request_target` + checkout of PR head (CWE-829-style trust-boundary), script injection via `${{ github.event.* }}` in `run:`, mutable tag pinning of third-party actions, missing `permissions:` scoping |

## Sampling honesty
The elastic org has hundreds of repos; an org-wide workflow audit was **not** performed. This cycle sampled three repos' `.github/workflows` via sparse shallow clones: elastic/go-ucfg (2 workflow files), elastic/elastic-agent-client (3), elastic/apm-agent-go (11). Findings/non-findings apply to the sample only — recorded as **sampled triage**, never org-wide coverage.

## Clone HEADs (sparse, .github only, /tmp/rc2-clones)
go-ucfg `8245d9b159ad8684ba7dacae2ea3396e4f442d1b` · elastic-agent-client `a38b4c8a05db6ab37b22890a315a7617758eea4b` · apm-agent-go `a92d1d3e3832149d8a7ba5e44ad455fbe100def9`
