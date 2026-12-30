# GoCD — P1 Known-Vulnerability Map (pull 2026-12-30)
Target: github.com/gocd/gocd (sole asset is the downloadable product; VDP, offers_bounties=false, eligible_for_bounty=false).
| Source | Query | Result |
|---|---|---|
| GitHub Advisory API | repos/gocd/gocd/security-advisories?state=published | 200 — **32 published GHSAs** |
| OSV API | Maven org.gocd:gocd-server | 0 (OSV does not carry the repo advisories; GHSA is the authoritative source here) |
| Local disclosed corpus (silver) | gocd | 17 hits (reentries.json count: 14) — duplicate-rich |
Map highlights (full list in the API pull, 2026-12-30): a 2026 cluster fixed in 26.1.0 — CVE-2026-68919 stored XSS via package material comments (GHSA-pp5x-wgv2-g37p); CVE-2026-55870 credential exposure via material URLs; authorization-bypass cluster CVE-2026-55632 / -55625 / -55060 / -52743 / -52744 / -52742 / -52740 (pipeline structure, material connection test, support process list, job status, fetch-artifact autosuggestion, historical config, pipeline template APIs); CVE-2026-52741 stored XSS tracking-tool links. 2024 cluster fixed 24.5.0: CVE-2024-56324 XXE via pipeline XML snippet editing (GHSA-3w9f-fgr5-5g78), CVE-2024-56322 XXE via unused XML config-repo functionality (GHSA-8xwx-hf68-8xq7), CVE-2024-56321 admin backup-config abuse (GHSA-7jr3-gh3w-vjxq).
Steering: enumeration targeted the adjacent surfaces of the two richest clusters — XML parsing (XXE class, post-24.5.0 fixes) and unsafe deserialization — in current HEAD 6328e7ab7d76b955285fcc4038ec34f65d7a4795.
