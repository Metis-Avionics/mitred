# Known-vuln map — discourse — 2026-12-30 (blocked-set analysis completion, group 2)

Repo in scope: discourse/discourse — pinned HEAD (GitHub API, 2026-12-30): `ccc95e30402a68c62a5116201c82c96de003789b`.
Bounty status: Pays bounty.
Sources: banked P1 OSV pull in cycles/asset-coverage/candidates-code/discourse/ (+ cycles/discourse/ for defectdojo), fresh OSV query 2026-12-30, disclosed corpus at hackerone-disclosed-corpus-2026-12-30/.
OSV: Banked OSV query: 0 IDs; fresh RubyGems 'discourse' query: {} — Discourse is not distributed as that gem; its advisory corpus is GitHub Security Advisories for discourse/discourse + the disclosed set below. GHSA repo-scoped API UNRESOLVED (rate-limited pack-wide).
Disclosed corpus: 22 feed rows (coverage.csv: 22; candidates.json said 23 disclosed — 1-row snapshot difference, recorded, not merged).
UNRESOLVED: GitHub Advisory repo-scoped API — rate-limited pack-wide in prior lanes; no NON-DUPLICATE verdict in this pack rests on it.

Disclosed duplicate reference set (22): #3738834 arbitrary /tmp read via convert_heif! decoder confusion (explicitly a regression of fix 4bf3bf6786 — incomplete-fix signal); #3689633 hidden/restricted tags mutated via synonym ID paths without per-tag authz (IDOR); #312647 private topics via quoting; #242765 invite-based account takeover; #228377 SSRF in upload-from-URL; #228399 full user list incl. email to any authenticated user; #214022 admin command injection via username in ExportCsvFile; #213558 arbitrary local-file read via backup-restore symlinks; XSS cluster #394016/#333507/#197902/#197443/#197914/#191909/#192223/#191890; DoS #3400140 (drafts), #3058919 (large markdown).

The disclosed corpus is a lower bound: programmes disclose selectively, so absence of a match is not proof of non-duplication.
suppression_allowed=false
