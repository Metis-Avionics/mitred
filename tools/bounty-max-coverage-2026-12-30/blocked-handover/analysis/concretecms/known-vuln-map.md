# Known-vuln map — concretecms — 2026-12-30 (blocked-set analysis completion, group 2)

Repo in scope: concretecms/concretecms (scope asset URL names the legacy concrete5/concrete5, which is this repo's former name) — pinned HEAD (GitHub API, 2026-12-30): `27150636784869995251b763c2371679a57891cb`.
Bounty status: VDP/no bounty on code asset (eligible_for_bounty=false) — a survivor validates methodology, not pay.
Sources: banked P1 OSV pull in cycles/asset-coverage/candidates-code/concretecms/ (+ cycles/concretecms/ for defectdojo), fresh OSV query 2026-12-30, disclosed corpus at hackerone-disclosed-corpus-2026-12-30/.
OSV: Banked OSV Packagist pull: 121 IDs (full list in candidates-code/concretecms/corpus/osv-query.json). Fresh Packagist 'concretecms/concretecms' query returned {} — package-name mismatch with the banked 'concrete5/concrete5' pull; the banked 121 stand as the map, the fresh 0 is a query artefact, NOT 'no vulns'.
Disclosed corpus: 87 feed rows.
UNRESOLVED: GitHub Advisory repo-scoped API — rate-limited pack-wide in prior lanes; no NON-DUPLICATE verdict in this pack rests on it.

121 GHSA/CVE IDs banked. Load-bearing clusters: PHP object injection via unserialize() — GHSA-52pr-7vmf-2w7x/CVE-2026-7888, GHSA-g82f-9pw7-773w/CVE-2026-10721, GHSA-gj26-w59c-29mf/CVE-2026-3452 (RCE), GHSA-pv2v-6w2v-97x6/CVE-2026-8135; SSRF — GHSA-284f-f2hw-j2gx/CVE-2021-22958 plus disclosed #1369312 (DNS-rebind bypass), #863221, #1364797; CSRF — a large 2026 GHSA cluster naming individual backend/file/dialog controllers; IDOR/authz — GHSA-2xp7-rpvc-pjwc, GHSA-58c8-vvqw-cm7m, GHSA-chfm-cm6h-q5x7, GHSA-xpgc-7vc2-8725 et al.; Stored XSS — dozens of IDs; plus XXE GHSA-q48r-xg9h-78m8, session fixation GHSA-m53v-5x5x-5m2p, OAuth account-status bypass GHSA-f54h-78c9-c24h. Full 121-ID list is the Gate D reference set in the banked corpus file.

The disclosed corpus is a lower bound: programmes disclose selectively, so absence of a match is not proof of non-duplication.
suppression_allowed=false
