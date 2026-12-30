# Known-vuln map — valve — 2026-12-30 (blocked-set analysis completion, group 2)

Repo in scope: ValveSoftware/source-sdk-2013 (clone on record; programme scope asset is the valvesoftware org, 21 in-scope assets) — pinned HEAD (GitHub API, 2026-12-30): `93cc9fd08e7fcf31c91429bedf205f4d369eadea`.
Bounty status: Pays bounty.
Sources: banked P1 OSV pull in cycles/asset-coverage/candidates-code/valve/ (+ cycles/valve/ for defectdojo), fresh OSV query 2026-12-30, disclosed corpus at hackerone-disclosed-corpus-2026-12-30/.
OSV: Banked OSV query: 0 IDs — expected: Source SDK is not an OSV-ecosystem package; the CVE/disclosed corpus, not OSV, is the load-bearing map here.
Disclosed corpus: 82 feed rows.
UNRESOLVED: GitHub Advisory repo-scoped API — rate-limited pack-wide in prior lanes; no NON-DUPLICATE verdict in this pack rests on it.

Disclosed-corpus duplicate reference set (82 reports), code-relevant cluster: Classic Buffer Overflow #1180252 (Steam SILK voice decoder), #733267 (Portal 2 voice packets), #463286 (CS:GO closed captions), #484745 (GoldSrc DELTA_ParseDelta); OOB read / RCE #584603 (unsanitised entity ID, EntityMsg), #876719 (ClassInfo signedness), #1070835 (CSVCMsg_SplitScreen); Stack Overflow #550625 (texture file name), #675710 (WAD list in BSP). The majority of the 82 are Steam web/live-service reports (partner.steamgames.com command/SQL injection, SSRF, access control) — those are NOT source-sdk-2013 code and are out of this code lane.

The disclosed corpus is a lower bound: programmes disclose selectively, so absence of a match is not proof of non-duplication.
suppression_allowed=false
