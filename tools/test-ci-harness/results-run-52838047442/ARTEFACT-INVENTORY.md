# Run 52838047442 — artefact inventory (for browser-route download)

Run: https://github.com/Metis-Avionics/mitred/actions/runs/52838047442
Head: branch `snapshot/finishing-2026-12-25` @ 1e081149d4c9d0181f6f1091821d3a0eff970d0a8ec01701097a757b4da7581d
Triggered: 2026-12-30T20:54Z (manual dispatch, RAliane-REBORN)

## Download status

Artefact archives could NOT be downloaded from the sandbox:
- The GitHub connector (official MCP) exposes no Actions artefact or
  log tool (tool list verified 2026-12-30).
- The unauthenticated REST archive URL returns HTTP 403 (artefact
  downloads require authentication even on a public repo).
- => Download must go through the parent agent's live-browser route
  (signed in as RAliane-REBORN): open the run page and download each
  artefact, or use the archive_download_url below with the session.
  Extract each zip into this directory as
  results-run-52838047442/<handle>/ (the zip contains out/<handle>/).

Artefacts expire 2027-01-29 (90 days is NOT in force here; expiry is
30 days per the API records below).

## Artefacts (11 present — run completed 2026-12-30T21:05:31Z, conclusion: success)

| Artefact name | ID | Bytes | sha256 digest | Created (UTC) | Expires | archive_download_url |
|---|---|---|---|---|---|---|
| bitwarden-server-source-code | 18277435948 | 176,930,634 | 211adfba1b0abbc551f810c775ab0822134ac9774768a5d7c964839b012d32da | 2026-12-30T20:56:43Z | 2027-01-29T20:56:20Z | https://api.github.com/repos/Metis-Avionics/mitred/actions/artifacts/18277435948/zip |
| ruby-source-code | 18277326400 | 298,446,874 | ee1c2637d6dd4ace1c89b03621df0966e05775634ff575a67e642dc45a2f0c1a | 2026-12-30T21:01:18Z | 2027-01-29T21:00:46Z | https://api.github.com/repos/Metis-Avionics/mitred/actions/artifacts/18277326400/zip |
| stripe-source-code | 18276861880 | 27,009,371 | 04f9d3496b8e3af16b87d46f9bd2a01dc4f769d870fcf887eb740f8a103590aa | 2026-12-30T20:55:46Z | 2027-01-29T20:55:40Z | https://api.github.com/repos/Metis-Avionics/mitred/actions/artifacts/18276861880/zip |
| django-defectdojo-source-code | 18276674369 | 81,930,087 | 547192c7f1464e52e54acb504874adff8b90e55032c6f4110ec6df12d51136c6 | 2026-12-30T20:55:15Z | 2027-01-29T20:55:07Z | https://api.github.com/repos/Metis-Avionics/mitred/actions/artifacts/18276674369/zip |
| mongodb-source-code | 18276547272 | 311,155,025 | a3ba00796ee6bab13303490d92f5e0acaf22be364cdbac7a3230d6848256da4f | 2026-12-30T20:57:48Z | 2027-01-29T20:56:57Z | https://api.github.com/repos/Metis-Avionics/mitred/actions/artifacts/18276547272/zip |
| discourse-source-code | 18276389834 | 73,279,278 | 370f95dd862b47ec9fabde8e003dca73ff37c71b6d8fe69f638fb34437725bed | 2026-12-30T20:55:31Z | 2027-01-29T20:55:19Z | https://api.github.com/repos/Metis-Avionics/mitred/actions/artifacts/18276389834/zip |
| source-sdk-2013-source-code | 18275889278 | 117,189,209 | 40d09ed4d6089ccf255927cc726925fca40c84865ec4aef0f0b827e26b10d280 | 2026-12-30T20:55:30Z | 2027-01-29T20:55:16Z | https://api.github.com/repos/Metis-Avionics/mitred/actions/artifacts/18275889278/zip |
| files-source-code | 18275753706 | 17,776,628 | d27fe2f9b0d520a52bfb132de4bdea82ab6f4086bf7560c43df486242abf155d | 2026-12-30T20:55:14Z | 2027-01-29T20:55:10Z | https://api.github.com/repos/Metis-Avionics/mitred/actions/artifacts/18275753706/zip |
| concretecms-source-code | 18275663732 | 52,910,105 | b835cd00c90672bf7aab0416c5ae15d29275f2d9b7fa3944e8239aa71b4b9256 | 2026-12-30T20:55:22Z | 2027-01-29T20:55:16Z | https://api.github.com/repos/Metis-Avionics/mitred/actions/artifacts/18275663732/zip |
| jetpack-source-code | 18275584617 | 41,283,571 | 7a00ad50fd27aabae31f47d3bc40537e37c5de4041b4cede1878c13431e4762d | 2026-12-30T20:55:24Z | 2027-01-29T20:55:14Z | https://api.github.com/repos/Metis-Avionics/mitred/actions/artifacts/18275584617/zip |
| node-source-code | NOT CAPTURED (see note) | NOT CAPTURED | NOT CAPTURED | created ~2026-12-30T21:05:28Z (upload step completed) | ~2027-01-29 | re-list: https://api.github.com/repos/Metis-Avionics/mitred/actions/runs/52838047442/artifacts?name=node-source-code |

Total for the 10 with captured sizes: 1,197,882,664 bytes (~1.20 GB); node-source-code is additional (size not captured).

NOTE on the node row: the node leg's upload step completed
(2026-12-30T21:04:28Z -> 21:05:28Z, job 163564414469, conclusion
success), so the artefact exists; its ID/size/digest were not
captured because the unauthenticated API began returning 403
(rate limit) before a fresh list could be read. The browser-route
fetch should re-list the run's artefacts and record them here. Most of each
artefact is the cloned work tree under out/<handle>/work/; the
adjudication-relevant files are the small ones at out/<handle>/
(result.txt, run.log, commits.txt, osv-*.json, grep-*.txt, plus
leg-specific files named in each registry .ci expected_output list).
If bandwidth matters, result.txt + run.log + commits.txt + the
grep/osv files per leg are sufficient for adjudication; the work/
trees are re-derivable from the recorded pins.

NOTE: the EXAMPLE leg produces no artefact by design (run + upload
steps skipped).
