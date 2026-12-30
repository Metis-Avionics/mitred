# Known-vuln map — nodejs — 2026-12-30 (blocked-set analysis completion, group 2)

Repo in scope: nodejs/node — pinned HEAD (GitHub API, 2026-12-30): `f7dbea40715e2f1ef30827af360d32c48adc0031`.
Bounty status: Pays bounty.
Sources: banked P1 OSV pull in cycles/asset-coverage/candidates-code/nodejs/ (+ cycles/nodejs/ for defectdojo), fresh OSV query 2026-12-30, disclosed corpus at hackerone-disclosed-corpus-2026-12-30/.
OSV: Banked + fresh OSV npm 'node' query 2026-12-30: 1 ID — GHSA-x786-6gw9-p85p / CVE-2026-143945. A single-ecosystem query result only; Node's real advisory corpus is the nodejs.org vulnerability DB + the disclosed set below.
Disclosed corpus: 160 feed rows.
UNRESOLVED: GitHub Advisory repo-scoped API — rate-limited pack-wide in prior lanes; no NON-DUPLICATE verdict in this pack rests on it.

| ID / report | Class | Notes |
|---|---|---|
| GHSA-x786-6gw9-p85p / CVE-2026-143945 | V8 JSON parser use-after-free, Node 26.x | Deeply nested malformed JSON, JsonParser::ParseJsonValue() early-return paths. |
| Disclosed #3812439 | TLS session reuse skips hostname verification | Explicitly 'incomplete fix of CVE-2026-48934' — the pack's clearest adjacent-variant signal. |
| Disclosed Permission-Model cluster | #3996423 wildcard radix over-grant, #3838675 fs.realpathSync bypass, #3761342 radix prefix-boundary over-grant, #3815767 process.report write bypass | Same subsystem, repeated variants. |
| Disclosed TLS cluster | #3908163, #3962304, #4038287, #4006744, #3816840 | Hostname/identity verification bypass variants. |
| Disclosed HTTP/2 + parser cluster | #4110110, #3833629, #3846922, #3564941, #3723248 | UAF / memory exhaustion / request smuggling. |

The disclosed corpus is a lower bound: programmes disclose selectively, so absence of a match is not proof of non-duplication.
suppression_allowed=false
