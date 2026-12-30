# Gate records — concretecms — 2026-12-30

## CC-C1 — Any candidate matching one of the 121 banked GHSA/CVE IDs (component + version range)
Gate D: KILLED — DUPLICATE with the matching ID logged per candidate. Settled on map evidence; this is the most duplicate-dense programme in group 2.
suppression_allowed=false

## CC-C2 — Adjacent variant: unserialize()/object-injection or SSRF-validation bypass in a controller/block NOT named in the banked IDs or disclosed #1369312/#863221
Gate D: named instances killed above; an unnamed sibling is not duplicated by them — not a non-duplicate verdict. Gate C: NOT REACHED. Outcome: EXECUTION-PENDING.
suppression_allowed=false

## CC-C3 — Adjacent variant: missing CSRF token / IDOR in a backend controller not named in the 2026 GHSA CSRF/IDOR clusters
Gate D: the clusters name controllers individually; unnamed controllers remain open. Gate C: NOT REACHED — minimum-privilege reachability (the Directus gate: admin-only is no boundary crossed) must be proven by execution, not assumed. Outcome: EXECUTION-PENDING.
suppression_allowed=false

The disclosed corpus is a lower bound: programmes disclose selectively, so absence of a match is not proof of non-duplication.
Funnel for concretecms: see group2-ledger.jsonl and the completion report. Nothing submitted — human gate held.
