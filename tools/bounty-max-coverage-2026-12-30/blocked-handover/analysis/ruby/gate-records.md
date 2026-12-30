# Gate records — ruby — 2026-12-30

## R-C1 — Any candidate that is one of the disclosed ReDoS / deserialisation / RDoc instances above
Gate D: KILLED — DUPLICATE for the exact disclosed instances (report IDs in known-vuln-map.md). Settled on map evidence.
suppression_allowed=false

## R-C2 — Adjacent variant: ReDoS / uncontrolled resource consumption in a stdlib parser not named in the disclosed set
Gate D: no anchor for an unnamed parser — not a non-duplicate verdict. Gate C: NOT REACHED (a slow regex is an engineering observation until a remotely-reachable, attacker-controlled input path is shown). Outcome: EXECUTION-PENDING.
suppression_allowed=false

## R-C3 — Adjacent variant: unsafe deserialisation (Marshal/Psych/XMLRPC-style) in a sibling stdlib path
Gate D: #1189419 covers XMLRPC class-limit specifically; a sibling path is not duplicated by it. Gate C: NOT REACHED. Outcome: EXECUTION-PENDING.
suppression_allowed=false

The disclosed corpus is a lower bound: programmes disclose selectively, so absence of a match is not proof of non-duplication.
Funnel for ruby: see group2-ledger.jsonl and the completion report. Nothing submitted — human gate held.
