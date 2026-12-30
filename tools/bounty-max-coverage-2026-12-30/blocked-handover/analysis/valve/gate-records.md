# Gate records — valve — 2026-12-30

## V-C1 — Any candidate identical to a disclosed Source-engine memory-corruption instance above
Gate D: KILLED — DUPLICATE (report IDs in known-vuln-map.md). Settled on map evidence.
suppression_allowed=false

## V-C2 — Adjacent variant: unchecked length/index in a sibling message/file parser in source-sdk-2013 src/
Gate D: no anchor for an unnamed sibling parser. Gate C: NOT REACHED — memory unsafety in a parser is not a confirmed security issue until a crafted input reaches it from a remote/untrusted source and faults. Outcome: EXECUTION-PENDING.
suppression_allowed=false

## V-C3 — Steam web/live-service leads (command injection, SQLi, SSRF on partner/store hosts) re-presented as code candidates
Gate C: KILLED for this lane — not the in-scope SOURCE_CODE asset worked here; they belong to a live-target lane Leo has not authorised in this pack. Settled, not execution-pending.
suppression_allowed=false

The disclosed corpus is a lower bound: programmes disclose selectively, so absence of a match is not proof of non-duplication.
Funnel for valve: see group2-ledger.jsonl and the completion report. Nothing submitted — human gate held.
