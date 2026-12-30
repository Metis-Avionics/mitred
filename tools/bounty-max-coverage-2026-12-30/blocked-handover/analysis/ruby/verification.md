# Verification — ruby — 2026-12-30 (analysis-side only)

Enumeration status inherited: execution_blocked in candidates-code — prior clone is a .git-only tree, enumeration returned 0 files / 0 stored leads. No stored leads existed to verify; the leads below are **map-steered** (built from the known-vuln map + disclosed corpus, per P1 steering to adjacent variants), labelled as such, never presented as enumeration output.
Source route used 2026-12-30: GitHub REST contents API + raw text reads only (no checkout inside the blocked .git-only clones, no execution of third-party code, no live testing). Top-level tree and selected files readable for this repo; GitHub code-search API returned 401 (auth required), so deep cross-file tracing is incomplete and is named as owed where it matters.
Crossfyre (P2): not run — no locally serveable loopback surface can be established without executing the blocked code; 0 Crossfyre leads claimed.

## R-C1 — Any candidate that is one of the disclosed ReDoS / deserialisation / RDoc instances above
Gate D: KILLED — DUPLICATE for the exact disclosed instances (report IDs in known-vuln-map.md). Settled on map evidence.

## R-C2 — Adjacent variant: ReDoS / uncontrolled resource consumption in a stdlib parser not named in the disclosed set
Gate D: no anchor for an unnamed parser — not a non-duplicate verdict. Gate C: NOT REACHED (a slow regex is an engineering observation until a remotely-reachable, attacker-controlled input path is shown). Outcome: EXECUTION-PENDING.

## R-C3 — Adjacent variant: unsafe deserialisation (Marshal/Psych/XMLRPC-style) in a sibling stdlib path
Gate D: #1189419 covers XMLRPC class-limit specifically; a sibling path is not duplicated by it. Gate C: NOT REACHED. Outcome: EXECUTION-PENDING.

suppression_allowed=false
