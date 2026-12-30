# Execution owed — Bitwarden (bitwarden) — for Leo's January Kali run — VDP (no bounty; calibrate effort accordingly)

## B-E1 — Server sibling-authz enumeration (feeds B-C6c)
- Target repo: `bitwarden/server` — pin HEAD at clone time and record it; also record the latest release tag tested against.
- Run (static-first, at the clone): enumerate controllers/endpoints and diff guard coverage between paired paths — single vs bulk (users, collections, ciphers), create vs import, admin vs non-admin variants, EF vs non-EF repository implementations (the 119414 lesson: check both backends). Check every endpoint against the B-C7 cluster list in gate-records.md **before** treating anything as new.
- Output that settles it: endpoint/guard matrix filed beside this record; any endpoint with a demonstrably missing guard becomes a named candidate for B-E3, everything else is killed on evidence.

## B-E2 — Current Icons service code check (feeds B-C6b)
- Target: `bitwarden/server`, `src/Icons/Services/IconFetchingService.cs` at the same pinned commit as B-E1 (the Shielder/Cure53 quotes are v1.35.1 / 2023 code — do not adjudicate current behaviour from them).
- Check, line-recorded: (1) are HTTP redirect targets re-validated against private ranges after the resolve-once rewrite? (2) are IP-literal, decimal/octal/hex, and 0.0.0.0 / 169.254 hosts rejected in the domain parameter? (3) are favicon URLs extracted from fetched pages fetched through the same validated path, or a second unvalidated fetch?
- Output that settles it: a pass/fail line per check with file/line citations. All-pass = B-C6b killed on evidence; any fail = candidate for B-E3.

## B-E3 — Self-hosted run (settles any candidate B-E1/B-E2 produce)
- Target: `bitwarden/self-host` / server at the pinned commit, loopback-only local instance (self-host QA/dev images are out of scope as *targets* per programme text — this is a local harness, nothing external is tested).
- Build/run: two test organisations / users at different privilege levels; replay the specific endpoint or icon-fetch chain the candidate names, with a benign control request alongside.
- Output that settles it: request/response pair showing the boundary crossed (candidate confirmed → VDP draft for Leo's gate) or enforced (candidate killed on evidence).
suppression_allowed=false
