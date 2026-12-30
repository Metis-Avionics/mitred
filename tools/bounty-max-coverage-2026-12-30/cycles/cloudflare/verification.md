# cloudflare — Batch 1 lane D deep verification, 2026-12-30
Prior state: 12,291 files / 638 stored leads from candidates-code — all in the single cloned repo **vinext** (Cloudflare's Next.js-on-Workers runtime). Raw class counts are very large (fs-path 6,034; ssrf 3,928; symlink 3,835) because the pattern scanner fires on framework idioms.
Method note: same execution-risk constraint — code-trace from stored leads + plain reads only; nothing executed/git-processed in the clone. Execution-based verification execution_blocked.

## P1 refresh
Prior corpus: OSV workerd pull contains GHSA-8vx6-69vg-c46f (workerd FormData buffer under-read, fixed v1.20230419.0) among its entries — **workerd is not the cloned repo in this lane**, so that map is steering-only here. The stored GHSA pulls for vinext and workerd in cycles/cloudflare/corpus/ are GitHub API rate-limit error bodies, not data: **GitHub Advisory leg UNRESOLVED** for cloudflare. Disclosed corpus gold: cloudflare 44 rows (feed-covered). No NON-DUPLICATE verdict claimed for anything in this lane.

## Deep-verified top leads
1. **deserialisation class (38 raw) — VERIFY KILL (pattern false positives).** Every stored lead in the class is an `.entries()` iteration call (`Object.fromEntries`, `map.entries()`, `for (const [index, x] of xs.entries())`) across vinext server/routing code — the scanner's token match, not a deserialiser. No eval/Function/unserialise sink appears in the stored leads; one lead text explicitly notes "Read the options from the AST — no eval/new Function" (plugins/fonts.ts:814).
2. **archive-extraction class (170 raw; stored sample) — VERIFY KILL at sampled level.** Stored leads in this class are the same `.entries()` noise; no tar/zip extraction sink was present in the stored sample.
3. **ssrf-request-construction class (3,928 raw; stored sample) — VERIFY KILL at sampled level.** Stored non-test leads are: CI/release scripts fetching fixed GitHub API URLs (`.github/scripts/send-email.mjs`), benchmark harnesses fetching operator-supplied profile URLs (`benchmarks/`, `apps/web` benchmark page), and the worker entry's own `handler.fetch(request, env, ctx)` framework dispatch (`apps/web/worker/index.ts:157`) — a server framework's request handling, not an attacker-URL fetch sink. Sampled, not exhaustive: the class's raw count is scanner inflation over `fetch(` occurrences in a web framework's own codebase.

## Funnel (this lane)
Stored leads 638 → deep-traced classes: deserialisation (stored leads in full), archive-extraction (stored sample), ssrf (stored non-test sample) → candidates promoted 2 (CF-B1-1, CF-B1-2) → Verify kills 2 → Gate D kills 0 → Gate C kills 0 → **survivors 0**.
Crossfyre (P2): not run — vinext is a build/server framework; no loopback target run was established in this lane, 0 Crossfyre leads claimed. P4/P5: no survivors; dry run not performed (debt).

## Exactly where the lane stopped
Stopped at stored-lead level for the three traced classes. The remaining classes (authz-check 1,082 raw, sql-construction 82 raw, crypto-signing 109 raw, xss 129 raw, shell-exec 385 raw, secret-handling, fs-path, symlink) were NOT deep-verified; in a Next.js-compatible runtime the genuinely interesting surfaces (RSC payload handling, image/OG routes, middleware authz) need targeted manual review beyond pattern leads, which this lane did not reach. Open debt recorded — this is the weakest-coverage programme of the four, stated plainly.
