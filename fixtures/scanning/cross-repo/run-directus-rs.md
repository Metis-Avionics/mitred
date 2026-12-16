# run-directus-rs.md — SCAN-ORCHESTRATOR run log (target 2 of 5)

Date: 2026-12-16 · Agent: SCAN-ORCHESTRATOR (cross-repo swarm lane 2).
Targets: the fork harness engine + the Rust engine, both booted per the
metis-program `evidence/dialect-stack-runbook.md` free-slot protocol, on
the parity-harness recipe (`/home/mint/directus/docs/PARITY_HARNESS.md` —
the pinned admin creds of record:
`admin@example.com` / `directusrspass`, `SECRET=super-secret-test-key-0123456789abc`).

## The fork's OWN license/seats behavior — observed honestly

- Boot ran the full ladder WITHOUT a seat gate: `pnpm cli bootstrap`
  completed rc 0 on a fresh DB, `pnpm dev`-equivalent (`npx tsx
  src/start.ts`) answered `/server/ping` → `pong`, admin login returned a
  token, parity-seed ran, reads/writes all green. The REBORN fork
  (>3-seat license behavior named in the task as a possible boot gate)
  did NOT trip any gate in this boot posture: one admin identity, one
  server, dev-mode. **No seat-gate row triggered → recorded as an
  observation, not an absence.**

## Boot (the runbook's executed recipe, postgres wave variant)

- Slots (checked free via `ss -ltn` first, per the shared-slot protocol):
  fork → **:8056** (the runbook's named fork slot), engine → **:8057**
  (the runbook's reserved engine slot). Stopped what we booted (teardown
  rows below). NOTHING touched: the runbook's :5100 pg container
  (`directus_postgres_1`) and :5105 redis belong to the preserved
  dialect-wave stack (sanctioned state); the foreign :5101 mysql
  container (another party's) and :6379 valkey (pentest stack) were left
  untouched.
- Fresh DB: `directus_dev_scan` created on :5100
  (`psql -U postgres -c 'CREATE DATABASE directus_dev_scan;'`) — the
  runbook's own guidance ("create a fresh empty DB on the same server…
  rather than reuse") — so the scans ran against a THROWAWAY fixture DB,
  dropped at teardown (complete removal, evidence kept).
- Fork ladder (runbook §7 env block, verbatim):
  `pnpm cli bootstrap` (secret/admin creds pinned) → exit 0 → dev server
  on :8056 → `/server/ping` pong → login → token (321 chars) →
  `parity-seed.py` → **"OK": authors [1,2,3,4], posts [1,2,3,4,5],
  junction rows** → anon `/server/health` 403 (the documented fork
  quirk, PARITY_HARNESS §3) → anon `/items/blog_posts` 403 / authed 200.
- Engine ladder: built `directus_api` (release, `--locked`) at
  directus-rs @ `e021bd1` via a detached git worktree (no tree touched);
  booted on :8057 with the same DB + SECRET (the cross-boot posture of
  the runbook). Boot proof: `/server/ping` pong; anon
  `/items/blog_posts` 403 (the fork-quirk gating replicated — engine
  parity); **fork token → engine: `/items/blog_posts` 200 AND
  `/items/blog_posts/1` 200 (cross-boot identity verified live)**.
- Engine's OWN `/auth/login` returns **503** (direct POST with the admin
  creds) — the engine's login seam differs from the fork's in this rung
  (recorded verbatim; the cross-boot token is the proven identity path
  per the runbook). Authenticated engine scans therefore ride the
  fork-minted token, exactly the runbook's capture posture.

## Nuclei (public curated set; 2 mitred-authored contract probes excluded)

- Tool: pinned `nuclei 3.11.1`; the committed curated set `templates/nuclei`
  less the two mitred-serve contract probes (`mitred-serve-contract`,
  `mitred-serve-heat-surface` — they assert the mitred-serve health/heat
  shapes and are meaningless against a directus API; DELTA recorded.
  7 public templates ran).
- Fork :8056 (auth header `Authorization: Bearer <token>` on every
  request): rc 0, **0 matches** — clean.
- Engine :8057 (same posture): rc 0, **0 matches** — clean.

## ZAP (passive baseline + active full; pinned image)

- Tool: the pinned ZAP 2.17.0 digest (same as mitred lane), podman 4.9.3
  rootless, `zap-baseline.py` / `zap-full-scan.py`, `-c
  baseline-rules.conf` (the mitred committed rules file — the posture
  file both repos share), `-T 6`, full adds `-m 15`.
- Baseline fork (:8056): FAIL-NEW 0 · WARN-NEW 3 (Storable/Cacheable
  content class ×3 on the spider-guess 404s/302s) · INFO 1 · PASS 64,
  exit 0 (one automation-plan spider warning: `/` answered 404 — the
  fork serves the app at /admin, the API root has no index).
- Baseline engine (:8057): FAIL-NEW 0 · WARN-NEW 1 (`10049` cacheability
  ×2 on `/robots.txt` 404) · INFO 0 · PASS 67, exit 0.
- Full fork (:8056) — TWO runs:
  - public/unauth: **FAIL-NEW 0 · WARN-NEW 4 · INFO 1 · PASS 138** —
    alerts: 40033 NoSQL-MongoDB-time-based ×1 (@ /admin, a 404 guess route),
    40025 Proxy-Disclosure, 90004 CORP-missing (robots.txt), 10037
    “Server Leaks Information via X-Powered-By” (**X-Powered-By: Directus**
    — a real info-disclosure hygiene row), 10021 XCTO-missing, 10049
    non-storable/storable ×5, 10104 UA-fuzzer.
  - token-mounted (the directus-rs ZAP_AUTH_HEADER posture, env
    `ZAP_AUTH_HEADER=Authorization` / `ZAP_AUTH_HEADER_VALUE=Bearer
    <token>` — the envs and the pinned digest as the security.yml of
    record): **FAIL-NEW 0 · WARN-NEW 3 · INFO 1 · PASS 139** — 40033 ×2
    (@ /sitemap.xml 404), 90004, 10037, 10021, 10049, 10104.
  - merged zap tool-ledger of record: 14 observations (8 + 6, public
    first — `raw/directus-rs-findings-zap-fork.json`).
  - EMPIRICAL DISPOSITION of the 40033 pair (recorded, never silenced): the
    only high rows on the fork. Manual re-probe of the same vector class
    POSTed to /admin with the canonical payloads took **0.02–0.04 s vs a
    0.03 s control** — NO delay, on 404 guess-routes, on a host whose load
    was 15–48 during the runs (time-based classes riding load noise). The
    rows stand in the ledger verbatim (the scanner's output), the strict
    gate verdict + this disposition stand in the run log and scan_meta.
- Full engine (:8057) — TWO runs, PASS 143 / FAIL-NEW 0 / WARN-NEW 0
  each (public and token-mounted): only 10049 cacheability info rows
  (×1 per run in the JSON reports; the textual summaries' INFO count
  under-reports vs the report JSON — the report is authoritative).
  merged tool-ledger: 2 observations, both info.
- AUTHENTICATED ZAP: the pinned admin token rides a replacer config
  attempt (`-z "-config replacer…"`); outcome + empirical verification
  recorded in the ledger's scan_meta (if the pinned 2.17 core rejects
  the legacy replacer keys, the row records that verbatim and the
  authenticated coverage rests on nuclei + sqlmap, both verified
  token-carrying — the fork's per-probe 400/401 census proves the token
  rode sqlmap's probes).

## sqlmap (the token rides every probe; 1.10.12 pinned, uv-venv, 600 s)

- Tool: `sqlmap 1.10.12#stable` @ pinned commit `0e3c137…` (asserted),
  via the uv venv python shim + the byte-faithful
  `scripts/security/run_sqlmap.sh` (level 2, risk 2, 600 s whole-run).
- Fork :8056 targets (the parameterized surfaces of record):
  - GET `/items/blog_posts/1*` — URI injection point on the item id
    route → `URI parameter '#1*' does not seem to be injectable`
  - GET `/items/blog_posts?limit=2&sort=-id` → `limit`, `sort` both
    "do not seem to be injectable"
  - POST `/auth/login` `{"email","password"}` → candidate flagged by one
    technique, then the batch verification round REJECTED it:
    `false positive or unexploitable injection point detected` →
    `does not seem to be injectable` (the "not injectable" record of
    record; no confirmed injection anywhere)
  - POST `/items/blog_posts` `{"title","views","published"}` (the
    runbook §12.3 create-payload shape on the THROWAWAY DB) → all three
    "do not seem to be injectable"
- Engine :8057 targets = same routes → see the ledger.
- Fork rejection census the probes recorded (typed permission/grammar
  gates doing their job — evidence, not noise): 400/401/403/500 classes
  in the committed log; the engine census analogous.
- The driver's relative-path pitfall (see run-mitred-serve.md §sqlmap)
  applies here too — fixed by absolute paths; the failed first GET pass
  (`[CRITICAL] the specified bulk file does not exist`) is preserved in
  the process transcript, and its POST half (which did run) is retained
  as a second, independent full battery that reached the same verdicts.

## Findings → ledger

- Per-tool ledgers (zap active, nuclei active, sqlmap active per target)
  → aggregated into `findings-directus-rs.json` (tool=aggregate,
  target_ref the fork origin; engine-origin rows carry their own
  target_ref in scan_meta) + schema-validated + CLI ingest-verified.

## Teardown (executed after the battery)

- Engine + fork processes killed (their pids of record in the scratch):
  slots :8056/:8057 freed back.
- `directus_dev_scan` dropped from :5100 (complete teardown of THIS
  lane's DB; the preserved :5100 server + directus_dev_pg + :5101/:5105
  state all untouched).
- Worktrees (`/tmp/opencode/scan-orchestrator/{mitred-wt,directus-rs-wt}`)
  remain detached checkouts — no repo tree mutated.

## Strict gate verdicts (the directus-rs baseline_diff posture, captured)

- `baseline_diff --baseline /home/mint/directus-rs/.zap/baseline-full.json
  --min-severity high` vs the fork's merged zap ledger: **STRICT GATE
  FAILED — 2 new high-risk (40033) not in the committed baseline**; the
  disposition above explains them (empirical: no response delay; 404
  routes; host load). THE RUN COMPLETED WITH THE FINDS RECORDED (the
  lane-mandated warnings-not-failures posture; the gate verdicts are
  committed evidence: `raw/baseDIFF-fork.log`, `raw/baseDIFF-engine.log`).
- engine ledger: **PASS — no new high-risk observations vs baseline**.

## Honest notes

1. The engine's 503 login is recorded, not worked around by faking a
   token: the fork-minted token over the pinned SECRET is the runbook's
   own cross-boot identity path, and it verified (200s above).
2. ZAP scanned the PUBLIC API posture of both boots (unauthenticated); 
   the authenticated row is recorded per the replacer attempt above.
3. `directus_dev_pg` (the dialect wave's seeded DB) was never touched;
   the foreign mysql (:5101) and valkey (:6379) containers were never
   touched — good-neighbor policy as documented in the runbook.
