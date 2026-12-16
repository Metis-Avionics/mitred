# PROVENANCE — the SCAN-ORCHESTRATOR wave (lane 2 of the cross-repo threat-mapping swarm)

Agent: SCAN-ORCHESTRATOR `ses_d83dfabb5ffeVHYmUO69zhy7B5`… — corrected of
record: `ses_d83dfabb4ffeVHYmUO69zhy7B5` (metis-program living.toml
session_log "CROSSREPO" row, 2026-12-16T06:10 UTC). Date of the runs:
2026-12-15 23:4x → 2026-12-16 00:5x local. NO push; local commits only.

## COMMIT ABSORPTION FACT (recorded, not rewritten)

The first attempt of this wave's own commit ran the repo's pre-commit
battery (fmt + clippy + cargo check: all 3 GREEN, ~18 min under host load)
and then failed on `cannot lock ref 'HEAD'`: the surface-emitter lane's
commit `5ac563b` ("feat(interchange): the cross-repo surface-emitter wave…")
landed in the same worktree DURING that window and its plain `git commit`
swept this subtree's ALREADY-STAGED files into ITS commit. So ALL 58 files
of this subtree (ledgers, run logs, raw scanner artifacts, cli-ingest
proofs, this README) ride **commit `5ac563b`** verbatim — content-complete,
byte-identical to the run outputs, machine-verified (`git diff HEAD` empty
over the subtree; 58 tracked == 58 on disk). History is NOT rewritten
(shared-tree discipline; the sibling lane's commit is live work). This
PROVENANCE.md is the additive attribution record, in-case-of-record.

## The lane's mandate vs what shipped

| mandate (living.toml CROSSREPO lane 2) | shipped |
|---|---|
| mitred-serve: ZAP ACTIVE strict + nuclei + SQLMap, CI-verified recipe reused | DONE — `run-mitred-serve.md`; strict `baseline_diff` PASS; deltas named in the run log (incl. the latent CI relative-path pitfall + the local absolute-path fix) |
| directus-rs engine + fork harness boots per the dialect-runbook free-slot protocol; ZAP passive + (auth-feasible) ACTIVE + nuclei + SQLMap on /items/:id + /auth | DONE — `run-directus-rs.md`: fork :8056 + engine :8057 on freed slots, `directus_dev_scan` throwaway pg DB (dropped post-run), pinned admin creds, pinned SECRET; token-mounted ZAP fulls (the security.yml `ZAP_AUTH_HEADER` posture), token-carried nuclei + sqlmap |
| theDAF daf-http TLS edge: honest missing-target if infeasible | DONE — `findings-theDAF.json` with the exact reason (mTLS ML-DSA-65 edge = in-process test harness on the tls-pq wave branch; standalone cert provisioning = named future recipe; NOT faked) |
| theSix + economic-prv: no HTTP surface of record → missing-target rows | DONE — `findings-theSix.json`, `findings-economic-prv.json` (theSix = no server dependency anywhere in the corpus checkouts; economic-prv = repo not materialized locally + OPEN-PR dependency of record) |
| findings-v1 ledgers per target | 6 ledgers (5 targets; directus-rs = 2 boots × 1 aggregate each) — all schema-valid |
| CLI re-parse verifications | DONE — `cli-ingest/*` for all 6 ledgers, workspace CLI @ `146833d` (re-built after main advanced; the machine also REJECTED the port-0 sentinel → regenerated on the aggregator fallback; both facts recorded in the ledgers) |

## Scanner × target × outcome (the coverage matrix)

| scanner | mitred-serve :8857 | directus fork :8056 | directus engine :8057 | theDAF | theSix | economic-prv |
|---|---|---|---|---|---|---|
| ZAP baseline (passive, pinned 2.17.0 digest) | (not run — the ACTIVE posture of the directive rode; the CI PASS-67/WARN-1 posture already stands in git) | PASS 64 / WARN 3 | PASS 67 / WARN 1 | missing-target | missing-target | missing-target |
| ZAP full (active, strict base_diff) | PASS 143 / FAIL 0 / WARN 0 → 1 info row; base_diff **PASS** | FAIL 0 / WARN-NEW 4+3 (public + token-mounted) → 14 rows incl. 2 high 40033; base_diff **FAILED-2→ dispositioned** (empirical 0.02–0.04 s vs 0.03 s control) | PASS 143 ×2 → 2 info rows; base_diff **PASS** | — | — | — |
| nuclei 3.11.1 (curated set, pinned corpus) | 2 authored info probes (contract + heat) | 0 | 0 | — | — | — |
| sqlmap 1.10.12@0e3c137 (uv-venv, 600 s) | URI+POST all NOT injectable (400×579/4053) | URI+GET+POST all NOT injectable (403×580/400×970+…) | URI+GET+POST all NOT injectable (503 write seam ×589) | — | — | — |
| target boot | :8857 determinism gate green, stopped | seat-gate: none tripped; stopped | cross-boot token verified (200s), own login 503 recorded; stopped | infeasible (named future recipe) | no HTTP surface | not materialized |

## Aggregate counts == ledger rows == CLI parse (machine-verified)

| ledger | observations | CLI "N observation(s)" | consumer findings |
|---|---|---|---|
| findings-mitred-serve.json | 3 | 3 | 3 |
| findings-directus-rs.json (fork) | 14 | 14 | 14 |
| findings-directus-rs-engine.json | 2 | 2 | 2 |
| findings-theSix.json | 0 | 0 | 0 |
| findings-economic-prv.json | 0 | 0 | 0 |
| findings-theDAF.json | 0 | 0 | 0 |

Tool pins: nuclei 3.11.1 · ZAP ghcr.io/zaproxy/zaproxy@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c (2.17.0) · sqlmap git tag 1.10.12 → commit 0e3c13741aecc42dce4536d8a11d832c074d0fb5 (pin-asserted) via uv 0.13.15 venv (python 3.12.3, zero pip) · CLI + scripts from the landed workspace pin.
