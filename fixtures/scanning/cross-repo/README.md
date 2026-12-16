# fixtures/scanning/cross-repo — the five-repo scanner battery evidence

SCAN-ORCHESTRATOR wave (cross-repo threat-mapping swarm lane 2 of 4,
ses_d83dfabb4ffeVHYmUO69zhy7B5; deployed 2026-12-16T06:10 UTC per
metis-program living.toml session_log "CROSSREPO"). The FULL scanner
battery — OWASP ZAP passive + ACTIVE, nuclei (curated set), sqlmap — per
serveable target across the five-repo corpus, emitting one
`mitred.findings/v1` aggregate per target, schema-validated and
ingest-verified through the workspace CLI. NOTHING pushed; this subtree is
evidence only (committed additively at the fixtures path; scanner runs
touched NO repo working tree — all boots/builds rode detached git
worktrees + the shared cargo pool; ports per the runbook free-slot
protocol: booted on free slots, stopped, documented).

## The five corpus rows (findings-<target>.json, all re-validated)

| target | ledger | observations | posture |
|---|---|---|---|
| mitred-serve | `findings-mitred-serve.json` | 3 (nuclei 2 info · zap 1 info · sqlmap 0) | FULL battery, all tools, :8857 |
| directus-rs (fork harness :8056) | `findings-directus-rs.json` | 14 (zap high 2 · medium 1 · low 6 · info 5; nuclei 0 · sqlmap 0) | FULL battery on the seeded parity fixtures; authenticated (token rides) |
| directus-rs (Rust engine :8057) | `findings-directus-rs-engine.json` | 2 (zap info 2; nuclei 0 · sqlmap 0) | FULL battery, same DB fixture as the fork; authenticated (cross-boot token) |
| theDAF | `findings-theDAF.json` | 0 + missing_target | TLS-PQ mTLS edge not bootable standalone (cert provisioning = named future recipe) |
| theSix | `findings-theSix.json` | 0 + missing_target | no HTTP surface of record |
| economic-prv | `findings-economic-prv.json` | 0 + missing_target | repo not materialized locally + no HTTP surface of record |

NOTE: the directus-rs corpus entry is TWO boots of one target (the fork
reference harness + the Rust engine, per the metis-program
dialect-stack-runbook's own slot map) — each carries its own aggregate so
every row's provenance names the origin it was really observed under; the
"directus-rs" target is the union of the two ledgers, reported as such.

## Per-target run logs + raw artifacts

- `raw/` — every scanner's real output: ZAP JSON reports (baseline +
  full, public + token-mounted), nuclei JSONL, full sqlmap driver logs,
  the derived target files, the committed rules file.
- `run-mitred-serve.md`, `run-directus-rs.md` — per-target run records
  (commands, boot proofs, tool pins, honest notes, deltas vs the
  CI-verified recipe, teardowns).

## The sentinel story (machine-caught, recorded)

The three missing-target ledgers first carried `http://127.0.0.1:0` as the
no-listener sentinel: the schema's `target_ref` regex accepts it, but the
of-record ingest CLI REJECTS it (`target_ref … port 0 is out of range`).
Regenerated on `aggregate_findings.py`'s own documented fallback sentinel
(`http://127.0.0.1:8057`, the schema-time default for a target-less
aggregate — see scan_meta.target_ref_note in each file), re-validated,
re-ingested clean. The consumer's stricter check outranks the regex; both
corrections are recorded in the ledgers themselves.

## Provenance

- Schema + normalizers + aggregator + driver: mitred
  `.scanning/findings-schema.json` + `scripts/security/*` (the
  directus-rs@31c4031 producer lineage, byte-faithful).
- Tools: nuclei 3.11.1 (pinned binary) · ZAP 2.17.0 (pinned image digest
  `d0fa70b1d4…`) · sqlmap 1.10.12 pinned tag → commit `0e3c1374……`
  (asserted) via `uv 0.13.15` venv python 3.12.3 (no pip, by the uv
  directive).
- Host: podman 4.9.3 rootless; booted slots 8857 / 8056 / 8057 all
  verified free before boot (`ss -ltn`) and re-freed at teardown.
