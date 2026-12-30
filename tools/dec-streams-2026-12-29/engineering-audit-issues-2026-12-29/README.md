# Engineering audit remediation — theDAF / theSix

Date: 2026-12-29. Scope: audit and GitHub issue creation only. No source modifications, commits, branches, or implementation PRs were made.

## Repository baselines

- `Metis-Avionics/theDAF` latest `main`: `d4a37d1777264e0229a462cfb0077cef1d8adbfc` (merge of PR #70, 2026-12-26).
- `Metis-Avionics/theSix` latest `main`: `7c55a24cee248eab2eb44f7106eac0ec8fe18750` (merge of PR #17, 2026-12-26); crate/spec/changelog version `0.5.0`.

Connector code search returned zero hits for known-positive controls in both repositories, so absence claims from search were discarded. Verdicts rest on direct file reads at the SHAs above plus issue/PR listing.

## Findings independently verified

1. **theDAF Tokio runtime `OnceLock` — verified, duplicate.** `crates/daf-runtime/src/lib.rs:7` declares `RUNTIME` but nothing installs it; `Runtime::new()` at lines 45–47 does not set it; debug asserts at lines 19, 31, 51, and 63 therefore always fire in debug builds. Already tracked as https://github.com/Metis-Avionics/theDAF/issues/38. No duplicate issue created.
2. **theDAF `PostgresCache` TTL — verified.** Schema at `crates/daf-core/src/lib.rs:784` has no expiry column; `set` discards `_ttl` around lines 847–866; `get`/`contains` have no expiry predicate. Created https://github.com/Metis-Avionics/theDAF/issues/73.
3. **theDAF worker durability — verified claim/implementation gap.** Inbox/Outbox at-least-once claim at `crates/daf-messaging/src/worker.rs:16-18` and `worker/pool.rs:11-13`; all queue/dedupe/dead-letter/event state is in memory at `pool.rs:214-218`; graceful `take_pending()` exists, crash recovery does not. Created https://github.com/Metis-Avionics/theDAF/issues/74.
4. **theSix Redis `BLOCKING_IO` — verified.** Synchronous `Mutex<redis::Connection>` operations run inline in async methods at `src/tier/backends/l3_redis.rs:105-163`; manager only applies timeout at `src/manager.rs:657-665`, with no capability offload. Created https://github.com/Metis-Avionics/theSix/issues/18.
5. **theSix interrupted-move documentation/test drift — verified narrowly.** Core `ExternalReconciliation` behaviour is intentional and tested; docs at `src/lib.rs:93-96` and `README.md:98-101` still claim complete-forward, and repeat-sweep report semantics for retained move intents are not explicitly tested/documented. Created https://github.com/Metis-Avionics/theSix/issues/19.

## Already resolved / rejected

- **theDAF theSix dependency divergence — rejected/already resolved.** `Cargo.toml:74` pins `thesix = "=0.6.2"`; `Cargo.lock` resolves registry `thesix 0.6.2`; docs.rs serves thesix 0.6.2; PR #64 already landed the re-band. The premise that public latest is only 0.5.0 is stale for the published crate, even though theSix repository `main` declares 0.5.0. No issue created.
- **theSix autonomous move recovery missing — core behaviour already fixed/accepted.** B3/B15, `src/continuity.rs`, `theSix.toml`, manager claim release, and recovery/contract tests establish external reconciliation as intended. Only residual drift was filed as theSix #19.

## GitHub issues created and read back

- https://github.com/Metis-Avionics/theDAF/issues/73 — PostgresCache silently ignores TTL — entries never expire. Open, read back.
- https://github.com/Metis-Avionics/theDAF/issues/74 — Worker pool is in-memory only — at-least-once/Inbox-Outbox claim does not survive restart. Open, read back.
- https://github.com/Metis-Avionics/theSix/issues/18 — Redis BLOCKING_IO tier runs synchronous mutex I/O on Tokio workers; manager never offloads it. Open, read back.
- https://github.com/Metis-Avionics/theSix/issues/19 — Docs still claim interrupted moves complete forward, contradicting ExternalReconciliation contract. Open, read back.

No labels were applied: evidenced existing labels were only dependency/language labels (`dependencies`, `javascript`, `python:uv`, `rust` in theDAF; `dependencies`, `rust` in theSix), none suitable, and no labels/milestones were invented.

## Duplicates / related history

- Duplicate: theDAF #38 for finding 1.
- Related, not duplicates: theDAF PR #64 (thesix 0.6.2 publish re-band); theSix PR #6 (blocking waiver history), PR #16 (open, does not fix Redis offload or move docs), PR #3 (external-reconciliation redefinition), PR #10 (not Redis dispatch).
- theSix had no existing issues before this audit. theDAF issue/PR listing was checked for PostgresCache/worker duplicates; none found for findings 2–3.

## Permission / API errors

- GitHub connector status: connected. Issue creation succeeded for all four new issues and each was read back open.
- Connector code-search coverage was unproven: known-positive controls returned zero in both repositories. This was treated as index/coverage failure, not absence.
- No permission errors on issue creation. Write access beyond issue creation was not tested because scope forbade branches/source/PRs.

## Prioritised remediation order

1. **theSix #18 Redis blocking dispatch** — correctness/liveness: can stall Tokio workers and defeat timeouts.
2. **theDAF #73 PostgresCache TTL** — silent stale-data/retention contract violation in a durable tier.
3. **theDAF #38 runtime lifecycle** — debug panics and inconsistent lifecycle; already tracked, refresh with current SHA if desired.
4. **theDAF #74 worker durability decision** — architectural: implement durable store or narrow claim/external contract before consumers rely on it.
5. **theSix #19 move-recovery drift** — documentation/test semantics; low runtime risk, high operator-confusion risk.
6. **Dependency/version hygiene** — no immediate issue; keep published thesix version, repository version, and theDAF pin explicitly reconciled at release time to avoid recurrence of the stale-premise confusion.
