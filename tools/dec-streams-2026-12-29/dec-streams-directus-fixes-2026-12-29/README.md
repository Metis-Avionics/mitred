# directus-rs parity next fixes — Lane D — 2026-12-29

Plain verdict: **both owed fixes are in, on a local branch, with scoped
gates green. No green full-gate claim, no PG claim.** The GRC fix is
proven at SQLite/unit scope. The shares/auth fix has a clear
source-level root cause and is proven at code + SQLite/unit scope
only — **PostgreSQL binaries are absent in this sandbox** (checked:
no `postgres`/`psql`/`initdb` on PATH, no `/usr/lib/postgresql/*/bin`),
so the PG replay that would settle it is still owed. Nothing pushed,
merged, published, sent or submitted. Local only.

## Branch / tip

- Worktree: `wt/` in this pack (isolated worktree of the
  oauth-ext-studio lane repo).
- Branch: `fix/directus-next-2026-12-29`, tip `654fbf1`
  (`fix(api): shares/auth PG session-write types + GRC hashed-token assertion`).
- Base: `3589841` — the best available tip: OAuth lane tip containing
  union `a4db087` + extensions `1e28531` + websockets/management
  `d609e91` (the shares code) + hunt `6171f50` (ancestry verified).
- **Not in this branch:** advisory tip `00580d6` (separate line off
  `a4db087`). Merging it is still owed, unchanged from the
  2026-12-26 packs.
- Bundle: `directus-fixes-2026-12-29.bundle` (verified, contains the
  branch ref + base).
- Note: `core.hooksPath` in this repo points at `/dev/null`, so the
  repo's hook gate did not run on commit; the equivalent scoped
  checks (fmt, clippy `-D warnings`, tests) were run manually and
  are listed below. Full `cargo xtask ci` not run.

## Fix 1 — stale GRC plaintext-token assertion

- File: `crates/api/tests/grc_control_test.rs` (was line 243 on
  `a4db087`).
- The pack apply (`crates/api/src/grc.rs`) intentionally stores
  persona static tokens hashed at rest via
  `directus_auth::hash_static_token` (defensive rung); the test still
  asserted a `directus_users WHERE token = <plaintext>` row.
- Change: the lookup now binds `hash_static_token(persona(index))`
  and asserts count 1, **plus** a new assertion that the plaintext
  lookup counts 0 — the test now asserts hashed-at-rest, not just
  tolerates it. The PG variant of the test shares this code path
  (dialect-shared assertions per the file header).

## Fix 2 — `POST /shares/auth` 500 on Postgres (SQLite green)

Root cause, from source: `shares_auth` in
`crates/api/src/management.rs` hand-rolled its `directus_sessions`
INSERT, bypassing every dialect convention the rest of the codebase
uses:

- `expires` was bound as a raw unix-ms **integer**. On the PG fork
  schema `directus_sessions.expires` is `timestamptz` (see the PG DDL
  mirror in `crates/api/tests/migration_gaps_2026_12_25.rs`), so PG
  rejects the bind. SQLite stores it as a 64-bit integer — passes.
- `share` was bound as **text with no cast**. On PG that column is
  `uuid`; a text-typed parameter is rejected (the exact G1 class
  documented in `crates/auth/src/login.rs`: "sqlx binds TEXT, which
  the server rejects against uuid"). SQLite is dynamically typed —
  passes.
- Every neighbouring path does this correctly: `fetch_one` /
  `update_row` in the same file use cast suffixes, and the login
  session write (`directus-auth` `SessionRow::create`) uses
  `push_timestamp` (ISO string + `::timestamptz` on PG) + `::uuid`
  cast on the share bind. This INSERT was the sole un-cast site in
  the handler.

Fix (mirrors the login write):
- PG: `expires` binds ISO-8601 UTC string + `::timestamptz`;
  MySQL: `YYYY-MM-DD HH:mm:ss.SSS` datetime string; other dialects:
  integer ms (unchanged SQLite behaviour).
- `share` bind gets `directus_db::cast_suffix(d, "uuid")` (`::uuid`
  on PG, empty elsewhere).
- New local helpers `civil_parts` / `iso8601_from_unix_ms` /
  `mysql_datetime_from_unix_ms` in `management.rs` (same Hinnant
  algorithm as directus-auth's), pinned by a new unit test
  (`session_expires_binds_render_timestamptz_shapes`: epoch, a
  millis-carrying instant, leap day 2024-02-29).

Caveat, honestly: the 2026-12-26 PG lane logged no rs error detail,
so the root cause is inferred from source + fork-schema DDL, not
from a captured PG error. If the PG replay still 500s, the next
suspects are the `date_start`/`date_end` timestamptz read-back
string comparisons in `shares_auth`.

## Scoped gate results (this tip, `654fbf1`)

| Check | Scope | Result |
|---|---|---|
| `cargo test -p directus_api --test grc_control_test` | test-target scope, SQLite hermetic | **5 passed / 0 failed** (`grc_control_test_sqlite` ok; `grc_control_test_pg` reports ok but is env-gated and was **not exercised** — no PG) |
| `cargo test -p directus_api --lib` | crate-lib scope | **97 passed / 0 failed** (includes the new bind-shape unit test; `management::` subset 11/11) |
| `cargo clippy -p directus_api --all-targets -- -D warnings` | crate all-targets scope | **clean** |
| `cargo fmt --all -- --check` | workspace scope | **clean** |

The pre-existing cargo warning about the unused `thesix` patch entry
is a workspace-manifest notice on the base tip, not from this change.

## Still owed (no Leo decision needed)

1. **PG 16.16 replay** of shares/auth + the WS/management PG
   differential on this tip, once PG binaries exist in the
   environment. Until then the shares PG claim stays at
   code-level + SQLite/unit scope.
2. **Full `cargo xtask ci`** rerun on this tip — the 817/1
   workspace-scope (partial, 73 suites) result on `a4db087` does not
   transfer; steps doc/deny/loom/contract/lint-rayon/policy remain
   unrun on any post-`a4db087` tip.
3. Merge advisory tip `00580d6`, then differential replay vs
   11.17.4 (+ labelled 12.8.0 cells) and parity recount — parity
   stays ≈50.5% of 39 surfaces on `a4db087` until then.

## Human gates only

- Push / merge to GitHub / publish — Leo (per repo AGENTS.md and the
  standing authorisations; this lane was local-only by instruction).
