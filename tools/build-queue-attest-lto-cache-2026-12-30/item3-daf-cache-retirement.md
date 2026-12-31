# Item 3 — daf-cache retirement execution (build-queue lane C)

Date: 2026-12-30. Status: **complete in-tree, not pushed** (coordinator pushes).

## Prior attempt: built on, not replaced

The killed prior attempt had already created the worktree and done most of the
code work. This run verified it, ran the gates it never reached, and wrote this
report. Nothing from the prior attempt was discarded.

- Tree worked on: `~/workspace/metis/theDAF-cache-retire` — git worktree of the
  theDAF repo, branch **`retire/daf-cache-item3`**, base `b12a3b2` (same tip as
  the main theDAF tree, `feat/daf-security-hardening`).
- Changes are unstaged working-tree modifications in that worktree
  (6 files, +96/−6 plus a 1-line Cargo.lock change). Not committed, not pushed.

## 1. Consumer audit (grep evidence) — brief claim CORRECTED

Brief claim: "three consumers pinned at 0.3.2; daf-ffi's MemoryCache is the
remaining in-org consumer." The pin count is right for the workspace; the
"remaining consumer" part is wrong as stated. Full in-tree audit
(`grep -rn "daf-cache" --include="Cargo.toml"`, `grep -rn "daf_cache"
--include="*.rs"` over the whole tree, target/ excluded):

| Consumer | Manifest | Kind | API surface used |
|---|---|---|---|
| **daf-ffi** | `[dependencies]`, pinned 0.3.2 | production code | `MemoryCache::new(1024)` — 2 sites: `src/lib.rs` (`daf_data_access_new`), `src/bin/parity.rs` (`ParityState`) |
| **daf-application** | `[dependencies]`, pinned 0.3.2 | **test-only usage** (zero hits in `src/`) | `MemoryCache::new(1024)` ~35 sites across `tests/factory_tests.rs`, `tests/integration_tests.rs`, `tests/security_tests.rs`; plus `HierarchicalCache::new(...)` and `MokaCache` in `integration_tests.rs` (lines 1285–1570), which test daf-cache's own backends |
| **daf-http** | `[dev-dependencies]`, pinned 0.3.2 | tests + example | `MemoryCache` in `tests/audit_tests.rs`, `tests/auth_backends.rs`, `tests/security_tests.rs`, `tests/tls_tests.rs`, and `examples/scan_server.rs` |
| **tools/mitred-security-gates/test-server** (`daf-test-server`) | path dep, no version pin; standalone crate with its own `[workspace]`, **not** a workspace member | tool binary | `MemoryCache` in `src/main.rs:26` |
| daf-six | — | not a consumer | doc-comment mention only (`crates/daf-six/src/lib.rs:4`) |

Corrected claim: **daf-ffi was the only remaining production-code consumer.**
Test/example/tool consumers remain (daf-application tests, daf-http
tests+example, test-server) and are pre-removal migration steps in the
checklist below — they were not migrated in this step, which was scoped to
daf-ffi. Side finding: daf-application carries daf-cache as a full
`[dependencies]` entry although only its tests use it; demoting it to
`[dev-dependencies]` is a safe interim step (checklist item 2).

## 2. daf-ffi migration onto daf-six

An exact equivalent exists — no adapter was needed. `daf_six::SixCache`
implements `daf_core::Cache` (`crates/daf-six/src/lib.rs:296`), and
`SixCache::in_memory(SixCache::service_subject())` is the in-memory
constructor. Diff summary:

- `crates/daf-ffi/Cargo.toml`: `daf-cache` dependency removed (daf-six was
  already a dependency). Cargo.lock updated accordingly (daf-ffi no longer
  depends on daf-cache; daf-cache itself remains in the lock via
  daf-application/daf-http).
- `crates/daf-ffi/src/lib.rs`: `daf_data_access_new` now builds
  `SixCache::in_memory(SixCache::service_subject())`. `use daf_cache::MemoryCache`
  removed, `use daf_six::SixCache` added. `SixCache::in_memory` is fallible
  where `MemoryCache::new` was not: on error the constructor **fails closed**
  — sets the last-error string and returns null, matching the FFI surface's
  existing closed-by-default posture.
- `crates/daf-ffi/src/bin/parity.rs`: the harness `DataAccess` now runs on the
  same `SixCache::in_memory(service_subject())` the harness already builds for
  its Tier/Authority commands. `use daf_cache::MemoryCache` removed.
- Both files: the pre-existing `#![allow(deprecated)]` is now commented as
  covering only the deprecated `daf_core` 0.2 compatibility adapters
  (`UserId`/`Algorithm`/`Authorizer`), explicitly *not* daf-cache.
- No `daf_cache` code references remain anywhere in daf-ffi (comments only).

### Behaviour differences (named, also recorded in code comments at both sites)

1. **Eviction / capacity**: `MemoryCache::new(1024)` is one strict LRU with a
   hard 1024-entry cap, evict-oldest. `SixCache::in_memory` places entries via
   thesix `DefaultPolicy` across the L0–L5 stub ladder with a 1024-slot
   `MemoryPool` — there is **no single strict 1024-entry LRU guarantee**.
2. **TTL**: unchanged — neither constructor sets a TTL and `CacheEntry`
   carries no expiry in either path.
3. **Values**: SixCache stores the cache-envelope types (`JsonValue` /
   `Generation` / `Vec<u8>`) — exactly the types `DataAccess` stores.
   MemoryCache stored `Arc<dyn Any>`. No observable difference through
   `DataAccess`.
4. **Prefix/clear scope**: MemoryCache `delete_prefix`/`shake`/`clear` cover
   every key in the instance (trie-tracked). SixCache covers keys written
   through that instance (instance-tracked set; thesix has no key
   enumeration). The FFI handle and the parity harness are each their
   instance's only writer, so the observable scope is unchanged.
5. **Key framing**: SixCache frames keys by subject (principal `daf-service`,
   tenant `daf`); MemoryCache had no subject framing. Internal only — keys
   never cross the FFI boundary raw.
6. **Tier**: `tier()` reports L1 in both.

## 3. Deprecation marker — live in-tree

State found: the six backend structs, the crate docs, and the Cargo.toml
description were already deprecated in base `b12a3b2`. The prior attempt added
the two remaining modules. Coverage is now **every public item in the crate**:

- `#[deprecated(since = "0.3.2", note = "… removal planned for 0.4.0")]` on:
  `MemoryCache` (lib.rs), `HierarchicalCache`, `MokaCache`, `PostgresCache`,
  `RedisCache`, `SledCache` (pre-existing in base);
  `rls` module — `RLS_SCHEMA_DDL`, `RLS_POLICIES_DDL`, `THESIX_L6_RLS_HANDOFF`,
  `ensure_rls_schema`, `set_tenant_on_pool` (added by prior attempt, kept);
  `trie` module — `TrieNode`, `AStarEntry`, `trie_insert`, `trie_delete`,
  `trie_collect`, `trie_delete_prefix`, `dfs_collect`, `bfs_collect`,
  `astar_collect` (added by prior attempt, kept).
- Crate-level docs (lib.rs header): deprecation notice with the old-rung →
  thesix-rung mapping table and the `daf_six::SixCache` pointer.
- `crates/daf-cache/Cargo.toml`: description prefixed
  `[DEPRECATED since 0.3.2, removal planned for 0.4.0] …` — this is the
  crates.io-visible marker (crates.io has no deprecate button; the metadata
  description + `#[deprecated]` attributes are the mechanism).
- Live-in-tree proof it bites: every in-tree consumer file that touches
  daf-cache compiles only under an explicit `#![allow(deprecated)]`
  (daf-application's 3 test files, daf-http's 4 test files + scan_server
  example, daf-cache's own lib + 4 test files). The one consumer without the
  allow — the standalone test-server — will emit deprecation warnings on its
  next build (its cold build was started as a check and killed after ~6 min
  of dependency compilation; not completed, and the tool is unchanged by this
  step).

Hard rules honoured: **nothing yanked from crates.io, daf-cache not removed
from the workspace, not removed from the published line.** It remains a full
workspace member at 0.3.2.

## 4. Gates (all run in the retire worktree, toolchain 1.99.0)

| Gate | Scope | Result |
|---|---|---|
| `cargo test -p daf-cache` | crate, default features | **17 passed / 0 failed** (traversal_tests; postgres/rls/sled suites feature-gated, 0 run) |
| `cargo test -p daf-cache --all-features` | crate, all features | **43 passed / 0 failed** (3+9+5+9+17 across 5 targets, doc-tests 0) |
| `cargo test -p daf-ffi` | crate | **18 passed / 0 failed** (parity bin unit 6, ffi_tests 6, parity_bin_tests 6) |
| `cargo test --workspace` | **workspace**, default features | **220 passed / 0 failed**, exit 0 — includes the still-on-daf-cache daf-application and daf-http test suites |

The full workspace gate was run (not just affected crates). Not run: the
standalone test-server build (outside the workspace, unchanged by this step;
cold build exceeded a reasonable wait and was killed, its Cargo.lock restored
so the tree carries no trace of the check).

## 5. Removal checklist — next major bump (0.4.0)

Preconditions (consumer migrations still owed):

1. Migrate remaining consumers off daf-cache:
   - daf-application tests: `MemoryCache` sites →
     `SixCache::in_memory(SixCache::service_subject())`. The
     `HierarchicalCache`/`MokaCache` tests (`integration_tests.rs` ~1285–1570)
     test daf-cache's own backends — delete them with the crate, or port the
     hierarchy behaviour to thesix `CacheManager` tests in theSix repo; do not
     port them to daf-six (it owns no backends).
   - daf-http tests + `examples/scan_server.rs`: `MemoryCache` → `SixCache`
     (add daf-six to daf-http dev-dependencies).
   - test-server `src/main.rs`: `MemoryCache` → `SixCache` (add daf-six path
     dep to its Cargo.toml).
2. Interim (any time before removal, shrinks the published dependency graph on
   the next publish): demote daf-cache in `crates/daf-application/Cargo.toml`
   from `[dependencies]` to `[dev-dependencies]` — its `src/` never uses it.

Removal proper:

3. Root `Cargo.toml`: remove `"crates/daf-cache"` from workspace members;
   delete `crates/daf-cache/`; refresh Cargo.lock. Check for newly-unused
   transitive deps (`lru`, `moka` — `cargo tree` / `cargo machete`) before
   pruning anything else.
4. Fix the dangling intra-doc link: `crates/daf-six/src/lib.rs:4` references
   `daf_cache`; reword when the crate is gone. Sweep README/INDEX/HANDOVER/
   CHANGELOG for daf-cache references; add the CHANGELOG removal entry.
5. Version: bump `workspace.package.version` 0.3.2 → 0.4.0 and every
   inter-crate `version = "0.3.2"` pin with it. Removing a workspace member is
   not itself a semver break for the surviving crates, but 0.4.0 is the
   vehicle the deprecation notes promise ("removal planned for 0.4.0"), so
   the bump and the removal land together.
6. crates.io: **do not yank any daf-cache version** — yanking is for
   broken/compromised releases and would needlessly break downstream
   lockfiles; deprecation is communicated by metadata, not yank. Simply stop
   publishing daf-cache after 0.3.2; the published versions stay resolvable.
   One verification owed at publish time: confirm the *published* 0.3.2
   metadata carries the `[DEPRECATED …]` description (it is in-tree; if the
   published 0.3.2 predates the marker, publish a metadata-only 0.3.3 whose
   sole change is the deprecation — a publish step, so it needs Leo's
   approval as usual).
7. Post-removal gate: `cargo test --workspace` (workspace scope) +
   `cargo clippy --workspace --all-features` (workspace scope), plus a
   test-server build, all green before the 0.4.0 publish.
