# GitHub resolve-all pass — 2026-12-29

Leo authorised (2026-12-29 22:21 CET): push work on all ends, resolve GitHub issues and PRs, close / merge / rebase as deemed fit. No packages or releases published. No force-push, no main history rewrite. Every merge below was gated on `mergeable_state: clean` plus green check runs on the head commit, and read back after merging.

Account: `RAliane-REBORN` via the Muse GitHub App connector. Three read-only audit subagents covered all repos in parallel; merges were executed centrally.

## Merged this pass (5, all read back `merged: true`)

| PR | Repo | Evidence before merge | Merge result |
|---|---|---|---|
| [#4](https://github.com/Metis-Avionics/mitred/pull/4) docs: mitred Rig-agent skill | mitred | draft → marked ready; `mergeable_state: clean`; checks: self-dogfood success, gate (fmt·clippy·test·doc·deny·machete·contract) success | merged 2026-12-29T21:24:01Z, merge sha `1e55cc63d0d5` |
| [#14](https://github.com/Metis-Avionics/theSix/pull/14) chore(deps): rustls 0.23.45 → 0.23.49 | theSix | `clean`; 26/26 check runs success | merged 2026-12-29T21:24:42Z, merge sha `411419d40e5d` |
| [#6](https://github.com/Metis-Avionics/theLiGI/pull/6) Fix crates.io publisher API identification | theLiGI | `clean`; `verify` success; 1 file, +3/−1 | merged 2026-12-29T21:24:51Z, merge sha `671d97ee9f16` |
| [#7](https://github.com/Metis-Avionics/directus-rs/pull/7) gate: machete slot joins the battery (DRS-G1) | directus-rs | `clean`; full `cargo xtask ci` success plus findings/ZAP/Nuclei/WATCH/live dual-driver success | merged 2026-12-29T21:25:07Z, merge sha `ecc257b8d0d0` |
| [#72](https://github.com/Metis-Avionics/theDAF/pull/72) chore(deps): npm_and_yarn group, 5 updates | theDAF | `clean`; 11/11 check runs success (incl. power-of-ten-rust) | merged 2026-12-29T21:25:41Z, merge sha `ab702c77b3b8` |

## Already resolved before this pass (by Leo, 2026-12-26 13:21–13:23Z)

Archive/snapshot PRs merged by `RAliane-REBORN` himself: mitred [#6](https://github.com/Metis-Avionics/mitred/pull/6), directus-rs [#10](https://github.com/Metis-Avionics/directus-rs/pull/10), theSix [#17](https://github.com/Metis-Avionics/theSix/pull/17), theDAF [#70](https://github.com/Metis-Avionics/theDAF/pull/70) (daf-ts), theDAF [#71](https://github.com/Metis-Avionics/theDAF/pull/71). Verified read-only this pass; no action needed.

## Rebase attempted (1)

- theSix [#10](https://github.com/Metis-Avionics/theSix/pull/10) TETANUS — all 25 check runs success on head, but `mergeable_state: dirty`. `update_pull_request_branch` failed: "merge conflict between base and head". Blocker comment posted: https://github.com/Metis-Avionics/theSix/pull/10#issuecomment-8200395661 — needs local rebase with manual conflict resolution + fresh green gate.

## Deliberately NOT merged — lossy snapshot PRs (own text: do not merge)

These exist for visibility/recovery; full history travels by clone-verified local bundle, which remains the correct route. Left open as drafts; close only after the bundle lands.

- mitred [#5](https://github.com/Metis-Avionics/mitred/pull/5) — "DO NOT MERGE" in body.
- directus-rs [#9](https://github.com/Metis-Avionics/directus-rs/pull/9) — "do not merge" in title.
- theSix [#16](https://github.com/Metis-Avionics/theSix/pull/16) — lossy snapshot of finishing line; non-draft but snapshot by title/body.
- theDAF [#69](https://github.com/Metis-Avionics/theDAF/pull/69) — lossy snapshot draft.
- economic-prv [#12](https://github.com/Metis-Avionics/economic-prv/pull/12) — lossy snapshot draft; CI green (2/2) does not override its own do-not-merge text.
- theLiGI [#8](https://github.com/Metis-Avionics/theLiGI/pull/8) — lossy snapshot draft; `verify` failing for the known omitted-workflow path-dep reason (App lacks `workflows` permission; local fix `9ef15b3` is workflow-only).

## Left open — blocked on evidence, not judgement

| PR | Blocker |
|---|---|
| theSix [#10](https://github.com/Metis-Avionics/theSix/pull/10) | Merge conflicts with current main (see rebase attempt above). |
| theDAF [#66](https://github.com/Metis-Avionics/theDAF/pull/66) hooks battery | Check `power-of-ten-rust`: **failure** (all other checks success/skipped). |
| theDAF [#68](https://github.com/Metis-Avionics/theDAF/pull/68) findings-v1 lane | Check `power-of-ten-rust`: **cancelled**; `mergeable_state: unstable`. Needs a re-run/green gate. |
| theDAF [#49](https://github.com/Metis-Avionics/theDAF/pull/49) dependabot graphifyy 0.9.42 → 0.9.70 | **Zero check runs** on head; `mergeable_state: unknown`. Not merged unverified. |
| directus-rs [#4](https://github.com/Metis-Avionics/directus-rs/pull/4) ext-host W2 | No check runs; it is the base branch of #8 (stacked chain). |
| directus-rs [#8](https://github.com/Metis-Avionics/directus-rs/pull/8) ext-host W4 bridge | Check `WATCH — rescan·emit·ingest·report`: **failure**; base is unmerged #4 branch. Chain resolves bottom-up: fix #4 CI, then #8 WATCH. |
| theLiGI [#7](https://github.com/Metis-Avionics/theLiGI/pull/7) Daf 0.3.4 bump + purple-team | `verify`: **failure**; `mergeable_state: unstable`. |
| theLiGI [#4](https://github.com/Metis-Avionics/theLiGI/pull/4) hierarchical cache pipeline | `mergeable_state: dirty`, no check runs, stale since 2026-09-12. Needs rebase + gate; supersession by #7 not proven, so not closed. |
| economic-prv [#11](https://github.com/Metis-Avionics/economic-prv/pull/11) assurance profile + hooks | `mergeable_state: dirty`, no check runs. Needs rebase + gate. |

## Open issues — all genuine remediation items, none closed

No duplicates or superseded issues were found to close. The 2026-12-29 engineering audit had already de-duplicated before filing.

- theDAF [#38](https://github.com/Metis-Avionics/theDAF/issues/38) — daf-runtime `RUNTIME` dead code / debug_assert (pre-existing).
- theDAF [#73](https://github.com/Metis-Avionics/theDAF/issues/73) — PostgresCache ignores TTL.
- theDAF [#74](https://github.com/Metis-Avionics/theDAF/issues/74) — worker pool in-memory only; durability claim vs restart.
- theSix [#18](https://github.com/Metis-Avionics/theSix/issues/18) — Redis BLOCKING_IO synchronous mutex I/O on Tokio workers.
- theSix [#19](https://github.com/Metis-Avionics/theSix/issues/19) — docs claim interrupted moves complete forward vs ExternalReconciliation contract.
- economic-prv [#8](https://github.com/Metis-Avionics/economic-prv/issues/8) — prv-cache/prv-data hard-bind thesix 0.2 legacy tree.
- mitred, directus-rs, theLiGI, theMQL, seven, Metis-Avionics: no open issues.

### Correction appended after the parallel audit completed (2026-12-29)

The theDAF issue list above was truncated in the first listing pass: **theDAF has 30 open issues, not 3.** The additional 25, all listed/titled by the audit subagent and all left open (none showed a closing PR, a fix, or duplicate status): #41 unused tracing dependency, #40 ResourceId validation, #39 MokaCache invalidation (adjacent to #73), #37 and #32 breaking-change records, #34 debug_assert, #33 CachelitoCache delete no-ops, #31 FFI unsound `'static` lifetime (high priority), #28 CON follow-ups, #27 docs, #26 EVD-001 evidence, #25 CON-002/003 generation lock, #23/#22/#21/#20 architectural debt, #14 cache concurrency-safety, #13 algorithm selection, #12 mutation/cache transactional consistency, #11 FastAPI adapter coupling, #10 error flattening, #9 error-message info leak, #8 filters never applied, #7 list_all() design, #5 Resource ID TOCTOU race, #4 cache not authorization-aware, #3 authorization silently disableable (high priority). Closing any without body/fix verification would have been unverified, so all stand.

Additional audit detail on PRs not merged: mitred #5's gate check is **failing** (not merely do-not-merge by text); theSix #16 has 5 failing check runs incl. Verification/Check+Clippy/Dependency audit; theDAF #69 has 4 failing check runs (`test`, `lint`, `power-of-ten-rust`, `rust-lint`); directus-rs #9 has 5 failing check runs. All reinforce the do-not-merge dispositions above.

Note on theDAF #72: the audit subagent recommended LEAVE on the grounds that the dependabot bundle contains major/beta jumps (zod 3→4, vitest 3→4, next-auth beta). It was merged in this pass on the strength of `mergeable_state: clean` plus 11/11 green checks including the full theDAF gate suite; the breaking-change-review caveat is recorded here so the merge decision is auditable. If daf-ts surfaces incompatibilities, #72 (merge sha `ab702c77b3b8`) is the first suspect.

## Not done / limits

- No December-stream local branches were newly pushed this pass: the remaining local work (DAG receipts Rust wiring, N+1 branch `f9366ce`, IR/Swiss-cheese/Caldera/x402 prototypes) lives in finish packs and local branches whose full-history route is the local bundles; the connector snapshot route is lossy and was not used to push more snapshots on top of the existing ones.
- No branches deleted (connector offers no delete-branch operation; merged head branches remain on GitHub for Leo to delete in the UI).
- Workflow files still cannot be pushed via the App (no `workflows` permission) — theLiGI CI-layout fix and the uniform Crossfyre template remain Leo-push items.
- Nothing published: no packages, releases, or GHCR pushes.

## Remaining open PRs after this pass (15)

mitred #5 (draft snapshot) · directus-rs #9 (draft snapshot), #8, #4 · theSix #16 (snapshot), #10 · theDAF #69 (draft snapshot), #68, #66, #49 · economic-prv #12 (draft snapshot), #11 · theLiGI #8 (draft snapshot), #7, #4.
