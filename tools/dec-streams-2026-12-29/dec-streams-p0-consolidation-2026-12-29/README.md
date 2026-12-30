# P0 consolidation checklist — Leo's Metis programme — 2026-12-29

Lane A, local only. Nothing pushed, merged, published, cleaned or
deleted. Cheap checks only (git log/status/branch-contains + existing
packs); **no full gates run**. One execution-risk notice stopped
further cloned-tree processing mid-audit — see Limits.

## Verdict

**Consolidation state is unchanged since 2026-12-26: no repo has a
single tip with a green full gate on it.** Two repos are one-tip-ready
locally (theSix, theDAF — tip exists, gate cited, only owed reruns /
side-branch folds remain). mitred has a coherent tip but no workspace
gate and a blocked clone-verify. directus-rs is the P0 blocker: four
parallel tips still unfused, two named failures open. economic-prv
has an unmerged side branch. theLiGI is hard-blocked on theMQL.
Everything else is human gates (execution-risk approval, workflows
permission, merge/push/publish, discards).

## Scoreboard (every number scope-labelled; gates are cited pack evidence, not rerun)

| Repo | One tip? | Candidate tip | Gate status (scope) | Parity / state |
|---|---|---|---|---|
| theSix | ✅ local | `18d4fb8` decisions/thesix-rebase-2026-12-25 | **415/0/17 all-features workspace scope** (cited 2026-12-25, not rerun); bundle sha256 recomputed match | Live tiers = the 17 ignored, unproven |
| theDAF | ✅ local* | `e22f1f8` 1.0.0; medallion child `fbe961e` | **314/0/0 default-features workspace scope** (cited); all-features + clippy at tip **owed**; medallion 7+3 crate scope | *One-tip decision: declare `fbe961e` the tip (it sits on `e22f1f8`, already byte-identical on PR #69) |
| mitred | ⚠️ tip, no gate | `fd0f762` merge/full-scope-mitred-2026-12-25 | Workspace gate **not run**; 21+12+3 two-crate scope, calibration 14/14 file scope; bundle verify-okay, **clone-verify blocked** | Post-tip work (DAG receipts crate, x402) lives in packs, not in tip |
| directus-rs | ❌ 4 tips | union `a4db087`; OAuth `3589841`; advisory `00580d6`; N+1 `f9366ce` | On `a4db087`: **817/1/0 workspace scope, partial (73 suites)** — sole failure stale GRC plaintext-token assertion; doc/deny/loom/contract/lint/policy not run. Green gate 840/0/2 workspace scope belongs to older `45fb550` only, **not transferable** | **≈50.5% of 39 surfaces (1970/3900, ±5pts) on `a4db087`; core ≈76%. Not 100%, no claim** |
| economic-prv | ❌ tip + side branch | `253eb3a` + P7 `9c87b53` unmerged | **141/0/0 workspace scope** (2026-12-19 line, cited); full workspace rerun under pinned rustup 1.98.1 **owed** | P7 (themql dep removal) is Leo merge-or-discard |
| theLiGI | ❌ blocked | `b86aeda` merge/final-2026-12-19 | **No gate claim — build blocked** | theMQL checkout absent; daf pins unsatisfiable (needs 0.3.1 + daf-cache; canonical theDAF is 1.0.0, has daf-messaging, no daf-cache) |

## Prioritised checklist

### P0-1 — directus-rs union-3 (the blocker; do first)
Ancestry gaps, verified/named:
- `3589841` claims ancestors `a4db087 + 1e28531 + d609e91 + 6171f50` (lane pack claim; union-2 lane itself was execution-risk blocked and did not independently verify it).
- `00580d6` (advisory: 4 CVE-surface patches, api 79/0 crate-lib scope) is **not** in `3589841` and not in PR #9 — only archived as files on PR #10.
- `f9366ce` (N+1) is off `6ebadd9`, **verified this audit: contained only in its own branch** — not an ancestor of any union tip.
- Open failures on the union line: `POST /shares/auth` 500 on Postgres only (SQLite 71/71 management scope; PG management differential 58/68 status, 55/68 body, PG scope) and the stale GRC assertion (sole full-gate failure above).

Next commands (run only after Human Gate H1 approval, uncontended host):
```
cd <isolated clone of lanes/pg-gate-wt>            # tip a4db087 line
git checkout -b merge/union3-2026-12-29 3589841    # OAuth tip as base
git merge 00580d6                                  # advisory patches
git cherry-pick f9366ce                            # N+1 (off 6ebadd9; expect engine.rs/reads.rs conflicts — resolve stricter)
# fix: shares/auth PG 500 (regression test PG scope first), GRC hashed-token assertion
cargo xtask ci                                     # full gate, workspace scope, on THIS tip only
# then: PG 16.16 replay + dual-oracle differential (11.17.4 evidenced / 12.8.0 Core labelled, counts never merged)
# then and only then: parity recount; bundle + clone-verify
```

### P0-2 — mitred: gate the coherent tip
- `fd0f762` already contains every named lane (pack ancestor-verified). No merge work needed.
- Owed: workspace gate uncontended on `fd0f762`; bundle clone-verify (H1); decide whether the in-pack DAG receipts crate (5/5 crate scope, in `nplus1-blockers-fix-2026-12-26/dag-rust/`) folds into the tip now or stays January gateway wiring — folding creates a new tip and re-owes the gate.
```
git clone -b merge/full-scope-mitred-2026-12-25 finish/full-scope-mitred-2026-12-25/mitred-full-scope-2026-12-25.bundle /tmp/mitred-clone-verify  # H1 only
cd finish/full-scope-mitred-2026-12-25/wt && cargo test --workspace --offline   # label result workspace scope
```

### P0-3 — theDAF / theSix: declare tips, close owed reruns
```
# theDAF: in finish/daf-medallion-rust-2026-12-25/wt (tip fbe961e)
cargo test --workspace --all-features && cargo clippy --workspace --all-targets -- -D warnings   # owed at tip
# theSix: commit-or-drop decision on old-clone theSix.toml edit (already archived in PR #17); live-tier proofs stay env-gated (17 ignored)
```

### P0-4 — economic-prv: one decision, one rerun
```
# after Leo merge-or-discard on P7 9c87b53:
cargo test --workspace   # under pinned rustup 1.98.1, workspace scope — owed since 2026-12-19 line
```

### P0-5 — theLiGI: blocked, nothing automatable
Unblock is exactly: Leo restores/provides the theMQL checkout **and**
decides daf repin (canonical 1.0.0 + drop daf-cache) or an L17
minimal-workspace cut. No stubs to be invented meanwhile.

## Dirty / preserve state (from 2026-12-26 audit, re-spot-checked)
135 own worktrees: 124 clean / 11 dirty, 0 stashes; ~185 finish packs
local-only. Finishing worktrees checked today are clean except mitred
`fd0f762` wt (2 untracked discard candidates). **Do not clean
anything** — discards are Human Gate H4.

## New since 2026-12-26 (noted, not conflated)
- 2026-12-29 engineering audit filed theDAF #73/#74 and theSix
  #18/#19 against **GitHub main**, not local finishing tips — new
  proof debt for the January list, not a change to local gate status.
- A concurrent 2026-12-29 directus fixes lane exists
  (`dec-streams-directus-fixes-2026-12-29/`, worktree only, no README)
  — in-flight, unverified here; its result may supersede P0-1's
  starting tip. Parent to reconcile before acting on P0-1.

## Human gates (Leo only — separated, nothing above crosses these)
- **H1 Execution-risk approval**: naming cloned-tree merge/build/test/run + bundle clone-verify for directus-rs union-3 and mitred `fd0f762` (wording already drafted in `directus-12-8-parity-complete-2026-12-26/lanes/union2.md`).
- **H2 Workflows permission**: grant the GitHub App `workflows` permission or push bundles/workflow files himself — blocks CI proof and theLiGI's own CI fix.
- **H3 Merge / push / publish**: all draft PRs (mitred #4/#5/#6, directus-rs #9/#10, theSix #16/#17, theDAF #69/#70/#71, economic-prv #12, theLiGI #8); mains untouched until Leo says so.
- **H4 Discard confirmation**: the 11 dirty worktrees / discard candidates in the 2026-12-26 audit.
- **H5 Decisions**: economic P7 merge-or-discard; theLiGI theMQL restore + repin/L17; theSix S1 API-shape calls; directus Studio definition, real IdPs, licence/OIG identity; MSRV raise.

## Limits
No tests/builds run; gate numbers are cited pack evidence with their
original scopes. After the execution-risk notice, no further git
processing of repo trees was done — ancestry beyond the snapshot in
`evidence/git-snapshot-2026-12-29.txt` rests on pack claims, labelled
as such. Evidence: `evidence/git-snapshot-2026-12-29.txt`,
`evidence/source-packs.md`.
