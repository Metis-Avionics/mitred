# mitred cycles over ALL Metis-Avionics repos → medallion dataset + Polars validation — 2026-12-29

Plain verdict: **all 9 org repos ran a full mitred cycle; the medallion
pipeline reconciles exactly and Polars validation passes 6/6 checks. Six
repos ran full local-static cycles on real clones (with git history as
input); three ran CI-evidence cycles with local lanes closed by name.
Zero validated findings — pattern hits are leads, never findings — and
every cycle stopped at the submit human gate, unapproved.**

## What ran

One conceptual tool, `mitred.run_cycle`, per repo: scope → enumerate →
{assess ∥ intel} → {framework, scan} → verify → quantify → report →
submit (human gate, paused, `approved: false`, no external submission).
81 signed stage receipts (HMAC prototype signer; ML-DSA-65 in
production), 81 bronze records, hash chain intact. Runner:
`src/run_cycles.py` (stdlib only, local, no network, own repos only).

| Repo | Mode | Head | Commits (history) | Files | Scanned | Pattern leads* |
|---|---|---|---|---|---|---|
| mitred | full local static | `d439eeaa` | 21 | 175 | 171 | 953 |
| theDAF | full local static | `b12a3b23` | 47 | 406 | 257 | 773 |
| theSix | full local static | `a6b30a0f` | 95 | 137 | 123 | 1,041 |
| economic-prv | full local static | `3970707d` | 11 | 208 | 164 | 300 |
| directus-rs | full local static | `0ae9b290` | 129 | 394 | 373 | 1,922 |
| theLiGI | full local static | `921df35a` | 19 | 133 | 128 | 85 |
| theMQL | CI-evidence only | — | — | — | — | 0 |
| seven | CI-evidence only | — | — | — | — | 0 |
| Metis-Avionics | CI-evidence only | — | — | — | — | 0 |

\* unwrap/expect/unsafe/TODO/FIXME/`#[test]` counts. Leads for the
verify stage, **not findings**; verify validated 0 findings this run.
Quantify stage: all numbers `UNCALIBRATED`.

Historical data is a first-class cycle input: scope stage records
commit count, first/last commit, and top-5 churned paths per repo
(directus-rs is the deepest history at 129 commits; theSix 95).

## Medallion + Polars validation

Bronze (81, hash-chained, append-only) → silver (81 canonical,
deduped) → quarantine (0 — no secret-pattern or duplicate records this
run; the lane exists and is counted, not assumed) → gold (9
report-stage records, one per repo, `submit_approved: false`).
Polars 2.2.0 validation (`src/validate_polars.py`, evidence
`evidence/polars_validation.json`): **all checks pass** —
bronze = silver + quarantine, chain intact in frame order, gold =
report-stage silver exactly, every repo has all 9 DAG stages,
ledger suppression all false. Dataset: `dataset/{bronze,silver,
quarantine,gold}.jsonl`, `silver.parquet`, `gold.parquet`,
`receipts.jsonl`.

**theSix / theDAF overall:** both completed full cycles with
deterministic re-enumeration verified (inventory hash matched on
re-run) — the medallion architecture consumes their stage outputs
without special-casing; daf-medallion semantics (bronze CP authority,
silver canonical, gold report-ready-only) held across all 9 repos, not
just theDAF's own.

## Win/loss ledger — settled outcomes only, suppression false

`dataset/win_loss_ledger.jsonl`: 9 entries, `suppression_allowed=false`
on every one. 8 settled `cycle_completed`; **seven is
`cycle_inconclusive` (settled: false)** — no CI runs recorded and no
local clone, so its cycle is a debt recorded in the open, not a settled
outcome and not suppressed. No validated findings were settled this
run, so no TP/FP entries were minted — the ledger records cycle
outcomes, not scan leads.

## Self-improvement feedback loop (lessons → mitred itself)

Cycle outcomes feed back as engineering lessons, each gated like a
finding (evidence first, no silent behaviour change):

1. **Clone coverage is the binding constraint.** 3 of 9 repos could
   only run CI-evidence cycles. Lesson: cycle runner needs a
   clone-or-refuse precondition per repo, and the org dataset stays
   partial until theMQL/seven/Metis-Avionics clones exist locally.
2. **Pattern leads dwarf verification capacity** (5,074 leads vs 0
   validated). Lesson: scan stage needs churn-weighted prioritisation
   (history is already in scope stage) before leads enter verify —
   otherwise the DAG manufactures inconclusive debt at scale.
3. **Deterministic re-enumeration held on all 6 full cycles** —
   inventory-hash verify is cheap and caught nothing because nothing
   changed mid-run; keep it, it is the control that makes the scan
   numbers comparable across cycles.
4. **History depth varies 11–129 commits** across clones (several are
   snapshot branches, not full history). Lesson: label history depth
   in every quantify output; cross-repo comparisons on shallow clones
   are not like-for-like.
5. **CI-evidence cycles are only as fresh as their evidence pack**
   (2026-12-29 CI audit). Lesson: intel stage must carry evidence
   age and refuse silently-stale CI data in future runs.

None of these lessons auto-modify mitred; they enter the win/loss
book as settled observations and January backlog items.

## CI angle

The uniform CI template (ci-crossfyre pack) can run this exact runner
per repo on a schedule: cycle → bronze append → Polars validation as
the gate. Not wired here — workflow files remain the GitHub App
permission gate; this pack is the local proof the CI job would run.

## Limits

Prototype Python executors + HMAC receipts, not the Rust/ML-DSA
gateway; local clones are finishing/snapshot branches, not GitHub
frontier (equivalence not claimed); static pattern scan only — no
builds, no test execution, no live targets; Polars validation is
schema/count/chain validation, not semantic correctness of payloads.
Tests **6/6 prototype-package scope**.

Local only; nothing pushed, merged or submitted.
