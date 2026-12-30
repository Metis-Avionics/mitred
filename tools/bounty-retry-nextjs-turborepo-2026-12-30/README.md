# Bounty retry — Next.js + Turborepo under Gates D and C (2026-12-30)

Leo's directive: retry both HackerOne targets as full mitred cycles with
the newly registered components and the new gates — AOT duplicate check
(Gate D) and confirmed-security-only classification (Gate C) — and, as a
prerequisite, pull the known-CVE corpus first and build the
known-vulnerability map (the Directus playbook).

## Plain verdict

**Zero submittable findings — and that is the gates working, with the
receipts to prove it.** Both December duplicates were re-derived by
enumeration and *reproduced on the current releases*, then killed at
Gate D before any submission: in December these exact two findings cost
two wasted submissions; this run they cost two ledger entries. Every
other silver candidate died at Gate D (known CVE/advisory/disclosed
report), at Gate C (real but not a confirmed security issue), or at
cross-check. Nothing was submitted. The human gate was never reached.

## Targets (fresh clones, current stable releases)

| Target | Pin | Note |
|---|---|---|
| Next.js | **v16.5.3**, `975316f4` | Same tag/commit as the December snapshot — current stable has not moved; the retry value is the new pipeline, stated plainly |
| Turborepo | **v2.11.18**, `53f83fe` | One patch above December's v2.11.17; fresh clone |

Scope: Vercel HackerOne programme, Tier-1 OSS, local code + local
harness only. No production Vercel infrastructure touched. Proofs are
non-destructive and minimal (dummy credential values in a local fixture).

## Prerequisite: known-CVE corpus + map

`evidence/corpus/CORPUS-RECORD.md` (sources, counts, snapshot date) and
`KNOWN-VULN-MAP.md`. Headlines: Next.js **84 advisories, 0 affecting
v16.5.3** (verified two independent ways); Turborepo **2 advisories**
(CVE-2026-45772, CVE-2026-45773, both fixed in 2.9.14) and **0**
advisories across all 107 workspace crates. The map steered enumeration
to adjacent variants of every dense cluster — all checked variants were
fixed in the target versions (code-level evidence in the map). Named
blind spot: the Turborepo strict-mode duplicate has **no CVE** — it lives
only in the H1 disclosed record, which is why Gate D treats that record
as a first-class corpus source.

## The funnels (the mitred improvement evidence)

### Next.js
| Stage | Count | Detail |
|---|---|---|
| Bronze leads (pattern enumeration, `src/enumerate.py`) | 2,803 (from 6,777 raw) | 18 surface classes; dataset `evidence/nextjs-bronze.jsonl` |
| Silver candidates reviewed | 10 new (N1–N10) + 27 December carryover | Register + records in `gate-records/GATE-RECORDS.md` |
| Killed at Gate D (duplicate/known) | 9 (N1–N9) + NC-N1 negative control | CVE/GHSA/H1 IDs logged per candidate |
| Killed at Gate C (not confirmed security) | December carryover verified-below-floor set (A2, C1, C4 et al.) | Classified engineering observations; Tier-1 pays High/Critical only |
| Killed at cross-check / refuted | N10 gap surfaces; remaining carryover | No hypothesis survived a second-method read |
| **Gold / submission-ready** | **0** | `drafts/` intentionally empty |

### Turborepo
| Stage | Count | Detail |
|---|---|---|
| Bronze leads | 1,512 (from 3,432 raw) | 16 surface classes; dataset `evidence/turborepo-bronze.jsonl` |
| Silver candidates reviewed | 5 (T-K1, T-K2, NC-T1, T2, T3) + December refuted-surface set | Spot re-verified on v2.11.18 |
| Killed at Gate D | 3 (T-K1, T-K2, NC-T1) | CVE-2026-45772, CVE-2026-45773, H1 #3750161 |
| Killed at Gate C | 2 (T2, T3) | Pre-privileged-attacker (gate 3) and performance/availability class respectively |
| **Gold / submission-ready** | **0** | |

### Negative controls — the headline metric
| Control | December outcome | This run |
|---|---|---|
| NC-N1 image cache key | Submitted → closed duplicate of #3884838 | Reproduced (unit collision, `evidence/nc-n1-hash-collision.log`; e2e PoC stands on identical commit) → **killed at Gate D** |
| NC-T1 strict-mode passthrough | Submitted → closed duplicate of #3750161 | Reproduced on v2.11.18 with control (task sees `TURBO_TOKEN`/signature key/`GITHUB_TOKEN` undeclared; non-wildcard secret filtered) → **killed at Gate D** |

**Duplicates caught AOT: 2/2.** Duplicates submitted: **0** (December: 2).

## What the new components/gates changed vs December

1. **Corpus-first (new prerequisite):** December enumerated blind. This
   run started from 84 + 2 advisories mapped by surface; every dense
   cluster's adjacent variants were checked *before* candidate promotion,
   so known-fixed classes never consumed PoC effort.
2. **Gate D:** December had no already-known check at all — the root
   cause of both losses. Now it is a recorded, evidence-bearing gate;
   both negative controls prove it fires on exactly the historical
   failure mode.
3. **Gate C:** December's register already *labelled* T2/T3-class items
   informally; Gate C makes the classification binding (T2/T3 killed
   with classes and lifecycles recorded, not just "likely Medium").
4. **Medallion discipline:** bronze (4,315 leads across both targets) →
   silver (15 candidates) → gold (0). Gold stayed empty because the
   gates refused to mint it — the quarantine/gold-lineage rule from the
   December programme applied to bounty work.
5. **Reproduction where it matters:** the two controls carry fresh
   reproduction + control evidence on current releases; candidates
   killed at Gate D on a *fixed* advisory carry code-level fix
   verification instead of PoCs — PoC effort is now spent only where a
   candidate is still alive.

## Calibration

- Counts above are this run's funnel on the named pins — evidence for
  these targets/versions only, no detection-rate claim.
- Prior corpus: 2 submissions, 2 settled duplicate losses (ledger).
  This run adds 0 submissions, 2 AOT-caught duplicates, 2 Gate C
  classifications. The AOT catch rate (2/2) is measured on the two
  controls Leo specified — it is not a general duplicate-recall claim;
  Gate D remains only as good as the disclosed record (the gates pack's
  caveat stands, and the Turborepo no-CVE case proves why the H1 record
  is searched alongside CVE DBs).
- Expected value of a further sweep on these pins: low. Both codebases
  show a year of deliberate, advisory-driven hardening; re-mine when
  versions move or a new advisory opens an adjacent surface.

## Ledger

Three entries appended to the canonical merged win/loss ledger
(`research-validate-extend-2026-12-30/win_loss_ledger_merged.jsonl`,
50 → 53 rows, `suppression_allowed=false` on all): per-target funnel
outcomes + the negative-control result. Copies in `ledger-entries.jsonl`
in this pack.

## Human gate

Nothing submitted, nothing drafted. If a future cycle produces a gold
candidate, Leo submits — that gate is unchanged and was not approached
by this run.
