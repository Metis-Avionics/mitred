# mitred bounty cycle — Chia Network (chia_network) — 2026-12-30

**Result: 0 survivors. Nothing submitted (human gate — Leo submits). Cycle stopped at verify/Gate D/Gate C: every lead died, each with a named reason.**

Standing prerequisites applied this cycle: (1) known-vulnerability map pulled BEFORE enumeration
(Directus playbook) — `known-vuln-map.md`; (2) Crossfyre as lead-generation input — attempted,
blocked, named in `crossfyre/README.md`; (3) Matchgorithm adjudication (hard feasibility →
SoftMax/GD/boosting → theLiGI rank + graph rerank) — demonstrated as a labelled DRY RUN on a
gated-out candidate in `dry-run/`, since no candidate survived.

## Funnel
| Stage | Count |
|---|---|
| Repos cloned (depth 1) | 6 / 6 — chia-blockchain `1318d9c8a7a6129fd0d871da2bd7e4b0b34f0a22`, chia-blockchain-gui `c89dc69b6752ad5bb52f4725b8d4c37cd7bf68bc`, chia_rs `83ce0be6ef291ae8a12be4daee8c7f7bba518f9e`, chiapos `95a499692bf75c5fe3bc9ee3251beb21f45157a9`, chiavdf `71411a43cd4e96a466f445c02d4cabbe51218519`, clvm_rs `59134619e1583cb76b40f230b9450bcbf9780d28` |
| Files inventoried | 4,472 |
| Pattern leads generated (raw pattern hits, enumerate.json) | 16,809 across 9 pattern classes |
| Lead classes deep-triaged | 6 (L1–L6) |
| Candidates promoted | **0** |
| Kills at verify (no source→sink story / hardened surface) | L3 chiavdf, L4 clvm_rs panics, L5 chiapos, L6 DataLayer paths |
| Kills at Gate D (DUPLICATE) | L1 RPC-auth class → CVE-2026-3192 + CVE-2026-3193/GHSA-4g2q-86h2-35w4 + CVE-2026-3194; L2 CAT1 → CVE-2022-36447/GHSA-pvjg-jwp3-mrj5 |
| Kills at Gate C | L1 also: by-design/engineering observation (vendor rejection on record; mTLS CERT_REQUIRED + localhost default in current code) |
| Survivors / submission drafts | **0** — `drafts/` empty by design |

## Verification notes (honest limits)
- Python reproduction: not run — chia package not installed in this sandbox; full `install.sh -d`
  exceeds the cycle's module-scoped resource limits. L1/L2 kills rest on code inspection + the
  vendor/NVD record, which are decisive for those classes.
- clvm_rs control test run: attempted twice, no results produced (1: /tmp tmpfs ENOSPC at compile;
  2: >500 s budget, still compiling dev-deps). No test outcome is claimed anywhere in this cycle.
- chiavdf C++ harness: not built — no gmp dev headers in sandbox; verifier surface is bounds-checked
  + regression-covered on inspection (verifier.h exact-length/range/null checks).
- No connection to Chia mainnet/testnet/peers was made at any point. Local code only.

## Known-vuln map steering (what it changed)
- RPC-auth enumeration weight collapsed immediately: the class is triple-CVE'd and vendor-rejected.
- CAT1 ideas killed on sight (CVE-2022-36447); CAT2/primitives remain the live adjacent surface —
  no defect found there this cycle.
- chia_rs / clvm_rs / chiapos / chiavdf have zero known advisories; enumeration went there, found
  hardened or unreachable surfaces only.

## Crossfyre funnel (detail: crossfyre/README.md)
Pin v0.1.50 verified: sha256(SHA256SUMS) = `d72616d429ca2b47b9f1110a5b3c4ddc3f4243b75ca8b64325dfc53f3b5075e5` (template org pin unset; observed pin recorded, none invented). Tarball OK against sums.
**All five engines NOT RUN** — blockers: (1) `extension install` refuses v0.1.50 (release is 0.1.54, demands `crossfyre update`; updating would break the pin — failed closed); (2) daemons refuse to run as root (dguard: database "not made or started as root"; sandbox has no usable non-root user). Per-engine: toolmark 0 leads / 0 survivors, plessor 0/0, voyage (active-only) 0/0, doorward (parked) 0/0, ambulo (parked) 0/0. **Programme leads from Crossfyre: 0, claimed as 0.**

## Matchgorithm dry run (detail: dry-run/matchgorithm/ranking.json; draft: dry-run/DRAFT-L1-DRYRUN.md)
- Candidate feasibility (hard constraints, exact check): 6 candidates in, **6 INFEASIBLE excluded, 0 feasible** — the layer working as designed; L1 taken as the dry-run subject, verdict unchanged.
- Variants: 64 Monte-Carlo variants of L1 (presentation only; evidence block fixed). Variant-level
  feasibility (evidence invariance + banned-claim scan): 64 feasible, 0 excluded.
- Performance model: features = triage clarity, impact legibility, reproduction completeness,
  dup-differentiation sharpness. Corpus 16 entries (11 observed workspace outcomes + 5
  programme-criteria archetypes; chia disclosed = 0 — **survivorship caveat: no Chia-disclosed
  outcome corpus exists; feature values are author rubric scores, prototype scope**).
  Train 11 / held-out 5. **Held-out error: 0.40 before fitting → 0.00 after gradient descent →
  0.00 after boosting.** It decreased at GD; boosting added nothing further on this tiny held-out
  set — recorded as-is, not dressed up.
- Selection: exact argmax over feasible variants after real theligi-topic `rank()` + graph-primitive
  rerank (harness substitute, labelled; graph 68 nodes / 240 edges, BFS reach 64). Winner: variant 6,
  margin over runner-up 0.00136 (thin — recorded). Divergence noted: variant 24 had the highest
  SoftMax probability (0.994) but the crowding penalty in the rerank dropped it to 5th, and `rank()`
  alone placed the eventual winner 59th — the rerank, not the model, decided this dry run.
- Winner draft is watermarked DRY RUN and lives only in `dry-run/`. Never submitted.

## Files
verification.md · known-vuln-map.md + corpus/ · enumerate.json · gate-records/ (L1, L2, L3–L6) ·
crossfyre/ · dry-run/ · ledger.jsonl · clones/ (6 repos, depth 1)
