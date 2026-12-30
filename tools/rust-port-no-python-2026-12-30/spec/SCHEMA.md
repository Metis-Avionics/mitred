# Machine-Readable Release Specification — Schema v1.1

> v1.1 (2026-12-30, Leo): adds the bounty-enforcement rule group (**be-1..be-3**) —
> the known-CVE prerequisite and Gates D/C as mechanical checker rules in the Rust
> checker (`policy-check-rs`), not prose. Everything else is schema v1 unchanged.

## Format choice: TOML — and why

**Chosen: TOML** (`<repo>.spec.toml` per repo + one org baseline `org-baseline.spec.toml`).

Justification, in order of weight:

1. **Ecosystem-native.** Every Metis-Avionics Rust repo already parses TOML at its root:
   `Cargo.toml`, `clippy.toml`, `tetanus.toml` (economic-prv already carries one), `theSix.toml`.
   A spec in TOML is diffable, reviewable and checkable with the tooling already in the repos.
2. **Stdlib-parseable.** Python ≥3.11 ships `tomllib`; Rust has `toml`/`serde` everywhere in the
   estate. The checker needs no third-party dependency to read its own law — the enforcement
   tool must not itself become a supply-chain surface.
3. **Comments allowed.** Waivers and rule rationale need human-readable justification *inside*
   the machine-readable file. JSON forbids comments; YAML allows them but its implicit typing
   (the Norway problem, sexagesimal numbers, anchor aliasing) makes it a poor fit for a
   fail-closed enforcement format. TOML's types are explicit and its grammar is small enough
   to audit.
4. **Deterministic.** A canonical TOML subset (no duplicate keys, sorted emission) hashes
   stably, which the Certificate of Release binds to.

## File layout

- `spec/org-baseline.spec.toml` — the org-level law: Power of Ten rules, policy/complexity
  evidence rules, maintenance & versioning policy. Applies to every Metis-Avionics repo.
- `<repo>.spec.toml` — per-repo file checked into each repo root: identity, applicability
  overrides (a rule may be marked not-applicable *only* with a recorded reason), and waivers.
  A repo file may **tighten** the baseline; it may never loosen it. The checker enforces this:
  a repo threshold weaker than baseline is itself a rule failure (`SPEC-INTEGRITY`).

## Schema

```toml
spec_version = "1.0"            # schema version of this file
[repo]
name = "theSix"
org  = "Metis-Avionics"
language = "rust"

[rules.pot-1]                   # one table per rule; ids: pot-1..pot-10, pe-1..pe-5, mv-1..mv-4
applies = true                  # false requires `reason`
# threshold overrides allowed only if >= baseline strictness

[[waivers]]                     # zero or more
rule = "pot-4"
reason = "..."                  # mandatory, non-empty
granted_by = "Leo"
expires = "2026-03-31"          # mandatory ISO date; expired waiver = rule evaluated normally
suppression_allowed = false     # mandatory literal; true is a spec-integrity failure
```

## Rule catalogue

### Power of Ten (Holzmann), Rust-adapted — decidability labelled honestly

| ID | Rule (adapted) | Decidability |
|---|---|---|
| pot-1 | Restricted control flow: no recursion; `unsafe` only inside ffi boundary modules | PARTIAL (recursion = direct self-call heuristic; unsafe placement MECHANICAL) |
| pot-2 | All loops provably bounded: no bare `loop {}` without an internal bound/break discipline | PARTIAL |
| pot-3 | No dynamic allocation after init: no `Box::leak`/`mem::forget`/unbounded `reserve` patterns | PARTIAL (named-pattern mechanical; general claim attestation) |
| pot-4 | Function length ≤ 60 lines | MECHANICAL (brace-matched body length) |
| pot-5 | Assertion density ≥ 2 per function on average (`assert!`, `debug_assert!`, `assert_eq!`, …) | MECHANICAL (density metric; per-function adequacy is a review matter) |
| pot-6 | Data declared at smallest scope | ATTESTATION-ONLY (no sound mechanical check exists; requires signed attestation in evidence) |
| pot-7 | Every fallible return checked: no silent `unwrap()`/`expect()` in non-test application code | PARTIAL (grep-mechanical proxy for clippy `unwrap_used` discipline) |
| pot-8 | Limited macro/preprocessor use: no recursive `macro_rules!`, bounded macro count | PARTIAL |
| pot-9 | Pointer discipline: no raw-pointer dereference outside ffi/`unsafe`-justified modules | PARTIAL |
| pot-10 | Compile warning-free with warnings as errors + static analysis clean | MECHANICAL via evidence: `#![deny(warnings)]` present **and** a scope-labelled clean clippy/check gate on the exact commit |

### Policy-engine rules driven by complexity-engine evidence (PE)

The policy engine may only promote or certify what the complexity engine evidences.
Each quantity carries its own calibration state; a missing quantity is a failure, never a skip.

| ID | Rule | Evidence required |
|---|---|---|
| pe-1 | Gate results present, current (bound to the checked commit), and scope-labelled | evidence manifest with per-gate scope + commit |
| pe-2 | Finding-policy records consistent: TP/FP/TN/FN rates per quantity, with privilege context and performance context recorded separately (Directus lesson: admin-only + performance-only ⇒ not a security TP) | policy records in evidence manifest (mitred-bearing repos); other repos: applicability=false with reason |
| pe-3 | Fail-closed behaviour: `suppression_allowed=false` in policy records; approval cannot waive missing evidence | policy records / DAG receipts |
| pe-4 | Complexity identity in candidate identity: complexity matrix is part of what a candidate *is*, not an annotation | mitred-bearing repos only |
| pe-5 | Corpus/policy consistency: corpus version, settled-negative count and learner state recorded and mutually consistent | mitred-bearing repos only |

### Bounty-enforcement rules (BE) — Leo's addition, 2026-12-30

The known-CVE prerequisite and Gates D/C are **checker rules**, enforced by
`policy-check-rs` exactly like certificate rules: fail-closed, blocking, and named
in the refusal. They apply when — and only when — the evidence manifest carries a
`submission_candidate` record; with no candidate in evidence the be-* rules
evaluate `NOT-APPLICABLE` (they govern submissions, not repo certification).

Candidate record (in the evidence manifest):

```json
"submission_candidate": {
  "target": "vercel/next.js",
  "candidate_id": "…",
  "known_cve_corpus": { "sources": ["…"], "snapshot_date": "YYYY-MM-DD",
                        "records_pulled": 1234, "match_result": "NO_MATCH", "matched_ids": [] },
  "gate_d": { "verdict": "NON-DUPLICATE", "checked_at": "YYYY-MM-DD",
              "search_evidence": { "sources": ["…"], "queries": ["…"],
                                   "nearest_prior": "…", "difference": "…" } },
  "gate_c": { "classification": "CONFIRMED_SECURITY", "classified_at": "YYYY-MM-DD", "basis": "…" }
}
```

| ID | Rule | Evidence required |
|---|---|---|
| be-1 | **Known-CVE prerequisite.** The target's known-CVE/advisory corpus was pulled *before* the attack (Directus playbook) and the candidate matches none of it. | `known_cve_corpus` with non-empty `sources`, ISO `snapshot_date` no older than `be_cve_max_age_days` (30), `records_pulled` > 0, `match_result = "NO_MATCH"` and empty `matched_ids`. A positive match is `FAIL`; a missing, malformed or expired pull is `UNPROVABLE` — both refuse. |
| be-2 | **Gate D — duplicate check, ahead of time.** | `gate_d.verdict = "NON-DUPLICATE"`, `checked_at` no older than `be_gate_max_age_days` (30), and `search_evidence` with non-empty `sources` and `queries` plus `nearest_prior` and `difference` statements. `DUPLICATE`/`UNRESOLVED` verdicts are `FAIL`; missing or stale evidence is `UNPROVABLE`. |
| be-3 | **Gate C — classification.** Only a confirmed security issue may be submitted as one. | `gate_c.classification` exactly `"CONFIRMED_SECURITY"`, `classified_at` fresh as be-2. Any other recorded classification (`SECURITY_FALSE_POSITIVE`, `PERFORMANCE_OPTIMISATION`, `ENGINEERING_OBSERVATION`, `VERSION_SPECIFIC_BEHAVIOUR`, …) is `FAIL`; missing classification is `UNPROVABLE`. |

A candidate whose be-* legs all `PASS` passes the enforcement leg; any `FAIL` or
`UNPROVABLE` leg refuses the candidate with that rule named in `blocking`, the
same mechanism as a certificate refusal. Regression fixtures (must refuse):
the two December HackerOne duplicates (#4329581 → be-2, #4329599 → be-2) and the
Directus collections-create case (→ be-3).

### Maintenance & versioning rules (MV) — Leo's addition, 2026-12-30

Maintenance is funded by Leo / Metis Avionics at his own cost (his stated commitment; no
figures are invented anywhere in this system). Maintenance is what keeps a certificate true.

| ID | Rule |
|---|---|
| mv-1 | **Semver discipline.** Every repo and every published crate carries a semantic version; breaking changes bump major, features minor, fixes patch. The version lives in `Cargo.toml` (workspace or crate) and nowhere contradictory. |
| mv-2 | **Certificates bind to exact versions.** A Certificate of Release binds (repo, commit SHA, spec version, checker version, crate versions, evidence hashes). Any change to any bound input **expires the certificate automatically** — it goes STALE, it is never silently extended. |
| mv-3 | **Re-verification cadence.** Re-verification is mandatory: (a) on every release, (b) on any dependency or security event touching the repo (advisory, grouped dependency update, CI security-lane failure), (c) at least once per quarter per repo even if nothing changed. A certificate older than its cadence window is STALE. |
| mv-4 | **Maintenance ledger.** Every verification/re-verification run is appended to the maintenance ledger (`maintenance-ledger.jsonl`) with: timestamp, repo, commit, checker version, verdict, and cost centre — recorded as `leo-self-funded` (Metis Avionics, at Leo's own cost, per his stated commitment). The ledger is append-only and hash-chained like the certificates. |

## Waivers

- A waiver names one rule, one repo, a reason, a grantor, and an **expiry date**.
- `suppression_allowed = false` is mandatory and literal in every waiver and every policy
  record. A waiver suspends a rule's *blocking effect* until expiry; it never deletes the
  finding, never hides it from the certificate, and never applies retroactively.
- Expired waiver = the rule is evaluated normally. Missing evidence is never waivable:
  waivers cover *known failures*, not *unknowns*.

## Fail-closed semantics

Every rule evaluates to exactly one of: `PASS`, `FAIL`, `UNPROVABLE` (evidence missing —
counts as FAIL for certification), `WAIVED` (failed but covered by an unexpired waiver —
printed on the certificate), `NOT-APPLICABLE` (only via spec, with reason).
A Certificate of Release issues **iff** no applicable rule is `FAIL`/`UNPROVABLE`.
