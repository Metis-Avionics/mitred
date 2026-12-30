# Gate D record format — amendment: disclosed-corpus snapshot (2026-12-30)

Amends the Gate D record format in
`~/workspace/metis/finish/bounty-loss-ledger-gates-2026-12-30/GATES.md`
and coordinates with the policy-engine enforcement being built by the
Rust-port lane (`rust-port-no-python-2026-12-30`: spec rules **be-1**
known-CVE corpus, **be-2** Gate D, **be-3** Gate C; candidate-evidence
JSON shape `submission_candidate{known_cve_corpus, gate_d, gate_c}`).

## Why

The known-CVE corpus has a proven blind spot: Turborepo #3750161 — the
original our #4329599 duplicated — has **no CVE and no GHSA**. It exists
only in HackerOne's disclosed-report record. A Gate D that searches only
the CVE corpus would pass that candidate again. The disclosed corpus is
therefore a co-equal prerequisite, not an optional extra source.

## Amendment

A Gate D record is **incomplete** unless `gate_d.search_evidence`
names, alongside the CVE-corpus snapshot, a **disclosed-corpus
snapshot** in the same shape as `known_cve_corpus`:

```json
"disclosed_corpus": {
  "sources": ["reddelexc/hackerone-reports public feed (bronze, byte-identical)",
              "verified seeds from signed-in HackerOne check"],
  "snapshot_date": "2026-12-30",
  "records_pulled": 15316,
  "gold_records_in_scope": 3668,
  "sha256_gold": "195d8570cc8beccf80f245a4bc9ba2f14342c637c15d73a0563dbe555690bfa3",
  "match_result": "MATCH | NO_MATCH",
  "nearest_report": {
    "report_id": "3884838",
    "similarity": 0.843,
    "differing_points": "candidate-only tokens: ambiguity, authenticity, data, insufficient, verification (weakness wording, not mechanism)"
  }
}
```

And the candidate record gains one provenance field, recorded on both
the candidate and its Gate D match output:

```json
"lead_source": "mitred-cycle | crossfyre:<engine> | manual"
```

**Gate D matching applies identically regardless of lead source.**
Crossfyre (and any engine) produces leads, never verdicts; provenance
is recorded for audit, never used to weight the similarity score or to
skip a leg. The matcher in this pack emits
`gate_d_matching=identical-regardless-of-lead-source` on every run.

## Mandatory wording (lower bound)

Every Gate D record that cites this corpus must carry the sentence:

> "The disclosed corpus is a lower bound: programmes disclose
> selectively, so absence of a match is not proof of non-duplication."

This is not boilerplate — it is measured. This snapshot's public feed
**omits both December originals** (#3884838, #3750161); they are in the
gold set only as verified seeds from the signed-in HackerOne check of
2026-12-30. 21 of the 57 in-scope programmes have **zero** feed rows
(`dataset/coverage.csv`). For those programmes a NO_MATCH result says
only "not in the disclosed lower bound" and the per-candidate live
HackerOne search leg of Gate D remains load-bearing.

## Freshness / staleness limit

- **Per-cycle re-pull is the operating rule:** every bounty cycle pulls
  a fresh snapshot before enumeration (same discipline as the CVE
  prerequisite, P1 in the max-coverage pack's
  `cycles/STANDING-PREREQUISITES.md`).
- **Hard limit Gate D tolerates: 30 days**, aligned with the Rust-port
  enforcement constants `be_cve_max_age_days = 30` and
  `be_gate_max_age_days = 30` — a Gate D record citing a disclosed
  snapshot older than 30 days is stale evidence and refuses at be-2,
  exactly as an expired CVE corpus refuses at be-1. A stale corpus
  silently re-opens the blind spot; the limit exists so it cannot age
  unnoticed.
