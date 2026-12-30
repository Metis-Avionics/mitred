# HackerOne disclosed-reports corpus — standing Gate D prerequisite

**Answer to Leo's question: yes, we pull HackerOne reports as well.**
Built 2026-12-30. The CVE corpus alone has a blind spot exactly where
the December loss occurred: the Turborepo strict-mode original
**#3750161 has no CVE and no GHSA** — it exists only in HackerOne's
disclosed-report record. This corpus is the sibling prerequisite to
the known-CVE pull (P1), and Gate D now requires both snapshots.

Tooling is Rust, std-only (`src/corpus_build.rs`, rustc 1.101.0) —
Leo's no-Python rule applies to this machinery too.

## Medallion (no bypass — bronze → silver → gold)

| Tier | Artefact | Rows | SHA-256 |
|---|---|---|---|
| Bronze | `dataset/bronze_feed_data.csv` — public feed, byte-identical, unmodified | 15,316 | `cf66c0bc331b8174494396d47daec6885c3995a105bb0071469114d1dd0caf47` |
| Silver | `dataset/silver_normalised.jsonl` — normalised (report id parsed from link, programme handle mapped from the 421-programme directory) | 15,316 | `8f0cad7489b5003de755f63b8cb45ea7fec4730a56258184a2e56c9d5f0c3a24` |
| Gold | `dataset/gold_matched_set.jsonl` — in-scope programmes only (Vercel + the 56 attackable-now candidates) + verified seeds | **3,668** (3,666 feed + 2 seeds) | `195d8570cc8beccf80f245a4bc9ba2f14342c637c15d73a0563dbe555690bfa3` |

Gold's acceptance conditions are silver's exit conditions, per Leo's
rule: normalised schema, programme handle resolved or explicitly
empty, report id numeric and deduped (gold is keyed by id in a
BTreeMap — a record with no silver parent cannot exist in gold by
construction; the two seeds enter gold only through the same Report
record shape, with their provenance in the `source` field).

## Sources and snapshot

- **Public feed:** `reddelexc/hackerone-reports` `data.csv` — the same
  feed vulntel's 14,650-report corpus is built from (vulntel, Dec 15
  snapshot: 14,650; this pull, 2026-12-30: **15,316 rows**, 430
  programme names). Pulled 2026-12-30; bronze stored byte-identical.
  (The feed repo's own scripts were not run — data file only.)
- **Verified seeds (2):** #3884838 and #3750161, from the signed-in
  HackerOne check of 2026-12-30 and the retry lane's gate records —
  title, state (Informative), submitted dates (2026-07-23 /
  2026-05-21), assets (vercel/next.js, vercel/turborepo).
- **Fields per record:** report id, programme + handle, title,
  weakness/CWE class (feed `vuln_type`), state, disclosed date, asset,
  URL, source. **Honest gaps:** the feed carries **no dates and no
  asset field**, and state is only "disclosed" — those fields are
  empty in silver rather than invented; dates/assets exist only on
  the seed rows, and asset is a match-time fingerprint leg, labelled
  as inferred where the feed is the source.

## Coverage — stated per programme, lower bound

`dataset/coverage.csv` covers all 57 in-scope programmes.
**36 of 57 have feed rows; 21 have zero** (including Anthropic,
Airtable, Circle, Chia, Databricks — absence flagged
`no-feed-rows`, never read as zero attention). Largest gold sets:
curl 693, Nextcloud 616, HackerOne 608, GitLab 257, Automattic 166.

**The headline coverage fact:** the public feed **omits both December
originals**. #3884838 and #3750161 are in gold only as verified seeds.
Disclosed ≠ all reports — programmes disclose selectively, duplicates'
originals can sit in states/feeds that public corpora miss, so:

> The disclosed corpus is a lower bound: programmes disclose
> selectively, so absence of a match is not proof of non-duplication.

That sentence is mandatory in every Gate D record citing this corpus
(see `GATE-D-RECORD-AMENDMENT.md`), and the per-candidate live
HackerOne search leg of Gate D remains load-bearing — the corpus
accelerates Gate D, it does not replace it.

## Matcher

`corpus_build match <gold.jsonl> <candidate.json>` — candidate
fingerprint = programme handle (hard filter) + title/weakness tokens
(Jaccard) + asset-token overlap (+0.25 weight) + exact-weakness match
(+0.15). Output: top-3 nearest reports with similarity, shared tokens,
and candidate-only tokens (the differing points Gate D records
require). Candidate provenance (`lead_source`: `mitred-cycle`,
`crossfyre:<engine>`, `manual`) is recorded on the match output;
**matching is identical regardless of lead source** — engines are
lead generators, never verdicts.

Validation (`validation/VALIDATION.md`, raw run in
`validation/VALIDATION-RUN.txt`): both December duplicates match their
originals as nearest reports — **#3884838 at 0.843, #3750161 at
0.679** — and an unrelated negative control stays below threshold at
0.250, with the asset-leg calibration caveat named.

## Refresh cadence

- **Per-cycle re-pull** before enumeration (standing rule, alongside
  the CVE pull in `STANDING-PREREQUISITES.md`).
- **Hard staleness limit: 30 days**, aligned with the policy-engine
  constants `be_cve_max_age_days` / `be_gate_max_age_days` in the
  Rust-port lane's spec — older snapshots refuse at be-2. Disclosures
  move daily (feed grew 14,650 → 15,316 in ~15 days), so a stale
  corpus silently re-opens the blind spot; the limit makes staleness
  a refusal, not a risk.

## Files

- `src/corpus_build.rs` — builder + matcher (build/run instructions in
  its header). Compiled binary `corpus_build` beside it.
- `dataset/` — bronze/silver/gold + `coverage.csv`.
- `validation/` — candidate fixtures (incl. the Crossfyre-provenance
  case), `VALIDATION.md`, `VALIDATION-RUN.txt`.
- `GATE-D-RECORD-AMENDMENT.md` — the record-format amendment for the
  policy-engine enforcement (be-2 leg): disclosed snapshot block,
  `lead_source`, mandatory lower-bound wording, 30-day limit.
