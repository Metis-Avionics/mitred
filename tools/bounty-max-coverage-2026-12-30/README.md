# Bounty Max-Coverage — Complete HackerOne Pull, Leo-Filter, theLiGI Ranking

Date: 2026-12-30. Status: **survey + filter + ranking complete; mitred cycles over the
top-ranked queue NOT yet run (0 cycled in this lane)** — the ranked queue below is the
input to that step. Nothing was submitted anywhere; submission remains Leo's human gate.

## Commercial-validation framing (Leo, 2026-12-30)

The evidence unit is **a paid, non-duplicate, confirmed finding on an under-competed
programme**. Duplicates and informatives on crowded programmes are the failure mode
being engineered out (both December Vercel submissions died that way — see
`bounty-loss-ledger-gates-2026-12-30`). Hence the ranking priority: **least-competed +
attackable-now + real bounty table = top of the queue.**

## 1. The complete pull — what "all" means here, with receipts

| Layer | Count | Source |
|---|---|---|
| Public HackerOne programmes with structured scope (the submittable directory) | **421** | This pull |
| …of which offer bounties | 203 | This pull |
| …of which are VDP / no bounty | 218 | This pull |
| …submission_state = open | 421 / 421 | This pull |
| In-scope assets across all 421 | 42,163 | This pull |
| Independent corroboration of the 421 total | **421** | vulntel.com directory (crawled 2026-12-30): "421 on HackerOne" |
| Independent corroboration #2 | **421** | bugbountytips.org: "421 on HackerOne" |

Pull method: HackerOne's programme directory is not exposed as a paginated public API
to unauthenticated callers; the pull uses the community mirror of HackerOne's own
directory data, `arkadiyt/bounty-targets-data` (refreshed from HackerOne every
30 minutes), snapshot commit `51fe7e409bc787c50cb63956532832bd22dc7db5`,
2026-12-30T11:35:00Z. Raw file saved verbatim as
`dataset/hackerone_data_raw.json` (18.5 MB); normalised forms in
`dataset/hackerone_programs.{json,csv}` — every programme: name, handle, URL, bounty
status, managed flag, submission state, full in/out scope with asset types, response
efficiency and programme timing stats where HackerOne publishes them.

**Where the pull stops — stated plainly.** HackerOne's marketing page
(`hackerone.com/bug-bounty-programs`, crawled 2026-12-30) additionally lists
security-page-only entries that are **not submittable programmes** — redirect pages
(e.g. Barracuda → Bugcrowd), legacy pages that accept no reports (e.g. cPanel),
email-only contacts (e.g. Avast), and test pages (e.g. `sec1337`, `h1111`). Those are
directory listings, not programmes with scope, and are excluded by definition, not
silently dropped. Private/invite-only programmes are not in any public directory and
cannot be pulled — and would fail Leo's "attack immediately" filter anyway. Within
the public, submittable directory, the pull is complete: 421/421, triangulated by two
independent aggregators reporting the identical total.

**Fields the directory does not publish** (absent, not zero): per-programme bounty
tables (only "offers bounties" + minimums on programme pages), invite-only flags, and
undisclosed-report volumes. See metric limits in §4.

## 2. Leo's filters over the complete pull

| Filter | Result |
|---|---|
| Surveyed | 421 |
| Excluded — no SOURCE_CODE or public-repo asset in scope (needs live target, accounts, email setup, hardware, or invite → cannot be attacked immediately by local code cycles) | 363 |
| Excluded — Shopify (Leo hard exclusion, stands) | 1 (`shopify`, 469 disclosed reports — would have been bottom-ranked anyway) |
| Reserved — Vercel (owned by the Next.js/Turborepo retry lane; coordination, not a filter fail) | 1 (`vercel`) |
| **Candidate set (attackable-now)** | **56** |
| …of which pay bounties (Tier 1) | 35 |
| …VDP / no bounty table (Tier 2 — a win validates less; no pay evidence) | 21 |
| Flagged validation-poor (no bounty AND no disclosed/scope-activity evidence — quiet could mean dead) | 13 |

Full exclusion list with per-programme reasons: `dataset/excluded_programs.csv`.
Candidate features: `dataset/candidates.json`.

## 3. Competition score — construction and limits

Per programme, from public signals only:

- **Disclosed reports** (vulntel's corpus of 14,650 disclosed HackerOne reports,
  crawled 2026-12-30) — the primary attention signal. Known for 29 of 56 candidates;
  the other 27 are **not in vulntel's disclosed set**, scored as 0 with an
  `disclosed_unverified` flag — absence from the disclosed corpus is *not* proof of
  zero attention (undisclosed reports are invisible by design).
- **Competition** = log10(1 + disclosed) / log10(1 + 702), normalised against curl
  (702 disclosed, the most-competed code programme). This value is also loaded into
  theLiGI as Topic **saturation** — theLiGI's own field semantics fit exactly.
- **Responsiveness** = HackerOne's published `response_efficiency_percentage`
  (neutral 0.5 fill where unpublished, flagged per programme in candidates.json).
- **Surface richness** = in-scope SOURCE_CODE + public-repo asset count (normalised, cap 6).
- **Initial score** = 0.45·(1 − competition) + 0.25·responsiveness + 0.20·surface + 0.10·pays_bounty.

**Limits, honestly.** (a) Disclosed counts lag and undercount real attention —
researchers compete on undisclosed surfaces too. (b) A zero-disclosed programme may
be untouched *or* dead/broken (no triage, no payments) — that is why validation-poor
is a separate flag, not a ranking boost. (c) Bounty *tables* (severity → amount) are
not in the directory data; "real bounty table" is verified per programme at cycle
time, before any finding work. (d) Programme age is not in the dataset; scope-addition
recency (vulntel) is used as the liveness proxy instead.

## 4. theLiGI knowledge graph + ranking + reranking

Built and run with the **real theLiGI crates** from the local clone
(`finish/theLiGI`, unmodified), consumed by path from the harness in
`ranking-harness/` (source included; build artefacts removed):

- **Graph** (`theligi-graph`): 137 nodes / 808 edges. Node kinds: 56 programmes,
  shared asset-type nodes, shared GitHub repo-org nodes, and signal nodes
  (`pays_bounty`, `responsive_75plus`, `scope_active_2025plus`, `validation_poor`,
  `disclosed_unverified`). Edges programme↔shared-node, both directions.
  `theligi-graph` BFS from the first programme reaches all 137 nodes — the graph is
  fully connected through shared structure, as designed.
- **Initial ranking** (`theligi-topic::rank::rank`, theLiGI's real ranking function):
  sorts candidate Topics by `relevance_score` (= initial score), with competition
  loaded as `saturation`.
- **Reranking**: ⚠️ **theLiGI has no rerank component in this clone** (grep `rerank`
  across all crates: 0 hits), and its SPARQL executor is a stub (established
  2026-12-30 demo). The rerank is therefore **harness code, labelled substitute**,
  using only theLiGI graph primitives (`Graph::neighbors`, 2-hop):
  `reranked = initial · (1 − 0.35·crowding) · (1 + 0.05·liveness) · (1 − 0.10·validation_poor)`,
  where *crowding* = mean saturation of other programmes sharing the programme's
  asset-type / repo-org / signal nodes. All inputs, both rankings, and per-programme
  factor strings are in `dataset/ranking.{json,csv}`.

### Top of the queue — Tier 1 (pays bounty), reranked

| # | Programme | Init # | Disclosed | Why here |
|---|---|---|---|---|
| 1 | Arc (`arc-bbp`) | 1 | 0 unverified | Circle's Arc chain repos in scope, 96% response efficiency, uncrowded neighbourhood |
| 2 | Circle (`circle-bbp`) | 3 | 0 unverified | 30 code assets (circlefin org), 92% response efficiency |
| 3 | Chia Network | 2 | 0 unverified | chia-blockchain + related repos, 93% response efficiency |
| 4 | Plaid | 5 | 0 unverified | plaid org SDK repos, 79% response efficiency |
| 5 | Spotify | 4 | 0 unverified | Backstage source + SDKs in scope — big surface, but API-asset cluster is crowded (0.57) |
| 6 | Exodus | 6 | 3 known | Only 3 disclosed — genuinely quiet for a paying programme; scope active 2026-10 |
| 7 | Tools for Humanity | 7 | 4 known | worldcoin org in scope, 4 disclosed, scope active 2026-12 |
| 8 | OKG (`okg`) | 10 | 0 unverified | 97% response efficiency |
| 9 | Anthropic | 9 | 0 unverified | anthropics org in scope, 97% response efficiency |
| 10 | Airtable | 11 | 0 unverified | airtable.js SDK + repos, 91% response efficiency |

Full 56-programme table: `dataset/ranking.csv`.

### Where reranking changed the order — and why (the rerank delta as evidence)

13 of 56 programmes moved ≥5 places; graph structure, not features, caused every move:

- **Validation-poor VDPs sank**: Nebius AI VDP 8→18, Epic Games VDP 22→30, DailyPay
  VDP 27→35, Redis VDP 28→34 — high initial scores (zero disclosed = "no competition")
  corrected by the graph's validation-poor signal. This is Leo's dead-programme trap
  being caught mechanically.
- **Crowded-but-live programmes partially recovered**: Cloudflare 33→25, WordPress
  34→26, Coinbase 35→27, Kubernetes 30→24 — heavy disclosed counts crushed their
  initial scores, but the liveness signal (scope additions in 2025–26) and
  mid-crowding neighbourhoods lifted them back. Still below the quiet tier — correct:
  they are competed on, just not dead ends.
- **Quiet paying programmes held the top**: the top 5 are unchanged in membership —
  reranking's value here was *defensive* (keeping VDP mirages out), not discovery.
- **curl finishes last (56/56)** — 702 disclosed, VDP, no bounty: the anti-target
  under Leo's priority, and both rankings agree.

Honest read on theLiGI's value from this run: the graph layer earned its keep exactly
once removed from the features — the validation-poor and crowding corrections are
*relational* facts (who shares your cluster, which signals you touch) that the flat
feature score cannot express. The thin part is also on record: theLiGI's own `rank()`
is a single-key sort, and there is no native rerank — the rerank arithmetic is ours,
running on theLiGI's graph primitives.

## 5. What has NOT happened yet

> **Addendum 2026-12-30 (later the same day): the cycles have now run.**
> All Tier-1 top-10 programmes in the reranked queue were cycled (Arc,
> Circle, Chia, Plaid, Spotify, Exodus, Tools for Humanity, OKG,
> Anthropic, Airtable) under standing prerequisites P1–P5: **0 survivors,
> 0 submissions**. Full record: `cycles/CYCLES.md` and the per-programme
> subfolders under `cycles/`; the ledger close-out entries are appended
> to `ledger-entries.jsonl`. The section below stands as the state at
> survey completion.

- **Programmes surveyed: 421. Passed Leo's filters: 56. Actually cycled: 0 (at survey time; 10 after the addendum above).**
  The mitred-cycle step over the top of this queue (enumerate → reproduce+control →
  cross-check → Gate D → Gate C → submission-ready draft) is the follow-on; Vercel is
  already owned by the retry lane. Per-programme bounty-table verification happens at
  cycle start (§3 limit c).
- Nothing submitted; nothing tested against any live target; all work so far is
  public-directory data and local code only.

## Files

- `dataset/hackerone_data_raw.json` — verbatim directory pull (source snapshot)
- `dataset/hackerone_programs.{json,csv}` — all 421 programmes, normalised
- `dataset/excluded_programs.csv` — 365 excluded/reserved, each with its reason
- `dataset/candidates.json` — 56 candidates with features, scores, flags
- `dataset/ranking.{json,csv}` — both rankings, deltas, per-programme factor strings
- `ranking-harness/` — Rust harness source (theLiGI by path, unmodified)
- `ledger-entries.jsonl` — win/loss ledger entries for this lane
