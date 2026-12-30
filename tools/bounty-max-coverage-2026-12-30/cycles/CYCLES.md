# Bounty Max-Coverage — Cycles over the Reranked Queue

Date: 2026-12-30. **All Tier-1 top-10 programmes cycled** (rerank order):
Arc, Circle, Chia Network, Plaid, Spotify, Exodus, Tools for Humanity,
OKG, Anthropic, Airtable. **Survivors: 0 of 10. Submissions: 0 — the human
gate held everywhere; every `drafts/` is empty by design.** Queue positions
11+ (Omarchy next) were **not** run — the run stopped at the top 10, as
briefed. Per-programme detail lives in each programme's subfolder
(`verification.md`, `known-vuln-map.md`, `enumerate.json`, `gate-records/`,
`crossfyre/`, `dry-run/`, `ledger.jsonl`).

Standing prerequisites P1–P5 (`STANDING-PREREQUISITES.md`) were applied:
P1 known-vuln map in all 10; P2 Crossfyre lead-gen attempted in all 10
(results below); P3 Rust machinery (two flagged exceptions, both
target-verification artefacts, not pipeline machinery: Plaid's pre-directive
Python enumeration snippet, Anthropic's Python ANT-1 reproduction script);
P4 MC variants + theLiGI ranking and P5 matchgorithm layering ran as dry
runs in all 10 (no survivors existed to run them on live).

## Per-programme funnels

| # | Programme | Scope verified | Cloned | Leads | Candidates | Killed at Verify | Killed at Gate D | Killed at Gate C | Survivors |
|---|---|---|---|---|---|---|---|---|---|
| 1 | Arc | ✅ page (crawl 2026-12-23); Signal ≥3.0 constraint | 3 repos, 1,758 files | 12,806 raw, ~75 deep-triaged | 1 (ARC-1) | 3 classes (already-fixed / out-of-scope) | 1 — ARC-1 DUPLICATE/vendor-known | 1 — ARC-1 (same candidate) | **0** |
| 2 | Circle | ✅ page (crawl 2026-12-23), $150–$5,000 | 6 repos | 42 class-checks (39 surface-only — execution block) | 1 (SUI-1) | — | 0 (NON-DUPLICATE prelim.) | 1 — SUI-1 privileged-by-design | **0** |
| 3 | Chia | ✅ page (crawl 2026-12-23), $250–$10k + $25–50k tier | 6 repos, 4,472 files | 16,809 raw, 6 classes deep-triaged | 0 | 4 classes | 2 classes (RPC-auth CVE-2026-3192/93/94; CAT1 CVE-2022-36447) | 1 class (RPC-auth, by-design) | **0** |
| 4 | Plaid | ✅ page (crawl 2026-12-23), $150–$15,000 | 5 repos, 5,652 files | 223, all triaged | 0 | 6 lead groups (SDK cores are closed binaries/CDN, absent from repos) | — (not reached) | — (not reached) | **0** |
| 5 | Spotify | ✅ pages (crawl 2026-12-23/16); tier amounts not retrieved (table URL 404) | backstage, 13,221 files | 426 pattern hits | 7 | 4 (fixes present at HEAD) | 5 (CVE/GHSA IDs logged) | 2 (1 UNRESOLVED eng. obs., 1 eng. obs.) | **0** |
| 6 | Exodus | ⚠️ live fetch FAILED; corroborated via dataset + 2026-12-15 capture | 2 of 7 assets (1 partial) — execution-risk stop | 5 | 0 | 3 | 2 (vendor-acknowledged / programme-known) | (EXO-1 also Gate C) | **0** |
| 7 | Tools for Humanity | ⚠️ live fetch FAILED; search-index + 2 mirrors, up to $25,000; firmware IN scope | 8 repos, 2,794 files | 2,681 hits, 7 surfaces deep-triaged | 1 (TFH-1) | 7 surfaces (sound at trace level) | 0 (TFH-1 NON-DUPLICATE) | 1 — TFH-1 vendor-intentional legacy compat | **0** |
| 8 | OKG | ⚠️ live fetch FAILED; 3 mirrors + dataset, up to $30,000 | go-wallet-sdk, 1,558 files | 125 hits | 6 | 4 | 0 — **C1 Gate D UNRESOLVED** (rate-limited source) | 1 (C4 eng. obs.); C1 gated out unresolved | **0** |
| 9 | Anthropic | ⚠️ live fetch FAILED; policy text + 2 mirrors; org-asset determination recorded; MCP org OUT of scope, untouched | 6 repos, 10,272 files | 2,267 stored | 2 (ANT-1, ANT-2) | 2 (ANT-1 **executed** repro: all escapes refused at HEAD; ANT-2 fix transport-wide) | both duplicate-class | ANT-1 no-vuln-at-HEAD | **0** |
| 10 | Airtable | ⚠️ direct fetch FAILED; indexed policy + 2 mirrors, $200–$3,500 | 2 repos, 79 source files | 241, all triaged | 0 | 11 kill groups (both known CVEs fixed at HEAD, variants closed; MCP CLI hardened) | — | K1 eng. observation | **0** |

**The one confirmed reproduction of the run** — ARC-1 (arc-remote-signer
v1 unauthenticated signing, CWE-862): reproduced locally with clean
controls, then killed at Gate D (vendor-known; the v2 watermark protocol
is the shipped remedy) and Gate C (version-specific behaviour). A real,
reproduced bug that the gates correctly kept out of the submission queue.

**The one live-but-blocked candidate** — OKG C1 (Tron `VerifyMessage`
panics on <65-byte signatures; sibling chains all length-check): not a
duplicate on any checked source, but Gate D is UNRESOLVED (GitHub
Advisory API rate-limited) and the delivered Go reproduction harness is
unexecuted (execution-risk block on the clone). C1 is open debt, not a
kill and not a survivor.

## Crossfyre per-engine funnel (P2)

Toolchain pin v0.1.50 verified identically in every lane that downloaded
it: tarball sha256 `e46935bc…f63805f7` matches the release SHA256SUMS;
sums-file sha256 `d72616d4…b5075e5` recorded as the observed pin (org pin
unset in the template — invented nowhere). **Programme leads from
Crossfyre: 0 across all programmes and all engines** — no in-scope
target in the top 10 has a serveable loopback HTTP surface, so every
actual run was fixture-mode (toolchain-contract exercise), and fixture
output was never presented as programme leads.

| Engine | Ran (fixture) | Partial | Not run — blocker |
|---|---|---|---|
| toolmark | Circle, Plaid, OKG, Anthropic | — | Spotify (tarball truncated → verification failed closed), Chia (extension-install refuses pin), Arc/Exodus/Airtable (execution-risk block on binaries), TFH (root/postgres/tmpfs) |
| plessor | Circle, Plaid, OKG, Anthropic | — | same as toolmark |
| voyage (active only) | OKG | Circle (probe OK, wordlist scan 150 s timeout) | Plaid + Anthropic (**sandbox drops loopback UDP replies**; voyage is UDP-first, no TCP-only option), others as toolmark |
| doorward (parked) | Circle, Plaid, OKG, Anthropic | — | others as toolmark |
| ambulo (parked) | Anthropic (probe) | Circle + Plaid (probe OK, wordlist scan hung/timeout) | others as toolmark |

Per-engine programme funnel, all engines, all programmes:
**leads 0 → triaged 0 → survivors 0.** Engine lead quality is therefore
unmeasured on programme targets (no programme leads existed to measure);
on fixtures, toolmark's fingerprinting matched planted ground truth
exactly (Plaid fixture) and plessor returned only true header-hygiene
findings — contract-level evidence, labelled as such. One coverage gap
worth recording: plessor has no template for toolmark's version-inferred
CVE leads ("not checked — no template checks it").

Correction to a sibling observation in the Plaid Crossfyre README: the
truncated ~31 MB tarball in /tmp was the **Spotify** lane's failed
download (already correctly reported there as failed verification), not
Chia's — Chia's own toolchain copy is the full 75,982,518 bytes and
verifies. No record in the pack actually disagrees.

## Matchgorithm dry runs (P4+P5, prototype scope)

No survivors existed, so the machinery ran as labelled dry runs on one
gated-out candidate per programme (watermarked, verdicts unchanged).
Hard layer (CP-SAT-shaped feasibility): every dry-run candidate recorded
**INFEASIBLE** at candidate level — the layer working as designed.
Variant-level evidence-invariance exclusions ranged 0/120 (TFH) to
41/120 (Arc, all qualifier-loss) and 14/48 (Plaid, genuine generator
inflation defects caught).

Held-out error (before fitting → after gradient descent → after
boosting), per programme, small held-out sets (n=5–10), survivorship
caveat throughout (disclosed outcomes only):

| Programme | Before | GD | Boosting |
|---|---|---|---|
| Arc | 0.60 | 0.00 | **0.60 — regressed** |
| Circle | 0.40 | 0.10 | 0.10 (tie) |
| Chia | 0.40 | 0.00 | 0.00 (tie) |
| Plaid | 0.5556 | 0.0000 | 0.0000 (tie) |
| Spotify | 0.500 | 0.000 | 0.000 (tie) |
| Exodus | 0.60 | 0.20 | 0.20 (tie) |
| Tools for Humanity | 0.50 | 0.00 | **0.50 — regressed** |
| OKG | 0.500 | 0.000 | 0.000 (tie) |
| Anthropic | 0.5556 | 0.0000 | 0.0000 (tie) |
| Airtable | 0.5556 | 0.0000 | 0.0000 (tie) |

**Settled read:** gradient descent decreased held-out error in 10/10 dry
runs; **boosting never improved on gradient descent** (8 ties, 2
regressions). Winner margins were frequently ~0 (top ties/clusters) —
reported per programme, not hidden. These are presentation-ranking
heuristics on tiny corpora, not triage-outcome predictors.

## Where the run stopped, and what is owed

- **Stopped at:** Tier-1 top 10 complete; positions 11+ not started.
  Zero survivors means zero submission drafts for Leo — the commercial-
  validation evidence unit (a paid, non-duplicate, confirmed finding)
  was **not** produced by this run. What the run did produce: 10
  gate-disciplined negative results, one confirmed-reproduction duplicate
  (ARC-1), and one live unresolved candidate (OKG C1).
- **Systemic blockers (affect most lanes):** (a) runtime execution-risk
  checks on cloned/downloaded content barred execution in 6 of 10 lanes
  — most verification is code-traced, and OKG C1's harness + Circle's
  deep triage + Exodus's remaining 5 assets are blocked on it; (b) the
  browser service failed for 5 of 10 live page fetches (Exodus, TFH,
  OKG, Anthropic, Airtable) — those scopes rest on mirrors/indexed text
  and need a live re-read before any submission decision; (c) GitHub
  Advisory API rate limits left Gate D sources UNRESOLVED for Plaid,
  OKG, Chia (partial) — authenticated re-runs owed.
- **Leo-gated items:** Arc's Signal ≥ 3.0 eligibility (account signal
  unverified); the Crossfyre org sums pin (template owner); any
  re-run in a cleared environment for the execution-blocked work.

## Swarm widening lane — landed 2026-12-30

The widening lane re-examined all 365 excluded rows: **17 RE-ENTRIES** with
concrete in-scope public code the first filter missed, 348 stays-excluded
with reasons (Shopify/Vercel among them, per standing rules). Full record:
`cycles/widening/WIDENING.md`, `reentries.json`, `stays-excluded.csv`.

Strongest re-entries (README §3 score, vulntel basis): Files.com 0.9950
(surface-driven — flagged), Stripe 0.9575, MongoDB 0.9425, Bitwarden
0.8950, Semtech 0.8600. **Coordinator correction applied before cycling:**
the local disclosed corpus shows real attention the vulntel-basis scores
hide (Tor 53, Stripe 26, Elastic 14, GoCD 14, PayPal 13, Bitwarden 11
disclosed) — re-entries are not untouched programmes. Epic Games (paid
record) merges into the epicgames-vdp candidate (same EOS SDK) — not
double-queued. First-filter miss patterns: instruction-text blindness,
type-keyed (not substance-keyed) filtering, named-product blindness; ~20
keyword hits were correctly NOT re-entered (live services misread as code).

Two re-entry cycle lanes dispatched: reentry-a (files, stripe, mongodb,
bitwarden, semtech, paypal, elastic, notion) and reentry-b (3cx,
ping_identity, formassembly, finnair_vdp, hyland, gocd, tor, bose_vdp).

## ⛏ SURVIVOR — OKG C1 cleared all gates on retry (2026-12-30)

**The swarm's stop condition fired: first survivor.** OKG
`okx/go-wallet-sdk` @ `89c5153f4669b0d81658b37bae902b62d495d574` — Tron
`VerifyMessage` / `VerifyMessageWithAddress` / `VerifyMessageV1` panic on
signatures hex-decoding to <65 bytes (no length check; sibling chains in
the same repo all length-check).

- **Gate D retry → NON-DUPLICATE.** OSV (4 queries, 0 vulns), deps.dev
  (43 tron versions, 0 advisoryKeys), Snyk (none), GitHub code/issue
  search (no fix, no discussion), local disclosed corpus (0 hits in
  34,359 records), HackerOne disclosed search (negative), NVD (none).
  Named failing source kept on record: repo-scoped GitHub Advisory REST
  still HTTP 403 rate-limited; the verdict rests on the Advisory
  Database's global content as mirrored by OSV + deps.dev, and is
  revisitable. Full table: `cycles/okg/gate-records/C1-tron-verify-panic.md`
  addendum.
- **Harness EXECUTED-CONFIRMED** via the sandboxed runner: all 9 short
  cases panicked (0/1/62 bytes × 3 functions), 65-byte control did not.
  Output: `cycles/okg/harness/execution-output-2026-12-30.txt` (caveat
  recorded: the "64-byte" comment case decodes to 62 bytes).
- **Gate C → CONFIRMED_SECURITY** (low severity, availability,
  CWE-248/754). P4/P5 survivor run: 48 variants, facts fixed; P5 exact
  selection picked V39 (theLiGI rerank saturated in a tie); held-out
  error 0.4286 → GD 0.0 → boosting 0.0 (no further decrease).
- **Draft (local only, private programme, NOT submitted, NOT disclosed):**
  `cycles/okg/drafts/C1-tron-verify-panic-submission-draft.md`. Leo
  submits — human gate unchanged. **Time note for Leo: OKG policy
  requires reporting within 24h of discovery; the executed confirmation
  is dated 2026-12-30.**
- Residual open debt on OKG: direct live read of hackerone.com/okg still
  owed (scope is mirror-corroborated).

## Swarm state at survivor stop (2026-12-30)

Per Leo's stop rule, the remaining parallel lanes (batch 2 positions
11–18; swarm lanes 19–26, 27–34, 35–42, 43–56; re-entry lanes a/b) were
STOPPED when C1 survived. Their partial on-disk work is preserved in
`cycles/` and is labelled partial — no funnel results are claimed for
them. The widening lane completed before the stop (see above): 17
re-entries queued, 2 re-entry lanes dispatched but stopped partial.
Expected-value accounting: 10 programmes fully cycled in round 1
(0 survivors, 1 confirmed-reproduction duplicate ARC-1, 1 live candidate
OKG C1) + OKG retry = **1 survivor from 11 programme-cycles**; observed
funnel — candidates promoted 11 across round 1, gate-killed 10, survivor
1 (the carried candidate). No aggregate strike percentage is quoted:
the sample is small and class-skewed, per the qualitative-accounting rule.

## Batch 2 (positions 11–18) — funnels landed before the survivor stop

The batch-2 lane completed per-programme artefacts for all 8 programmes
before the stop; the earlier swarm-state note is corrected accordingly —
these funnels ARE claimed, from the per-programme records:

| # | Programme | Outcome |
|---|---|---|
| 11 | Omarchy | Clone completed (8,198 files), then execution-risk stop barred processing. OMA-1 docker-group class killed at Verify (fix at HEAD) + Gate D duplicate-class; chown variant UNRESOLVED, gated out. 0 survivors. Tags: execution_blocked, duplicate_rich |
| 12 | HackerOne (security) | SKIP-WITH-REASON: sole code asset (react-datepicker) is bounty-ineligible; all paying surfaces are live hosts. 0 candidates. Tags: mirror_only_scope |
| 13 | MoonPay | Enumeration BLOCKED (org listing + execution-risk stop); org-wide surface rich/open, Gate D corpus sweep still owed. 0 candidates — environment outcome, not a surface verdict. Tags: execution_blocked, rich_open_surface |
| 14 | Databricks | SKIP-WITH-REASON: only public code asset is no-bounty; paying surfaces are the hosted product. Tags: mirror_only_scope |
| 15 | TRON DAO | Richest table in batch ($100k Critical) but field publicly worked over (public TVM disclosure + Dec-2026 third-party audit, 3 HIGH + ~13 lower, in-scope areas); 4 classes pre-killed at Gate D from the P1 map; clone interrupted by execution-risk stop. 0 candidates. Tags: duplicate_rich, execution_blocked |
| 16 | Privy (Bounty) | SKIP-WITH-REASON: policy requires live E2E PoC and declares source observations bounty-ineligible. Tags: mirror_only_scope |
| 17 | Netflix | P1 map pre-killed 2 Zuul-name-space CVEs at Gate D (correct attribution); clones blocked by execution-risk stop. Zuul is the best Crossfyre target-mode re-run prospect. Tags: execution_blocked, duplicate_rich |
| 18 | Nebius AI VDP | VDP — no bounty on any asset (paid survivors structurally 0); quietest advisory field in batch; enumeration blocked. Tags: dead_or_unresponsive (validation-poor), execution_blocked |

Batch 2 totals: 8 programmes, 3 skip-with-reason, 0 candidates promoted
to gates beyond pre-kills, **0 survivors**. The dominant blocker was the
runtime execution-risk stop on cloned content (5 of 8 programmes) — a
cleared-environment re-run is the single highest-value follow-on for
Omarchy, MoonPay, TRON DAO, Netflix and Nebius.

## Swarm lanes 19–56 and re-entry lanes — final partial state

- Lanes 19–26 and 27–34 reached P1 corpus pulls and (for chainlink,
  deriv, doppler, basecamp, pagerduty, kubernetes, wordpress) Rust
  enumeration inventories before the stop — e.g. chainlink 4,969 files
  inventoried, kubernetes git-sync/kubectl class counts recorded in
  `enumerate.json`. No candidates were promoted or gate-recorded in
  these lanes; enumeration output is lead-level data only.
- Lanes 35–42 and 43–56: clones landed for most programmes, no cycle
  artefacts — not started in substance.
- Re-entry lanes a/b were cancelled at the stop with no result of their
  own; the 17 re-entries remain queued with their widening evidence, not
  cycled.
- Rerank consequence (qualitative): execution-blocked-but-rich surfaces
  (MoonPay org, TRON java-tron, Netflix Zuul, Omarchy) outrank the
  unstarted tail for any cleared-environment round; skip-with-reason
  programmes (security, databricks, privy-bbp) leave the local-code
  queue permanently unless Leo authorises live-testing lanes.

## Asset-level coverage run (2026-12-30, appended)

Leo's follow-on: work the field at asset level. Inventory (Rust tool,
`asset-coverage/`): **2,351 in-scope assets across the 73 programmes**
(56 candidates + 17 re-entries) — 261 SOURCE_CODE, 2,090 triage-only.
Five parallel lanes; full record in
`asset-coverage/ASSET-COVERAGE.md`, per-lane funnels in
`cycles/asset-coverage/*/LANE.md`, 96 entries appended to the pack
ledger (125 → 221).

- **reentry-code-1** (files, stripe, mongodb, bitwarden):
  execution_blocked pack-wide by a runtime check — no clones; P1 maps
  + gate adjudication only. 16 candidates, all Gate D/C kills or
  unresolved (stripe S-C1 duplicate of disclosed #1575014; mongodb ≥31
  CVE IDs mapped, 4 kills; bitwarden 4 CVE kills). 0 survivors.
- **reentry-code-2** (semtech, paypal, elastic, notion): 8 candidates,
  8 kills, 0 survivors. Notion N1 Gate D (fixed at the cloned version,
  verified); PayPal/Elastic triage-only with scope caveats recorded.
- **reentry-code-3** (9 handles): 3cx/pingidentity/formassembly/gocd
  cycled (2 Gate C kills, 2 not-confirmed open debts), hyland partial,
  finnair/torproject triage-only with reasons, bose_vdp blocked
  (scope names nothing), epicgames merged into epicgames-vdp (EOS
  cycle still owed). Execution-risk check fired mid-lane; recorded,
  not worked around.
- **candidates-code** (38 programmes, ranks 19–56): 27 enumerated
  (0 candidates promoted; no NON-DUPLICATE verdict claimed — Advisory
  API UNRESOLVED), 7 execution_blocked, 4 skipped-with-reason. Stop
  point is enumeration + lead triage; deep verification not done.
- **triage-only**: all 2,090 non-code assets classified by a Rust
  classifier (1,791 blocked_live_host_only; 102 no-local-route; 88
  mobile; 44 out-of-local-scope; 40 needs-account; 17 duplicate
  surfaces naming their code asset; 8 hardware). Zero live testing.

**Asset-run totals: 24 candidates promoted to gates, 0 survivors,
0 submitted.** The estate's sole survivor remains OKG C1. Dominant
blocker, again: runtime execution-risk checks on cloned third-party
content (11 programmes this run) — the cleared-environment round is
the highest-value follow-on, ahead of deep per-lead verification
(supabase → nextcloud → coinbase cb-mpc) and the owed EOS cycle.

## Leo decision 2026-12-30 — execution-blocked set queued for January

The 11 execution-blocked programmes stay **QUEUED FOR JANUARY**. Leo
will not run the harnesses on Kali now. The standing coverage
operation continues on everything else and does **not** re-raise the
blocked set until January. The blocked programmes are not retried in
this environment; each batch report until January restates once that
they are waiting on this decision's January window.

## Standing operation Batch 1 — deep per-lead verification (2026-12-30)

Four parallel lanes; all verification code-traced (runtime execution-risk
checks fired on cloned trees in lanes A/D — recorded, never worked
around). Nothing submitted; drafts empty everywhere (no survivor).

- **Supabase**: 13 lead groups → 12 candidates → Verify kills 9, Gate D
  DUPLICATE 10, Gate C 3, UNRESOLVED 1 (SB-CLI-1, open debt). Scope flag:
  supabase source listed bounty-ineligible on HackerOne (live re-read
  owed). GHSA API leg UNRESOLVED (rate-limit error bodies in the pulls).
- **Nextcloud**: 624 stored leads → 8 candidates → Verify kills 3,
  Gate D DUPLICATE 3 (incl. CVE-2025-66545, H1 #2263044, #1265709),
  Gate C 2, UNRESOLVED 2 (NC-B1-2 Workspace-app gap; NC-B1-8
  password_policy clone empty — execution_blocked).
- **Coinbase cb-mpc**: 8 crypto leads → Verify kills 5, Gate D 1
  (GHSA-h3cp-c5xm-jjj8, fixed at HEAD v0.3.0), Gate C 2
  ENGINEERING_OBSERVATION. Prior GHSA pull was a rate-limit error body —
  corrected by a repo-scoped refresh.
- **Tranche D**: Epic EOS SKIP-WITH-REASON (SDK is portal/licence-gated;
  Leo-only download step, pipeline re-runs when the SDK is in place).
  Chainlink 3 candidates all Verify-killed (~336 leads remain open debt).
  Kubernetes 3 candidates: 1 Gate D DUPLICATE (kubectl cp GHSA pair,
  remediated at HEAD), rest Verify/Gate C. Cloudflare (vinext) 2
  candidates Verify-killed, weakest coverage, stated in its record.
  OpenMage 3 candidates: object-injection class Verify kill + Gate D
  DUPLICATE-CLASS (hardened at HEAD); bounty-eligible=false in inventory.

Batch 1 totals: 0 survivors, 0 submitted. Remaining depth queue:
chainlink/openmage/cloudflare residual lead classes, re-entry code
assets not yet deep-verified, programmes enumerated only at lead level.
The 11 execution-blocked programmes are queued for January per Leo's
2026-12-30 decision (see decision section above) — with the refinement
below.

## Blocked set — analysis completed, handover pack ready (2026-12-30)

Per Leo's refinement, all analysis-side work for the 11 blocked
programmes was completed now (blocked-handover/analysis/, 21+21 ledger
lines): group 1 (files, stripe, mongodb, bitwarden) 19 candidates →
14 Gate D/C kills → 5 execution-pending items (F-C2; S-C3 narrowed,
S-C4; M-C5c, M-C5d; B-C6b, B-C6c); group 2 (defectdojo, ruby, valve,
nodejs, automattic, concretecms, discourse) 21 leads → 7 Gate D kills,
2 Gate C kills → 12 EXECUTION-PENDING. No candidate was killed for
lacking its execution leg alone. Handover pack at blocked-handover/:
11 self-contained scripts + run-all.sh (one command → one return
archive) + EXPECTED.md (labelled time estimates ~8–16 h total, success/
failure shapes, and what each output settles). Scripts syntax-validated
(bash -n 12/12; shellcheck unavailable, recorded), NOT executed here.
January timing stands — the pack waits for Leo's one command.
