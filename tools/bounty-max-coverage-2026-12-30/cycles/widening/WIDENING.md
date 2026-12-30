# Widening lane — re-examination of the 363 first-filter exclusions

Date: 2026-12-30. Lane: WIDENING (parallel HackerOne bounty swarm).
**Headline: 17 RE-ENTRY programmes found** in the 363 the first filter excluded —
programmes with a concrete, immediately-attackable public-code surface that the
filter missed because it keyed on the structured `SOURCE_CODE` asset type (and
GitHub URLs in asset identifiers) only. The other 346 stay excluded.
Shopify stays excluded regardless (Leo hard rule); Vercel stays reserved to the
retry lane. Both are listed in `stays-excluded.csv` for completeness (348 rows =
346 + those 2), and are not counted in the 363.

**No vulnerability cycles were run on any re-entry** — this lane's deliverable is
the widened, evidenced queue (`reentries.json`), scored with the README §3
initial-score formula so the coordinator can merge it into the rerank.
Nothing was submitted anywhere; submission remains Leo's human gate.
All ledger entries carry `suppression_allowed=false`.

## 1. Method

1. **Full structured scope, not the normalised summary.** The normalised
   `dataset/hackerone_programs.json` drops per-asset instructions, so the scan ran
   over the verbatim pull `dataset/hackerone_data_raw.json` (snapshot commit
   `51fe7e409bc787c50cb63956532832bd22dc7db5`): every in-scope asset of every
   excluded programme — all asset types, `asset_identifier` **and** the
   free-text `instruction` field the first filter never read.
2. **Indicator scan** over identifier + instruction for: `github.com` /
   `gitlab.com` URLs anywhere; `Source:` attributions; "open source" / "source
   code" / SDK / client-library mentions tied to a named product; package-registry
   links (npm, PyPI, crates.io, NuGet); wordpress.org plugin links; named OSS
   products carried as downloadable/other assets. 37 programmes hit the keyword
   scan; each hit was read in full and classified by hand (most hits were false
   positives — see §4).
3. **Full manual read of every OTHER / DOWNLOADABLE_EXECUTABLES / AI_MODEL /
   OTHER_APK asset** (696 assets) across the excluded set, to catch named OSS
   products and SDKs that contain no URL at all (PayPal, Hyland, GoCD, Bose).
4. **External verification** (browser search, 2026-12-30) where scope named a
   product/SDK but no repo: Files.com SDKs (public at `github.com/Files-com/
   files-sdk-*`, 7 languages + MCP), GoCD (`github.com/gocd/gocd`, Apache-2.0 —
   the downloadable asset *is* the OSS server), Braintree/PayPal SDKs
   (`github.com/braintree/*`, `github.com/paypal/*`), Hyland's Alfresco
   (`github.com/Alfresco`, LGPL) and Nuxeo (`github.com/nuxeo`, Apache-2.0).
   These are flagged `unverified` at scope level in `reentries.json` — the scope
   text names the asset; the repo location is external evidence.
5. **Scoring** exactly per README §3:
   `initial = 0.45·(1 − competition) + 0.25·responsiveness + 0.20·surface + 0.10·pays_bounty`,
   competition = log10(1+disclosed)/log10(1+702) on the vulntel basis,
   surface = min(public-code assets, 6)/6. No excluded programme (other than
   Shopify/Vercel) appears in the vulntel disclosed set, so all re-entries score
   disclosed = 0 with `disclosed_known=false` / `disclosed_unverified=true` —
   the same treatment the original 56 candidates got. As a corrective, each
   record also carries `disclosed_reports_local_corpus`, counted from the local
   disclosed corpus (`hackerone-disclosed-corpus-2026-12-30`,
   `silver_normalised.jsonl`, a different feed from vulntel). Where that count
   is high (Tor 53, Stripe 26, Elastic 14, GoCD 14, PayPal 13, Bitwarden 11),
   the vulntel-basis competition of 0 **understates real attention** and the
   coordinator should rerank with it before cycling.
   `validation_poor` = no bounty AND no disclosed evidence in either corpus AND
   no scope-addition activity (README's definition, extended to the local corpus).

## 2. Re-entries (17), ranked by initial score

Evidence quotes are verbatim from the raw structured scope (asset type |
asset_identifier | instruction excerpt). Full evidence arrays are in
`reentries.json` (`scope_evidence`).

| # | Programme (handle) | Score | Bounty | Resp % | Surface | Local disclosed | Public-code surface found |
|---|---|---|---|---|---|---|---|
| 1 | Files.com (`files`) | 0.9950 | yes | 98 | 8 | 3 | SDKs in 7 languages + MCP, public repos |
| 2 | Stripe (`stripe`) | 0.9575 | yes | 83 | 6 | 26 | munkisrv, Stripe SDKs/Agent Toolkit, developer tools, connectors |
| 3 | MongoDB (`mongodb`) | 0.9425 | yes | 77 | 8 | 0 | Drivers (all languages), Server, Evergreen, MCP server, GitHub org |
| 4 | Bitwarden (`bitwarden`) | 0.8950 | no (VDP terms) | 98 | 12 | 11 | Entire OSS estate: clients, server, mobile, SDKs, self-host |
| 5 | Semtech (`semtech`) | 0.8600 | no | 84 | 9 | 0 | 9 named Lora-net GitHub repos |
| 6 | PayPal (`paypal`) | 0.8517 | yes | 94 | 2 | 13 | Braintree SDK + PayPal SDK assets |
| 7 | Elastic (`elastic`) | 0.8308 | yes | 99 | 1 | 14 | GitHub Actions workflows, elastic org (supply-chain scope only) |
| 8 | 3CX (`3cx`) | 0.7958 | yes | 85 | 1 | 0 | WordPress plugin (public code) |
| 9 | Ping Identity (`pingidentity`) | 0.7858 | yes | 81 | 1 | 8 | bug-bounty-server-profiles repo (Docker profiles) |
| 10 | Notion (`notion`) | 0.7833 | yes | 80 | 1 | 0 | GitHub repos owned by makenotion |
| 11 | Epic Games (`epicgames`) | 0.7833 | yes | 80 | 1 | 0 | EOS C# SDK — overlaps existing `epicgames-vdp` candidate |
| 12 | GoCD (`gocd`) | 0.7333 | no | 100 | 1 | 14 | GoCD server is itself Apache-2.0 open source |
| 13 | Tor (`torproject`) | 0.7083 | yes | 50 | 1 | 53 | Tor Browser source on gitlab.torproject.org |
| 14 | Bose VDP (`bose_vdp`) | 0.6958 | no | 85 | 1 | 0 | Asset literally named "Bose Source Code" (unverified which code) |
| 15 | FormAssembly (`formassembly`) | 0.6833 | no | 80 | 1 | 6 | WordPress plugin (public code) |
| 16 | Finnair VDP (`finnair_vdp`) | 0.6758 | no | 77 | 1 | 0 | "GitHub (FinnairOyj)" org asset |
| 17 | Hyland Software (`hyland_software`) | 0.6592 | no | 57 | 2 | 0 | Alfresco + Nuxeo product assets (both open source) |

### Evidence per programme (strongest items)

- **files** — OTHER asset `Files.com SDKs and MCP` (eligible_for_bounty=true):
  *"Full documentation for the Files.com SDK's can be found here:
  https://developers.files.com/#per-language-sdks"*. Scope names no repo;
  Files.com's own docs/GitHub org confirm public SDK repos
  `github.com/Files-com/files-sdk-{go,javascript,python,ruby,java,php,dotnet}`
  plus an MCP repo. Score is surface-driven (8 assets) — treat the #1 rank with
  that caveat.
- **stripe** — OTHER asset `Munkisrv Open Source Project`:
  *"https://github.com/stripe/munkisrv — Stripe's munkisrv open source project
  is in scope…"* (severity judged on Stripe-internal impact). OTHER asset
  `Stripe SDKs`: *"Stripe Agent Toolkit Sourcecode: https://github.com/stripe/ai
  … Bounty eligibility in this tier is strictly restricted to supported main
  branches…"*. Plus `Stripe Retained Developer Tools` (link-cli, purl, mpp-rb,
  mpp-java, mpp-rs) and `Stripe-supported Connectors` naming five maintained
  connector apps. Sample-app GitHub links in other assets were **not** counted.
- **mongodb** — DOWNLOADABLE_EXECUTABLES asset `Drivers`: *"[Non-Core] These are
  the following drivers that are in scope: … C, C++, Go, JVM…, Libmongocrypt,
  Node.js/Typescript, PHP, Python, Ruby, Rust"*. OTHER `MongoDB Server`:
  *"[Core] Server Community and Server Enterprise are in scope and eligible for
  bounty."* OTHER `Evergreen`: *"https://github.com/evergreen-ci/evergreen"*;
  OTHER `MongoDB MCP Server`: *"https://github.com/mongodb-js/mongodb-mcp-server"*;
  OTHER `MongoDB Owned GitHub Repositories`: *"Only github.com/mongodb is
  considered to be eligible for bounty. Other MongoDB owned repositories are in
  scope, but not eligible for bounty."*
- **bitwarden** — the filter's single biggest miss. ~20 assets carry
  `Source: https://github.com/bitwarden/…` in their instructions, e.g. OTHER
  `Bitwarden Directory Connector` (*"Source:
  https://github.com/bitwarden/directory-connector"*), OTHER `Bitwarden MCP
  Server` (`github.com/bitwarden/mcp-server`), OTHER `Bitwarden Secrets
  Manager - CLI (bws)` (`github.com/bitwarden/sdk-sm`), app-store assets with
  `Source: https://github.com/bitwarden/ios` / `/android`, URL assets
  `vault.bitwarden.com` / `sso.bitwarden.com` / `scim.bitwarden.com` sourced to
  `github.com/bitwarden/clients` and `github.com/bitwarden/server`. Caveat:
  programme-level `offers_bounties=false` in the snapshot and every asset is
  eligible_for_bounty=false — a win here validates, it does not pay, on this data.
- **semtech** — DOWNLOADABLE_EXECUTABLES asset `Any LoRa Software product`,
  instruction: *"NOTE THESE ARE THE IN-SCOPE ASSETS FOR LORA SOFTWARE:
  • https://github.com/Lora-net/usp • https://github.com/Lora-net/usp_zephyr •
  https://github.com/Lora-net/sx1302_hal • …"* (9 repos in total). VDP;
  validation-poor flag set (no bounty, no disclosed evidence).
- **paypal** — OTHER assets `Braintree SDK` and `PayPal SDK` (both
  eligible_for_bounty=true, instructions empty). The SDKs are public code
  (`github.com/braintree/*`, `github.com/paypal/*`, verified externally);
  which repos PayPal counts is not enumerated in scope — flagged unverified.
- **elastic** — OTHER asset `Software Supply Chain`: *"Specifically - Github
  Workflows in our repositories https://github.com/elastic - look under the
  .github/workflows directory - Dependency Confusion…"*. Narrow: CI/supply-chain
  findings only, not Elastic product code.
- **3cx** — OTHER asset `3CX Live chat WordPress plugin`: *"Link to the plugin:
  https://wordpress.org/plugins/wp-live-chat-support/"* — plugin code is public
  via the wordpress.org plugin repository.
- **pingidentity** — OTHER asset `Ping Identity Docker Images`: *"Only assets
  available here are in scope:
  https://github.com/pingidentity/bug-bounty-server-profiles/"*. Thin surface
  (profile definitions, not product source).
- **notion** — OTHER asset `Github Repositories or other public artifacts owned
  by makenotion` (eligible_for_bounty=true, no instruction). Public subset of
  the makenotion org is the attackable surface.
- **epicgames** — DOWNLOADABLE_EXECUTABLES asset `EOS C# SDK`
  (eligible_for_bounty=true). **Overlap warning:** the sibling `epicgames-vdp`
  programme is already candidate #3 in the original set with "EOS SDK" as a
  SOURCE_CODE asset. Same surface, two programmes — merge, don't double-queue;
  this handle is the bounty-paying one.
- **gocd** — sole asset DOWNLOADABLE_EXECUTABLES `GoCD
  (https://www.gocd.org/download)`. GoCD is an Apache-2.0 open-source product;
  main repo `github.com/gocd/gocd` (verified externally). VDP, but 14 local
  disclosed reports — not validation-poor.
- **torproject** — sole asset OTHER `Tor Browser` (eligible_for_bounty=true):
  *"https://gitlab.torproject.org/tpo/applications/tor-browser"*. Rank is
  depressed by 50% response efficiency; the local corpus shows **53 disclosed
  reports** — the most-competed re-entry by real evidence, whatever the
  vulntel-basis score says.
- **bose_vdp** — OTHER asset named `Bose Source Code` (no instruction, VDP).
  Weakest re-entry: the asset name is the entire evidence. Confirm with the
  programme what code is meant before spending a cycle.
- **formassembly** — the asset identifier itself is
  `https://wordpress.org/plugins/formassembly-web-forms/` (OTHER):
  *"This is our plugin for Wordpress."* Public plugin code. VDP; 6 local
  disclosed reports keep it off the validation-poor list.
- **finnair_vdp** — OTHER asset named `GitHub (FinnairOyj)` (VDP). Compare
  Databricks, which passed the first filter only because its GitHub org
  appeared as a URL asset; Finnair's is a free-text OTHER asset. Validation-poor.
- **hyland_software** — OTHER assets `Alfresco` and `Nuxeo` (VDP). Both are
  Hyland's open-source products (Alfresco LGPL at `github.com/Alfresco`, Nuxeo
  Apache-2.0 at `github.com/nuxeo`; Hyland's own community/FOSDEM material,
  verified externally). Scope doesn't split Community vs Enterprise —
  public repos are the attackable subset. Validation-poor.

## 3. Stays-excluded summary (346 of the 363; full list in `stays-excluded.csv`)

| Reason | Count |
|---|---|
| Live-service only (URLs / wildcards / APIs / IPs) | 140 |
| Live service + mobile app binaries only | 130 |
| Proprietary downloadable binaries / desktop apps only | 36 |
| Live service + proprietary downloadable binaries only | 14 |
| Named one-off reasons (smart-contract addresses only ×4, self-hosted GitLab/Bitbucket live instances, AI-model only, hardware, docs-only repos, packaging-repo only, generic catch-all scope, etc.) | 26 |
| **Total stays-excluded** | **346** |

Near-misses deliberately **not** re-entered, with reasons recorded per programme
in `stays-excluded.csv`: Sorare (scope links only the `sorare/api` docs/examples
repo), SingleStore (only a dev-image packaging repo on GitHub; product is a
proprietary image), R3 (catch-all scope; Corda OSS never named), the four
smart-contract programmes (`crypto`, `ripio`, `yuga_labs`, `1win_com` — explorer
addresses only, no repo or verified-source asset named), Allegion (Interflex
Reader SDK is a closed binary), Alohi (hosted SDK docs, no repo named).

## 4. Miss patterns of the first filter (why these 17 got away)

1. **Instruction-text blindness (biggest).** The filter read asset types and
   identifiers, never the per-asset `instruction` field. Bitwarden (~20
   `Source:` GitHub attributions), Semtech (9 repos), Stripe (munkisrv + SDK
   source links), MongoDB, Elastic and Ping Identity all name their code
   exclusively there.
2. **Type-keyed, not substance-keyed.** Code carried as `OTHER` (PayPal SDKs,
   Notion's GitHub-repos asset, Bose "Source Code", Finnair's GitHub asset),
   `DOWNLOADABLE_EXECUTABLES` (MongoDB Drivers, Epic EOS SDK, GoCD) or app-store
   assets (Bitwarden mobile) was invisible to a `SOURCE_CODE`-type filter.
   Epic is the cleanest proof: the same EOS SDK is `SOURCE_CODE` in
   `epicgames-vdp` (candidate) and `DOWNLOADABLE_EXECUTABLES` in `epicgames`
   (excluded).
3. **Named-product blindness.** Programmes whose in-scope product *is* an
   open-source product (GoCD; Hyland's Alfresco/Nuxeo) or whose public code
   lives in a plugin repository (3CX, FormAssembly on wordpress.org) carry no
   GitHub URL anywhere in scope — only external knowledge connects asset →
   public repo. These needed the manual asset read + web verification.
4. **False-positive discipline mattered as much as recall.** Of 37 keyword-scan
   hits, 20+ were *not* code surfaces: self-hosted GitLab/Bitbucket instances
   (`gitlab.au.abb.com`, DIB-VDP contractor hosts, John Deere) are live
   targets; `sdk-*` subdomains are live APIs; "SDK keys" (KOHO) are a
   false-positive class in policy text; GitHub mentions at Expedia/Exness
   concern leaked-secret reporting. A naive widening would have re-entered
   ~20 live-service programmes by mistake.

## 5. Files

- `reentries.json` — 17 candidate-shaped records (same fields as
  `dataset/candidates.json`, plus `widening_public_code_assets`,
  `scope_evidence`, `miss_pattern`, `caveats`,
  `disclosed_reports_local_corpus`), sorted by initial score.
- `stays-excluded.csv` — handle, name, one-line reason for all 348
  non-re-entries (346 + Shopify + Vercel, marked as such).
- `ledger.jsonl` — one `reentry_queued` entry per re-entry + a `scan_complete`
  close-out; `suppression_allowed=false` throughout.
- `scratch/build_outputs.py` — the generator (evidence quotes pulled verbatim
  from the raw pull; kept for audit).
