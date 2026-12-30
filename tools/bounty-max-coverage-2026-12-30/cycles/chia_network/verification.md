# Step 1 — Programme verification: Chia Network (chia_network)

- Fetch: `browser.open https://hackerone.com/chia_network`
- Page crawl date reported by fetch: **2026-12-23 07:53 UTC** (page crawled 7 days before the 2026-12-30 cycle run). Policy text as fetched 2026-12-30.
- Verdict: **BOUNTY TABLE PRESENT, CODE ASSETS IN SCOPE — proceed.**

## Bounty tiers (as fetched)
- 4-tier structure (low / medium / high / critical): ranges shown on page: $250–$500, $1,000–$2,000, $2,500–$4,000, $5,000–$10,000 (per-tier labels not individually bound in fetched text; priority may be modified by likelihood/impact with explanation + appeal).
- Special tier: **$25,000–$50,000** for criticals meeting one of: blockchain health severely impacted (netspace/node drop-off, block propagation hindered, tx/block creation stalls); user funds movable to another address without permission and with **no user interaction** (social engineering excluded); Chia primitives (NFTs, Offer Files, CATs, DataLayer, DID, VC/RC, vaults) severely impacted (e.g. CAT minted/melted outside creator intent); ChiaLisp weaknesses resulting in the above (incl. DDoS on blockchain nodes, Smart Coins behaving differently than intended).

## Eligibility / rules (as fetched)
- First reporter only; vulnerability must demonstrate security impact.
- Working PoC required in most cases; without PoC or sufficient reproduction documentation the report may not be accepted.
- Testing directed to **testnet10 / testnet11, not mainnet** (this cycle went further: no network connection at all, local code + local harness only).
- Disclosure: HackerOne guidelines; reports marked Informative are not disclosed. Disclosed reports known to dataset: 0.
- Scope exclusions: "Core Ineligible Findings are out of scope" (HackerOne platform-standard core ineligible list — e.g. generic DoS/volumetric, social engineering, best-practice-only issues). No Chia-specific exclusion of consensus/DoS classes was stated in the fetched policy text; on the contrary, node DDoS via ChiaLisp weakness is explicitly named inside the $25–50k tier. Note the fetched policy page did not render the structured scope-asset table; asset scope was cross-checked against the dataset (below).
- Response targets: first response 2d, triage 2d, bounty 14d. Response efficiency >90% (dataset: 93%). Signal requirement 0.0.

## Cross-check vs dataset candidates.json (handle chia_network)
Dataset entry: offers_bounties=true, in_scope_count=9, asset_types=[APPLE_STORE_APP_ID, SOURCE_CODE, URL], source_code_assets =
- Chia-Network/chia-blockchain ✔ cloned
- Chia-Network/chia-blockchain-gui ✔ cloned
- Chia-Network/chia_rs ✔ cloned
- Chia-Network/chiapos ✔ cloned
- Chia-Network/chiavdf ✔ cloned
- Chia-Network/clvm_rs ✔ cloned

All six code assets in the task brief match the dataset exactly. No mismatch → no STOP condition.
