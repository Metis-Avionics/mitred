# Non-code asset triage — triage_only slice (2026-12-30)

Lane: non-code asset triage, bounty max-coverage programme. Source: `asset-coverage/asset-inventory.jsonl` in this pack (dataset-only). Classifier: the Rust programme in this directory (`src/main.rs`); this file and `triage-results.jsonl` are its generated output — nothing was hand-edited at scale.

## Hard limits honoured

- **Zero live testing occurred.** No URL, API, wildcard host, CIDR or ASN named in this slice was requested, probed, scanned or otherwise interacted with. No account was created, no credentials were used, no app was installed, no binary was downloaded, and no device was touched. Classification used only the inventory records (the programmes' public HackerOne scope text already in the dataset) — no new data was fetched from any target.
- **Triaged is NOT attacked.** Every record below is a routing/blocking decision. No asset in this slice was attacked, tested, or verified by this lane, and no finding is claimed for any of them.
- `suppression_allowed=false` on every record: a triage class routes work, it never suppresses a surface. In particular `informational_duplicate_surface` does not close the named SOURCE_CODE asset, which stays with the code-pipeline lane.

## Totals

- triage_only assets classified: **2090** (every triage_only asset in the inventory; exactly one class each)
- programmes represented in this slice: **63** of 73 programmes in the inventory (the other 10 are SOURCE_CODE-only and have no triage_only assets)
- programmes in this slice WITH at least one code-pipeline (SOURCE_CODE) asset: **42** — their non-code assets ride on a cycled programme
- programmes in this slice that are **non-code-only** (no SOURCE_CODE asset at all): **21** — 3cx, bitwarden, bose_vdp, databricks, elastic, epicgames, equifax, files, finnair_vdp, formassembly, github, gocd, hyland_software, mongodb, notion, paypal, pingidentity, security, semtech, stripe, torproject

## Counts by triage class

| triage_class | count |
|---|---|
| blocked_needs_account | 40 |
| blocked_live_host_only | 1791 |
| blocked_hardware_or_device | 8 |
| blocked_mobile_install | 88 |
| informational_duplicate_surface | 17 |
| informational_out_of_local_scope | 44 |
| triage_complete_no_local_route | 102 |
| **total** | **2090** |

## Counts by asset type

| asset_type | count |
|---|---|
| AI_MODEL | 4 |
| API | 13 |
| APPLE_STORE_APP_ID | 41 |
| CIDR | 2 |
| DOWNLOADABLE_EXECUTABLES | 54 |
| GOOGLE_PLAY_APP_ID | 35 |
| HARDWARE | 7 |
| OTHER | 919 |
| OTHER_APK | 2 |
| SMART_CONTRACT | 21 |
| URL | 746 |
| WILDCARD | 244 |
| WINDOWS_APP_STORE_APP_ID | 2 |
| **total** | **2090** |

## Class × type matrix

| triage_class | asset_type | count |
|---|---|---|
| blocked_needs_account | API | 1 |
| blocked_needs_account | OTHER | 10 |
| blocked_needs_account | URL | 27 |
| blocked_needs_account | WILDCARD | 2 |
| blocked_live_host_only | API | 12 |
| blocked_live_host_only | OTHER | 835 |
| blocked_live_host_only | URL | 708 |
| blocked_live_host_only | WILDCARD | 236 |
| blocked_hardware_or_device | HARDWARE | 7 |
| blocked_hardware_or_device | OTHER | 1 |
| blocked_mobile_install | APPLE_STORE_APP_ID | 41 |
| blocked_mobile_install | GOOGLE_PLAY_APP_ID | 35 |
| blocked_mobile_install | OTHER | 8 |
| blocked_mobile_install | OTHER_APK | 2 |
| blocked_mobile_install | WINDOWS_APP_STORE_APP_ID | 2 |
| informational_duplicate_surface | URL | 11 |
| informational_duplicate_surface | WILDCARD | 6 |
| informational_out_of_local_scope | AI_MODEL | 4 |
| informational_out_of_local_scope | CIDR | 2 |
| informational_out_of_local_scope | OTHER | 17 |
| informational_out_of_local_scope | SMART_CONTRACT | 21 |
| triage_complete_no_local_route | DOWNLOADABLE_EXECUTABLES | 54 |
| triage_complete_no_local_route | OTHER | 48 |

## Blocked-reason taxonomy (rule that fired)

Every record carries the `rule` id that produced its class; counts therefore sum to the slice total. Rules fire in the precedence order R01→R17 as implemented in `src/main.rs` (type-level blocks first, then identifier patterns, then the conservative duplicate check, then account evidence, then live-host, then no-local-route).

| rule | count | meaning |
|---|---:|---|
| R01_hardware_type | 7 | HARDWARE asset_type — needs physical device access |
| R02_store_app_id_type | 80 | APPLE_STORE_APP_ID / GOOGLE_PLAY_APP_ID / WINDOWS_APP_STORE_APP_ID / OTHER_APK — needs store install on a device/emulator |
| R03_smart_contract_type | 21 | SMART_CONTRACT asset_type — needs a chain environment |
| R04_ai_model_type | 4 | AI_MODEL asset_type — hosted model, live interaction only |
| R05_cidr_type | 2 | CIDR asset_type — network range, live probing only |
| R06_asn_or_cidr_identifier | 15 | OTHER identifier naming an ASN / IP range |
| R07_smart_contract_identifier | 2 | OTHER identifier naming a smart contract / on-chain address |
| R08_hardware_identifier | 1 | OTHER identifier naming a hardware surface |
| R09_mobile_identifier | 8 | OTHER identifier naming a mobile app surface |
| R10_package_or_repo_typed_other | 10 | Repository/package/store URL typed OTHER — code-pipeline lane's surface, no non-code local action |
| R11_duplicate_surface | 17 | Bare/whole-domain host (or repo-named subdomain) duplicating a same-programme SOURCE_CODE surface |
| R12_account_evidence_instruction | 7 | Scope text (instruction excerpt) explicitly requires signup/account access |
| R13_account_signal_identifier | 33 | Identifier itself names an authenticated surface (auth/login/portal/dashboard/console/account) |
| R14_live_host_only | 1074 | Live host / API surface — live-testing lane not authorised, no local-code route for this asset |
| R15_downloadable_executable | 54 | Downloadable binary — nothing downloaded/installed in this lane, no local source route of its own |
| R16_generic_or_category_other | 38 | Generic placeholder / finding-category OTHER — no concrete surface named |
| R17_named_product_surface_other | 717 | Named hosted product/service OTHER — live hosted surface, no local-code route for this asset |

## Duplicate-surface matches (informational)

Rule R11 is deliberately conservative: it fires only for a bare host / whole-domain wildcard whose second-level label exactly equals a same-programme SOURCE_CODE repo/org token, or a subdomain label exactly equal to a specific same-programme repo token. Subdomain and product-name coincidences (docs.*, careers.*, SDKs sharing the company name) do **not** fire — those assets are classified `blocked_live_host_only` instead of being assumed covered. Non-match therefore does not prove a host is uncovered; it only means this lane did not claim the duplicate.

| handle | asset_identifier | SOURCE_CODE asset of the same programme |
|---|---|---|
| 8x8-bounty | *.jitsi.net | https://github.com/jitsi |
| gitlab | *.gitlab.net | https://gitlab.com/gitlab-org/gitlab |
| gitlab | *.gitlab.org | https://gitlab.com/gitlab-org/gitlab |
| gitlab | gitlab.com | https://gitlab.com/gitlab-org/gitlab |
| kubernetes | kubernetes-csi.github.io | github.com/kubernetes-csi |
| kubernetes | kubernetes.io | https://github.com/kubernetes/kubernetes |
| moonpay | *.moonpay.com | https://github.com/moonpay |
| moonpay | moonpay.com | https://github.com/moonpay |
| rubygems | rubygems.org | https://github.com/rubygems/rubygems |
| spotify | backstage.io | https://github.com/backstage/backstage |
| supabase | https://supabase.help | https://github.com/supabase |
| supabase | https://supabase.link | https://github.com/supabase |
| supabase | supabase.com | https://github.com/supabase |
| toolsforhumanity | *.worldcoin.dev | https://github.com/worldcoin |
| toolsforhumanity | *.worldcoin.org | https://github.com/worldcoin |
| toolsforhumanity | worldcoin.org | https://github.com/worldcoin |
| valve | www.valvesoftware.com | https://github.com/valvesoftware |

Total duplicate-surface records: 17

## Per-programme roll-up

`has_code_pipeline_asset` = the programme has at least one SOURCE_CODE asset in the inventory, so its non-code assets ride on a programme the code-pipeline lane cycles. `non-code-only` programmes have no such asset.

| handle | programme | triage_only assets | has_code_pipeline_asset | blocked_needs_account | blocked_live_host_only | blocked_hardware_or_device | blocked_mobile_install | informational_duplicate_surface | informational_out_of_local_scope | triage_complete_no_local_route |
|---|---|---:|---|---:|---:|---:|---:|---:|---:|---:|
| 3cx | 3CX | 14 | no — non-code-only | 2 | 7 | 0 | 3 | 0 | 0 | 2 |
| 8x8-bounty | 8x8 | 116 | yes | 4 | 88 | 0 | 2 | 1 | 15 | 6 |
| airtable | Airtable | 5 | yes | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| anthropic | Anthropic | 14 | yes | 1 | 11 | 0 | 0 | 0 | 1 | 1 |
| arc-bbp | Arc | 3 | yes | 0 | 3 | 0 | 0 | 0 | 0 | 0 |
| automattic | Automattic | 29 | yes | 0 | 26 | 0 | 3 | 0 | 0 | 0 |
| aws_vdp | AWS VDP | 546 | yes | 5 | 537 | 0 | 3 | 0 | 0 | 1 |
| basecamp | Basecamp | 15 | yes | 0 | 6 | 0 | 5 | 0 | 0 | 4 |
| bitwarden | Bitwarden | 29 | no — non-code-only | 0 | 26 | 0 | 3 | 0 | 0 | 0 |
| bose_vdp | Bose (VDP) | 12 | no — non-code-only | 0 | 9 | 2 | 0 | 0 | 0 | 1 |
| central-security-project | Central Security Project | 1 | yes | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| chainlink | Chainlink | 6 | yes | 0 | 3 | 0 | 0 | 0 | 3 | 0 |
| chia_network | Chia Network | 3 | yes | 0 | 2 | 0 | 1 | 0 | 0 | 0 |
| circle-bbp | Circle | 21 | yes | 1 | 3 | 0 | 0 | 0 | 17 | 0 |
| cloudflare | Cloudflare Public Bug Bounty | 49 | yes | 0 | 47 | 0 | 1 | 0 | 1 | 0 |
| coinbase | Coinbase | 12 | yes | 0 | 5 | 0 | 4 | 0 | 1 | 2 |
| dailypay_vdp | DailyPay VDP | 9 | yes | 0 | 5 | 0 | 4 | 0 | 0 | 0 |
| databricks | Databricks | 9 | no — non-code-only | 3 | 5 | 0 | 0 | 0 | 0 | 1 |
| deriv | Deriv.com | 17 | yes | 0 | 16 | 0 | 0 | 0 | 0 | 1 |
| discourse | Discourse | 1 | yes | 0 | 1 | 0 | 0 | 0 | 0 | 0 |
| doppler | Doppler | 5 | yes | 1 | 3 | 0 | 0 | 0 | 0 | 1 |
| duckduckgo | DuckDuckGo | 3 | yes | 0 | 1 | 0 | 2 | 0 | 0 | 0 |
| elastic | Elastic | 34 | no — non-code-only | 0 | 32 | 0 | 0 | 0 | 0 | 2 |
| epicgames | Epic Games | 84 | no — non-code-only | 0 | 72 | 0 | 3 | 0 | 0 | 9 |
| epicgames-vdp | Epic Games VDP | 89 | yes | 0 | 62 | 0 | 4 | 0 | 1 | 22 |
| equifax | Equifax-vdp | 288 | no — non-code-only | 0 | 288 | 0 | 0 | 0 | 0 | 0 |
| exodus | Exodus | 21 | yes | 1 | 14 | 0 | 3 | 0 | 2 | 1 |
| files | Files.com | 10 | no — non-code-only | 0 | 6 | 0 | 1 | 0 | 0 | 3 |
| finnair_vdp | Finnair Vulnerability Disclosure | 41 | no — non-code-only | 1 | 36 | 0 | 2 | 0 | 1 | 1 |
| formassembly | FormAssembly | 7 | no — non-code-only | 0 | 6 | 0 | 1 | 0 | 0 | 0 |
| github | GitHub | 27 | no — non-code-only | 0 | 21 | 1 | 1 | 0 | 0 | 4 |
| gitlab | GitLab | 13 | yes | 0 | 9 | 0 | 0 | 3 | 0 | 1 |
| gocd | GoCD | 1 | no — non-code-only | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| hyland_software | Hyland Software | 14 | no — non-code-only | 0 | 13 | 0 | 0 | 0 | 0 | 1 |
| kubernetes | Kubernetes | 10 | yes | 0 | 5 | 0 | 0 | 2 | 0 | 3 |
| mongodb | MongoDB | 29 | no — non-code-only | 0 | 27 | 0 | 0 | 0 | 0 | 2 |
| moonpay | MoonPay  | 20 | yes | 1 | 15 | 0 | 2 | 2 | 0 | 0 |
| nebius_ai_vdp | Nebius AI Vulnerability Disclosure | 16 | yes | 4 | 12 | 0 | 0 | 0 | 0 | 0 |
| netflix | Netflix | 29 | yes | 0 | 25 | 0 | 2 | 0 | 0 | 2 |
| nextcloud | Nextcloud | 31 | yes | 2 | 22 | 0 | 6 | 0 | 0 | 1 |
| notion | Notion Labs, Inc. | 13 | no — non-code-only | 0 | 9 | 0 | 1 | 0 | 1 | 2 |
| okg | OKG | 9 | yes | 0 | 7 | 0 | 2 | 0 | 0 | 0 |
| openmage | OpenMage | 2 | yes | 0 | 2 | 0 | 0 | 0 | 0 | 0 |
| pagerduty | PagerDuty | 16 | yes | 0 | 9 | 0 | 0 | 0 | 0 | 7 |
| paypal | PayPal | 42 | no — non-code-only | 0 | 33 | 0 | 8 | 0 | 0 | 1 |
| pingidentity | Ping Identity | 11 | no — non-code-only | 4 | 7 | 0 | 0 | 0 | 0 | 0 |
| plaid | Plaid | 7 | yes | 1 | 6 | 0 | 0 | 0 | 0 | 0 |
| privy-bbp | Privy (Bounty) | 11 | yes | 2 | 4 | 0 | 0 | 0 | 0 | 5 |
| redis-vdp | Redis VDP | 7 | yes | 0 | 6 | 0 | 0 | 0 | 0 | 1 |
| rubygems | RubyGems | 3 | yes | 0 | 2 | 0 | 0 | 1 | 0 | 0 |
| security | HackerOne | 26 | no — non-code-only | 1 | 24 | 0 | 0 | 0 | 0 | 1 |
| semtech | Semtech | 42 | no — non-code-only | 0 | 35 | 5 | 0 | 0 | 0 | 2 |
| snapchat | Snapchat | 39 | yes | 2 | 30 | 0 | 4 | 0 | 0 | 3 |
| spotify | Spotify | 39 | yes | 0 | 25 | 0 | 9 | 1 | 0 | 4 |
| stripe | Stripe | 58 | no — non-code-only | 4 | 52 | 0 | 2 | 0 | 0 | 0 |
| supabase | Supabase | 7 | yes | 0 | 4 | 0 | 0 | 3 | 0 | 0 |
| tomtom | TomTom | 3 | yes | 0 | 3 | 0 | 0 | 0 | 0 | 0 |
| toolsforhumanity | Tools for Humanity | 14 | yes | 0 | 6 | 0 | 2 | 3 | 1 | 2 |
| torproject | Tor | 1 | no — non-code-only | 0 | 1 | 0 | 0 | 0 | 0 | 0 |
| us-department-of-state | U.S. Department of State | 23 | yes | 0 | 23 | 0 | 0 | 0 | 0 | 0 |
| valve | Valve | 20 | yes | 0 | 17 | 0 | 2 | 1 | 0 | 0 |
| who-covid-19-mobile-app | WHO COVID-19 Mobile App | 4 | yes | 0 | 2 | 0 | 2 | 0 | 0 | 0 |
| wordpress | WordPress | 10 | yes | 0 | 10 | 0 | 0 | 0 | 0 | 0 |

## Method in one paragraph

Deterministic precedence, dataset fields only (`asset_type`, `asset_identifier`, `instruction_excerpt`, same-programme SOURCE_CODE inventory): HARDWARE → hardware block; store app IDs / APK → mobile-install block; SMART_CONTRACT / AI_MODEL / CIDR types and ASN/CIDR/smart-contract identifiers → out-of-local-scope informational; downloadable executables → account evidence, then no-local-route (checked before the host route, since executable identifiers are sometimes download URLs or .exe filenames); repository/package URLs typed OTHER → no-local-route (code lane's surface); host-shaped assets → conservative duplicate check, then explicit account evidence in scope text or an authenticated-surface identifier, then live-host block; non-URL APIs → account evidence, then live-host block; remaining OTHER → generic/category labels to no-local-route, account evidence/signal next, and named hosted product surfaces to live-host block (with the per-asset note of whether the programme has any code asset at all). Reasons on each record state the specific blocker for that asset.
