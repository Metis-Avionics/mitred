# Known-Vulnerability Map — Circle (circle-bbp)
Standing prerequisite (Leo, 2026-12-30, Directus playbook): pull the known CVE/advisory corpus BEFORE/DURING enumeration for every programme attack; match every promoted candidate against this map (match = Gate D DUPLICATE kill, ID logged); steer enumeration to adjacent unpatched variants and cross-chain sibling gaps.
Corpus pull date: 2026-12-30. Cycle clones (HEADs): aptos-cctp 440599d2aa7673cd26574377d77ccd5071d6c3be · stablecoin-aptos a787d13ca68a631eb82382c20dddd71f27554bd5 · stablecoin-starknet ef469dee4edded19a62cb9745388cc31a44b375b · stablecoin-sui 23fff2ed82a7fdc26e408a56553b1e1d0ba7b06f · stablecoin-xlm 51816c7468817eef65e6c640ee809d8ef6a1f191 · sui-cctp b23b83b0d957bb9dfd876e6c1aa02dbf89d88eba

## Corpus-pull record (sources queried, counts)
| Source | Query | Hits relevant to the six in-scope repos |
|---|---|---|
| NVD / CVE (via web search) | "CVE Circle USDC CCTP vulnerability NVD" | 0 CVE IDs assigned to any of the six repos; 1 sibling disclosure (KVM-01, no CVE ID in sources) |
| GitHub Advisory DB / GHSA (via web search) | circlefin stablecoin/CCTP GHSA queries | 0 GHSA for the six repos (negative result; GHSA hits returned were for unrelated projects) |
| OSV.dev (via web search) | OSV GHSA circlefin queries | 0 records for the six repos |
| Published audits | ChainSecurity CCTP V1 (2023), CCTP V2 (2025-04-08), fee-switch (Jul 2025); OtterSec CCTP; Halborn FiatToken v2.2 (2023-11) | 5 audit records (KVM-02…06), all EVM-scope siblings, none scoped to the Move/Cairo/Soroban ports directly |
| Researcher disclosures | Asymmetric Research Noble-CCTP (2024-08-27) | 1 critical, fixed (KVM-01) |
| Repo changelogs (plain-text read of clones) | stablecoin-starknet, stablecoin-sui, stablecoin-xlm CHANGELOG.md | 0 security fixes listed; each shows only a 1.0.0 initial entry (starknet/sui 2024-09-16; xlm dated 2026-04-06 as written in the repo) |
| HackerOne disclosed (circle-bbp) | dataset: disclosed_reports=0 | 0 disclosed reports |
| Adjacent/incident sources | Wormhole-Aptos (May 2024), Allbridge/Base forged CCTP message, ChainScore CCTP advisories, Project Eleven admin-key assessment (Dec 2026), Malachite vote-buffering DoS write-up | 5 adjacent items (KVM-07…11), none a code vuln in the six repos |

## Map
| ID | Source / date | Component | Issue | Affected / fixed | In six repos? |
|---|---|---|---|---|---|
| KVM-01 | Asymmetric Research, disclosed 2024-08-27, via Circle bounty; **no CVE/GHSA ID found in sources** | noble-cctp (Cosmos) ReceiveMessage handler | BurnMessage accepted from any sender; message.Sender not verified against trusted TokenMessenger → forged USDC mint (impact capped ~35M USDC by fiattokenfactory mint limit); no exploitation, no funds lost | Affected: noble-cctp pre-fix (version/commit not stated in sources). Fixed: sender verified as valid TokenMessenger; bridge paused within hours of report | **No — sibling Cosmos implementation.** Steering item #1 (see below) |
| KVM-02 | ChainSecurity audit, 2023 | CCTP V1 smart contracts (EVM) | Audit scope: signature handling, event handling, access control, functional correctness; summary: high security, trusted roles / single points of failure noted | EVM repo commits — not enumerated in sources read | No — EVM sibling |
| KVM-03 | ChainSecurity audit, report 2025-04-08 | CCTP V2 (MessageTransmitterV2/TokenMessengerV2/TokenMinterV2, EVM) | **0 Critical / 0 High / 1 Medium (code corrected) / 7 Low (4 corrected, 3 acknowledged)** + informational; individual finding titles not enumerated in sources read | Reviewed commits: 5ee9bbd27dbdc479c3d5dd2b024b87ecb1b167f3 (initial, 2024-11-25), 7d703109a2cfcb3f76375fef5f1a97f03c447b94 (fixes, 2025-01-20), 2f9a2ba993b96a442c75bf21b3cb6d6292d81439 (min-fee, 2025-04-01) — EVM repo | No — EVM sibling; pattern-steering for V2 Move ports (sui-cctp/aptos-cctp *_v2 packages) |
| KVM-04 | OtterSec audit, undated in sources read | CCTP (linked from Circle developer docs) | Finding list not enumerated in sources read | Unknown range | No — EVM sibling |
| KVM-05 | ChainSecurity review, Jul 2025 | CCTP Standard Transfer fee switch (EVM) | Finding list not enumerated in sources read | Unknown range | No — EVM sibling |
| KVM-06 | Halborn audit, 2023-11 (announced by Circle, report not public) | FiatToken v2.2 changeset (stablecoin-evm) | Findings not public | EVM only | No — EVM sibling; pattern-steering for FiatToken ports (all four stablecoin-* repos) |
| KVM-07 | Public reporting, May 2024 | Wormhole bridge on Aptos (not Circle) | Similar sender-verification class to KVM-01 | Fixed by Wormhole | No — adjacent pattern only |
| KVM-08 | Incident reporting, undated in sources read | Allbridge Base router (integrator) | Forged Circle CCTP message fed to integrator router, ~$190k USDC drained | Integrator-side; not a Circle contract defect | No |
| KVM-09 | ChainScore Labs advisories (analysis, not confirmed CVEs) | CCTP generally | Classes analysed: nonce replay, attestation/signature edge cases across curves, domain-separator collision, receiveMessage race conditions | No specific unpatched instance claimed | Pattern list only — used as enumeration classes |
| KVM-10 | Project Eleven assessment, Dec 2026 | USDC EVM admin roles | Proxy admin / blacklister / master minter / owner keys flagged quantum-exposed (pauser not exposed) — key-exposure assessment, not a code vulnerability, no CVE | EVM role addresses | No |
| KVM-11 | Disclosed bounty write-up (bugbounty.wiki index, 2026-04-15) | circlefin/malachite consensus (not in scope) | Unbounded future-height vote buffering before signature verification → memory-exhaustion DoS by any peer | Malachite only | No — different repo, excluded |

## Steering applied in this cycle (adjacent variants / cross-chain gaps)
1. **KVM-01 variant hunt (sender verification):** checked in sui-cctp `message_transmitter::receive_message` (plain-text read): attestation verified, destination domain/caller/version checked, nonce marked used, and `stamp_receipt` asserts receipt recipient == auth-caller identifier — the Noble missing-check pattern is **present-as-fixed** on Sui. Aptos equivalent was inventoried but not deep-read before the execution-risk block; recorded as open debt, not a clean bill.
2. **KVM-09 classes (nonce replay / attestation malleability / domain binding):** sui-cctp `attestation.move` enforces exact length = threshold×65, low-s, strictly increasing signer order (kills duplicates), enabled-attester check, v∈{27,28}; `receive_message` marks nonce used before returning the receipt. No unpatched variant found in deep-read scope.
3. **KVM-03/06 role-model steering:** mint-authority pattern checked in stablecoin-sui `treasury.move` — see candidate SUI-1 in gate-records/; privileged-by-design, killed at Gate C, **no match in this map** (not a Gate D duplicate).

## Candidate matching (mandatory)
- Candidate SUI-1 (Sui controller self-set mint allowance): matched against KVM-01…KVM-11 — **no match**. Gate D: NON-DUPLICATE (preliminary; candidate already killed at Verify/Gate C on minimum-privilege grounds, so Gate D is not the kill gate).
- All other leads: pattern leads only, never promoted, no matching performed beyond the class-level steering above.
