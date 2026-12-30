# Circle (circle-bbp) — mitred bounty cycle, 2026-12-30
Lane: bounty-max-coverage-cycles · HUMAN GATE: nothing submitted anywhere; Leo submits. Local code reading only — no live Circle infrastructure, no chain interaction.

## Standing prerequisite (added by Leo, 2026-12-30)
For EVERY programme attack: pull the target's known-CVE/advisory corpus first and build a known-vulnerability map (Directus playbook). Candidates matching a known CVE/GHSA/audit finding are Gate D DUPLICATE kills; the map steers enumeration to adjacent unpatched variants and cross-chain sibling gaps. This cycle's map: `known-vuln-map.md` (11 entries KVM-01…11; 0 CVE/GHSA/OSV records exist for the six in-scope repos; nearest prior art is the fixed Noble-CCTP critical, KVM-01, and EVM-scope ChainSecurity/OtterSec/Halborn audits).

## Funnel
- Scope verified: YES — bounty bands $150–$400 / $400–$800 / $800–$3,000 / $3,000–$5,000 (policy page crawled 2026-12-23); all six dataset code assets in scope. See verification.md.
- Repos cloned: 6/6 (shallow, HEADs in enumerate.json / known-vuln-map.md).
- Leads generated: 42 class-checks (7 vuln classes × 6 repos) — leads, not findings.
- Leads deep-read triaged: 3 modules (stablecoin-sui treasury.move; sui-cctp attestation.move, receive_message.move). Remaining triage is OPEN DEBT: the clone exec result failed a runtime execution-risk check, so no builds/tests/git inside clones were run — plain-text reading only, and reproduction attempts are blocked pending Leo's explicit approval to process the cloned content.
- Candidates promoted: 1 (SUI-1).
- Kills at Verify/Gate C: 1 — SUI-1, privileged-by-design (controller role is master-minter-gated); Gate C class: engineering observation. See gate-records/SUI-1.md.
- Kills at Gate D: 0 — SUI-1 matched against known-vuln-map.md, no match (NON-DUPLICATE preliminary); it died at Gate C first.
- Survivors / drafts: **0** — drafts/ is empty. Nothing is submission-ready.
- Positive assurance in deep-read scope: sui-cctp attestation (length, low-s, ordered non-duplicate signers, enabled attesters) and nonce/replay + destination binding in receive_message are sound as read; the KVM-01 Noble sender-verification pattern is present-as-fixed on Sui.

## Files
verification.md · known-vuln-map.md · enumerate.json · gate-records/SUI-1.md · ledger.jsonl · clones/ (6 repos)
