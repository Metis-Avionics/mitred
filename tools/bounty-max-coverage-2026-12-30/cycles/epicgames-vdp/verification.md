# epicgames-vdp (paying handle: epicgames) — Batch 1 lane D verification, 2026-12-30

Outcome: **SKIP-WITH-REASON (licence/account-gated asset), cycle still owed to a Leo-cleared acquisition.** Survivors: 0. Candidates promoted: 0. Nothing submitted.

## What was run
- P1 known-vuln map: built (see known-vuln-map.md). No Epic EOS CVE/GHSA exists in OSV/NVD/web search; the only "EOS/eCos" CVEs are Microchip eCos — name collision, excluded.
- Scope re-verified from the search-indexed HackerOne policy_scopes page for epicgames: "EOS C# SDK" is an in-scope, Critical, bounty-eligible Executable asset whose only distribution point is the Epic Developer Portal download API; "EpicOnlineServices" is separately in scope on the paying programme. The epicgames-vdp twin is a VDP (no bounty) — epicgames remains the paying handle of record for this merged surface.
- Enumerate / verify / Gate D / Gate C on code: **not reachable** — there is no code to enumerate.

## Why the cycle cannot run here (not a workaround target)
1. The EOS SDK is not publicly cloneable or downloadable anonymously: every public wrapper project states the SDK is excluded from its repo and must be fetched from the Epic Developer Portal under the downloader's own Epic account and the EOS Developer Agreement; portal downloads are signed, expiring URLs.
2. Obtaining it therefore requires Leo's own Epic account + agreement acceptance — an identity/licence gate that is Leo's alone (same class as KYC/licence-application gates in standing rules). An agent must not create an Epic account, accept the EOS Developer Agreement, or pull a mirrored SDK copy of unverifiable provenance (a third-party mirror would also break the evidence chain: version/hash could not be tied to Epic's release).
3. No execution-risk workaround was attempted; no mirror was fetched.

## Funnel
Assets in scope (merged surface): 1 (EOS SDK) → obtained 0 → enumerated 0 → candidates 0 → Gate D n/a → Gate C n/a → survivors 0.
Crossfyre (P2): not run — no code, no loopback surface. P4/P5: no survivors, no dry run (no gated-out candidate exists to run one on).

## Exactly where the lane stopped
Stopped at acquisition, before enumeration. To unblock, Leo (only) downloads the EOS C# SDK (and/or C SDK) from the Epic Developer Portal and places it in `cycles/epicgames-vdp/clones/`; the full pipeline (map refresh → enumerate → verify → Gate D → Gate C) is then a straight re-run. This is recorded as open debt, not a kill of the asset.
