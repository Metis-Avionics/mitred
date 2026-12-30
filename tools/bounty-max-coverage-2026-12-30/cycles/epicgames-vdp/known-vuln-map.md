# epicgames-vdp — P1 known-vulnerability map (Batch 1 lane D, 2026-12-30)
Paying handle of record: **epicgames** (merged; epicgames-vdp is the VDP twin — same EOS SDK surface, not double-queued).
Asset: EOS SDK / EOS C# SDK (SOURCE_CODE + DOWNLOADABLE_EXECUTABLES).

| Source | Query | Result |
|---|---|---|
| HackerOne scope (search-indexed policy_scopes, epicgames) | EOS C# SDK asset | In scope, Critical, bounty-eligible on epicgames; download URL is the Epic Developer Portal API (`dev.epicgames.com/portal/api/v2/services/sdk/download/?sdkType=c_sharp`); asset shows 2 resolved reports (0%) — attention exists, titles not in any local corpus |
| OSV | Epic EOS SDK package | No OSV-covered public package exists (SDK is not published to a public registry) — map leg UNRESOLVED-by-construction |
| NVD / web CVE search 2026-12-30 | "Epic Online Services" / "EOS SDK" CVE | No Epic EOS CVE found. All CVE hits are **Microchip eCos** (CVE-2026-86568/-86569) — a name collision, explicitly NOT Epic EOS; recorded so it is never mis-mapped |
| Local disclosed corpus (gold, 2026-12-30) | handle epicgames-vdp | 0 rows (`no-feed-rows` — absence is NOT zero attention) |
| Local disclosed corpus (silver) | "epic" | 3 hits, none verified as EOS SDK code reports (prior lane) |
| Third-party EOS wrappers (GitHub, search 2026-12-30) | SDK redistribution | Wrappers uniformly state the SDK is NOT included and must be downloaded from the Epic Developer Portal under the user's own account ("I have not right to redistribute it" — GD-EOS); portal issues signed, expiring download URLs |

Map verdict: no known EOS CVE/GHSA exists to steer by; the binding constraint is acquisition, not duplication.
