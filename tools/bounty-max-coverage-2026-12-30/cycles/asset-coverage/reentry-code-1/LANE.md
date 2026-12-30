# LANE reentry-code-1 — SUMMARY, 2026-12-30

Programmes: files, stripe, mongodb, bitwarden (re-entry SOURCE_CODE group 1).
**Honest headline: 0 programmes fully cycled. All 4 are BLOCKED (execution_blocked) / triage-only.** An execution-risk check flagged third-party code content in this pack; per lane instructions that is recorded as an outcome, never worked around — no clones were made, no third-party code was built, run, or tested. Enumeration therefore did not happen; what was completed is P1 (known-vuln maps, advisory/disclosed-report traced), scope verification from reentries.json + inventory, and Gate D / Gate C adjudication of the candidates the maps and scope instructions themselves generate. Inventoried is NOT attacked — this lane does not claim otherwise.

## Per-programme funnel

| Programme | In-scope assets (inventory) | Code assets in re-entry evidence | Leads (Crossfyre) | Candidates | Gate kills | Survivors |
|---|---|---|---|---|---|---|
| files | 10 | 7 SDK repos + MCP | 0 (not run) | 2 | F-C1 Gate C/scope (CVE-2026-158890 is haydenbleasel/files-sdk, NOT Files.com) | 0 |
| stripe | 58 | munkisrv, SDKs, stripe/ai, link-cli/purl/mpp-*, connectors, Metronome SDKs | 0 (not run) | 3 | S-C1 Gate D dup H1 #1575014; S-C2 Gate D dup CVE-2026-41432 (downstream) + Gate C observation | 0 |
| mongodb | 29 | 10 driver families + libmongocrypt, Server, Evergreen, MCP server, mongodb org | 0 (not run) | 5 | M-C1 Gate D CVE-2026-159017/GHSA-8rgp-3933-3hp2; M-C2 Gate D C# cluster (12 CVEs); M-C3 Gate D CVE-2026-81521/-107325/-107324; M-C4 Gate D PyMongo (5 CVEs) | 0 |
| bitwarden (VDP, no bounties) | 29 | 16 repos | 0 (not run) | 6 | B-C1 Gate D CVE-2026-43639; B-C2 Gate D CVE-2026-60104; B-C3 Gate D CVE-2026-57522; B-C4 Gate D CVE-2023-27706/-38840; B-C5 Gate C/scope (Vaultwarden ≠ Bitwarden) | 0 |

Unresolved (open_debt, Gate D UNRESOLVED): F-C2, S-C3, M-C5, B-C6 — hypotheses that need code examination, which is blocked. They are not findings.
Crossfyre (P2): not run in any programme — no locally serveable loopback surface without a clone; pin v0.1.50 not verified here; 0 engine leads claimed, per-engine funnel is 0/0/0/0/0.
P4/P5: apply only to survivors — 0 survivors, not applied, no dry runs created under this lane's instruction set.
Human gate: nothing submitted to HackerOne; no submission drafts exist (there is nothing surviving to draft).

## What a re-run needs
Leo / parent approval to process (clone and locally harness) these specific public repos despite the execution-risk flag, or an agent environment where that check clears. On re-run: shallow-clone the named repos, run the BSON-bounds sibling-driver lane (mongodb), munkisrv signed-URL lane (stripe), Files.com SDK path/URL lane, and Bitwarden server sibling-authz lane, with full OSV pulls to close the UNRESOLVED Gate D records.
