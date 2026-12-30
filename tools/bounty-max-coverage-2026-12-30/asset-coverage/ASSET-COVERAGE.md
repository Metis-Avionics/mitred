# Asset-level coverage run — 2026-12-30

Leo's directive: launch the thousands-of-in-scope-assets coverage. This is
the asset-level pass over the max-coverage pack: every in-scope asset of
the 56 attackable-now programmes plus the 17 widening re-entries,
inventoried, then worked in parallel per-asset-class lanes under the
standing prerequisites (P1–P5) and Gates D/C. **Nothing was submitted;
the human gate is unchanged.**

## Inventory (built, Rust tool in this folder)

Source: `dataset/hackerone_data_raw.json` (421 programmes, 42,163
in-scope assets directory-wide). The 73 programmes in this run hold:

| | count |
|---|---|
| Assets inventoried | **2,351** |
| SOURCE_CODE (code_pipeline class) | 261 |
| Triage-only (all other types) | 2,090 |
| — URL 746 · OTHER 919 · WILDCARD 244 · app IDs 78 · executables 54 · smart contracts 21 · API 13 · hardware 7 · AI models 4 · CIDR 2 · other APK/store 4 | |

By programme-level prior coverage (from `cycles/CYCLES.md`): fully
cycled 18 programmes / 303 assets; partial enumeration 7 / 173;
queued re-entry 17 / 442; not started 31 / 1,433.

Files: `asset-inventory.jsonl`, `asset-inventory.csv`,
`inventory-summary.json` (tool: `src/main.rs`, cargo, Rust — P3).

**Inventoried is not attacked.** The sections below state, per lane,
what was actually cycled, what was triage-only, and what was blocked
with its reason.

## Lane results

### reentry-code-1 (files, stripe, mongodb, bitwarden) — BLOCKED, not cycled
A runtime execution-risk check flagged third-party code content in this
pack; the lane did not clone, build, or run anything and did not work
around the check. All 4 programmes recorded `execution_blocked`.
Completed work: P1 known-vuln maps, scope verification, and Gate D/C
adjudication of map/scope-generated candidates — 16 candidates, all
killed or unresolved, **0 survivors**: stripe S-C1 Gate D duplicate of
disclosed H1 #1575014; mongodb 4 Gate D kills across ≥31 logged CVE IDs
(MCP CVE-2026-159017, C# BSON cluster, Go driver cluster, PyMongo);
bitwarden (VDP) 4 Gate D CVE kills + 1 Gate C scope kill (Vaultwarden ≠
Bitwarden); files F-C1 Gate C/scope kill (the files-sdk CVE belongs to
haydenbleasel, not Files.com — name collision logged). A re-run needs
Leo's approval to process these public repos despite the flag, or a
cleared environment.

### reentry-code-2 (semtech, paypal, elastic, notion) — cycled/triaged, 0 survivors
8 candidates, 8 killed. Semtech cycled (9 LoRa-net repos): S1 Gate C
(by-design unauthenticated forwarder protocol), S2 Verify kill, S3
Gate C (disclosed issue #115). Notion cycled: N1 Gate D (fixed in
@notionhq/client 5.35.2, verified in clone at exactly that version),
N2 Gate C (documented opt-in flag). PayPal triage-only
(scope-unverified assets; clones externally identified and flagged):
innerHTML class Verify-killed; the data-bearing variant is
AIKIDO-2026-313132 in the separate drop-in repo, already fixed — Gate D
by construction, logged as open debt. Elastic triage-only, sampled:
only the in-scope "Software Supply Chain" asset touched (3 repos /
16 workflow files of a several-hundred-repo org — explicitly not
org-wide); E1 Gate C hardening observation, E2 Verify kill. Gate D
sources fully resolved this lane (OSV + GitHub Advisory API, no
UNRESOLVED). Debts recorded: Crossfyre not run (no loopback surface),
P4/P5 dry run not performed.

### reentry-code-3 (3cx, pingidentity, formassembly, finnair_vdp, hyland_software, gocd, torproject, bose_vdp, epicgames) — mixed, 0 survivors
Cycled: 3cx (CVE class does not recur at 10.0.19; 0 candidates),
pingidentity (P1 killed at Gate C — fixture keys by design),
formassembly (known CVE classes absent; F1 Gate C not-confirmed, open
debt), gocd (32 GHSAs mapped; G1 Gate C not-confirmed, open debt).
Partial: hyland_software (P1 map + tree-level inventory of 26,504
paths; content scan not completed). Triage-only with concrete reason:
finnair_vdp (GitHub org has zero public repos — nothing to clone),
torproject (blobless tree-level clone, 486,878 paths; duplicate-rich).
Blocked-with-reason: bose_vdp (scope names no repo/product/URL; none
guessed). Merged: epicgames → epicgames-vdp (same EOS SDK; the
epicgames-vdp cycle folder is an empty scaffold — the EOS cycle is
still owed, with epicgames as the paying handle). An execution-risk
check fired mid-lane on cloned trees; recorded, not worked around;
verification finished code-traced only.

### candidates-code (38 candidate programmes, rerank 19–56) — enumeration-level, 0 survivors
27 cycled to enumeration: prior P1 pulls/enumerations reused and
extended (P3 Rust enumerator), new enumeration for 20 programmes
(cloudflare 12,291 files/638 leads, openmage 14,606/570, aws_vdp
10,799/696, supabase 6,048/1,464, curl 4,933/481, among others). **0
candidates promoted** — sampled high-signal lead classes traced to
test/CI/vendored/caller-configured code. Gate D applied at lead level
only; **no NON-DUPLICATE verdict is claimed** (GitHub Advisory repo API
still UNRESOLVED/rate-limited); Gate C never reached. 7
execution_blocked (defectdojo, ruby, valve, nodejs, automattic,
concretecms, discourse — prior clones are .git-only trees and a
runtime check barred checkout inside them). 4 skipped-with-reason
(equifax — no code asset; epicgames-vdp — licence-gated, not publicly
cloneable; central-security-project — no specific repo named;
snapchat — sole code row is a live API, not a repo). New P1 OSV pulls
banked for 20 programmes. **Honest stop point: this lane stopped at
enumeration + lead-level triage; deep per-lead verification was not
done** (ranked follow-on in its LANE.md).

### triage-only (2,090 non-code assets) — all classified, zero live testing
Rust classifier (17 auditable rules, each record carries its rule):
blocked_live_host_only 1,791 · triage_complete_no_local_route 102 ·
blocked_mobile_install 88 · informational_out_of_local_scope 44 ·
blocked_needs_account 40 · informational_duplicate_surface 17 (each
names the code asset it duplicates) · blocked_hardware_or_device 8.
63 programmes have non-code assets; 42 ride on a programme with a
code-pipeline asset, 21 are non-code-only. **Triaged is not attacked:
no host was requested, probed, or scanned; no account, app, or device
was touched.**

## Coverage accounting (honest)

| measure | count |
|---|---|
| Assets inventoried | 2,351 (73 programmes) |
| Assets on programmes fully cycled before this run | 303 |
| Assets on programmes cycled/triaged at asset level in this run | re-entry lanes: 17 programmes (126 structured-scope assets + externally identified public repos); candidates-code: 27 programmes enumerated |
| Assets triage-classified (non-code) | 2,090 of 2,090 |
| Assets blocked with reason | reentry-code-1: 4 programmes execution_blocked; candidates-code: 7 programmes execution_blocked + 4 skipped; triage classes blocked_*: 1,927 |
| Candidates this run | 24 promoted to gates (16 + 8) + 2 Gate-C-gated leads (F1, G1) |
| Survivors this run | **0** (estate total remains 1: OKG C1, draft in `cycles/okg/drafts/`) |
| Submitted | **0** |

Rerank consequence (theLiGI, qualitative, from settled outcomes):
duplicate-rich and already-fixed fields dominate the re-entries
(Stripe/MongoDB/Bitwarden/Tor) — the P1 map kills before verification
effort, which is the system working. The highest-value follow-on is
unchanged and now larger: a cleared-environment round for the
execution-blocked programmes (reentry-code-1's four, candidates-code's
seven, plus round-1/2's Omarchy/MoonPay/TRON/Netflix/Nebius), then
deep per-lead verification (supabase → nextcloud → coinbase cb-mpc),
then the owed EOS cycle under epicgames.

Ledger: 96 lane entries appended to `ledger-entries.jsonl` (125 → 221,
all `suppression_allowed=false`); triage records carry their own
per-asset ledger in `triage-only/triage-results.jsonl`.
