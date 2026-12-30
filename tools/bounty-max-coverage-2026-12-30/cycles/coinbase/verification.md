# coinbase / cb-mpc — Batch 1 lane C: deep per-lead verification, 2026-12-30

Target: `coinbase/cb-mpc` @ HEAD `08420400664f55b9f66ff98166db7fd9a4ebf015`
(release v0.3.0, commit "chore: release v0.3.0 (#139)"), clone in
`clones/cb-mpc/`; sibling `clones/cb-mpc-go` @ `69f56c8` (beta).
Method: local code-trace only, non-destructive, no execution of cloned
content, no live testing. All findings below are read-traced at HEAD.

## Scope (from clones/cb-mpc/BUG_BOUNTY.md, copy of the HackerOne programme)

- Eligible: vulnerabilities reachable through the supported **public C++
  APIs** (`include/cbmpc/api/` — signing, DKG, TDH2). High+ requires a PoC
  through those APIs; for protocol-break PoCs at least one honest party on
  unmodified code, malicious party only via the protocol boundary.
- **Out of scope:** `demo-*` sample code, the C API (`include/cbmpc/c_api/*`).
- Tiers: Critical up to $15,000; High up to $6,000; **Low/Medium $0 (out of
  scope)** — so only a concrete key-compromise / RCE-class flaw counts.

## P1 known-vulnerability map — REFRESHED this lane (prior pull was incomplete)

Prior state: `ghsa-cbmpc.json` was a GitHub **rate-limit error body**, not
advisory data; `nvd-cbmpc.json` = 0 results. The prior lane therefore had
**no working GHSA source**. Refresh (2026-12-30, this lane):

| Source | Result |
|---|---|
| Repo security advisories, coinbase/cb-mpc (GitHub API) | **1 advisory: GHSA-h3cp-c5xm-jjj8** — saved as `ghsa-repo-advisories-2026-12-30.json` |
| Repo security advisories, coinbase/cb-mpc-go | 0 advisories |
| NVD keyword `cb-mpc` (re-queried) | 0 CVEs |
| OSV (cb-mpc-go, Go ecosystem) | `{}` — no vulns |
| Local disclosed corpus (34k+ records) | 80 Coinbase-programme reports; **0 mention cb-mpc / cbmpc** |
| GHSA global DB query (prior file) | UNRESOLVED — rate-limited then; superseded for this repo by the repo-scoped advisory pull above, which succeeded |

### The one known issue — GHSA-h3cp-c5xm-jjj8 (High, no CVE assigned)

"Security vulnerabilities in ECDSA-2PC", published 2026-10-27:
two malicious-participant vulnerabilities in the ECDSA-2PC protocol —
a **key-generation** issue (fixed in **v0.1.1**) and a **signing** issue
(fixed in **v0.2.2**; v0.2.2 is the first release with both fixes).
Acknowledged: keygen — Pranamya / Cantina; signing — 99poros via
HackerOne. Coinbase production unaffected. The advisory publishes **no
technical detail** (verified on the HTML page as well as the API), so
variant analysis rests on the code at HEAD, below. **HEAD v0.3.0 is past
both fixes.** Any ECDSA-2PC malicious-participant key-compromise
candidate in the pre-fix classes is a **Gate D DUPLICATE of
GHSA-h3cp-c5xm-jjj8**.

Adjacent-variant check at HEAD (the map steering, per P1 §4): the 2P
signing/keygen path at HEAD carries the defensive apparatus the advisory
era lacked — interactive valid-Paillier proof at keygen
(`src/cbmpc/protocol/ecdsa_2p.cpp:161–195`), `curve.check()` on peer
points (`ecdsa_2p.cpp:302,322,554–558`), and final signature verification
before output (`ecdsa_2p.cpp:408`). The MP protocols (DKLs / HLNR) are
different constructions and also verify the final signature
(`ecdsa_mp_cb_dkls.cpp:414`, `ecdsa_mp_hlnr.cpp:481`). No unpatched
sibling variant of the GHSA classes was traced.

## Enumeration state

Prior lanes: generic Rust pattern scan, 1,283 files inventoried,
11,022 raw `crypto-signing` hits in cb-mpc (pattern noise, not leads),
491 stored leads — **no crypto-specific deep verification had been
done** (asset-coverage LANE.md named this exact follow-on). This lane
promoted **8 crypto leads** for deep code-trace, in severity order.

## Lead verification (code-traced at HEAD; be-* gate shapes per GATES.md)

### CB1-1 — ECDSA-2PC malicious-participant key compromise (GHSA classes)
- Trace: keygen requires the interactive valid-Paillier proof
  (ecdsa_2p.cpp:161–195); peer points curve-checked; candidate
  signatures verified against the joint key before release (:408).
- **Killed at Verify (fixed at HEAD) + Gate D DUPLICATE
  (GHSA-h3cp-c5xm-jjj8)** for any pre-v0.2.2 form. Record:
  `gate-records/CB1-1-ecdsa2pc-ghsa.md`.

### CB1-2 — Peer-supplied EC points: invalid-curve / small-subgroup
- Trace: `ecurve_t::check()` (base_ecc.cpp:594–604) enforces valid +
  on-curve/in-subgroup + non-infinity, and is called on received points
  across ec_dkg, ecdsa_2p, ecdsa_mp (DKLs/HLNR), OT, PVE, Schnorr and
  the ZK verifiers. For Ed25519, `is_in_subgroup` is a real subgroup
  check (ec25519_core.cpp:953–956 via base_eddsa.cpp:118–120), not an
  on-curve alias. **Killed at Verify — sound at HEAD.**

### CB1-3 — Schnorr-MP / EdDSA-MP nonce handling (rogue-nonce / Wagner)
- Trace (schnorr_mp.cpp sign_batch): nonce shares `Ri` are
  commitment-bound before reveal (`commitment_t` + committed broadcast),
  backed by a batch ZK DL proof verified per peer (:114), every `Ri`
  curve-checked (:112), session-id and commitment-hash consistency
  enforced across parties, peer signature shares `ssi` range-checked
  against q before aggregation (explicit comment: canonical-before-
  arithmetic), and the assembled signature is verified before output
  (:176/:183). BIP340 parity negation of own `ki` matches the aggregate
  R parity — the standard adaptation. **Killed at Verify — sound.**

### CB1-4 — Peer-supplied Paillier modulus without validity proof
- Trace: Paillier is used **only** in ECDSA-2P, where keygen enforces
  the interactive valid-Paillier proof (CB1-1). The MP protocols use no
  Paillier (grep: no hits in ecdsa_mp*.cpp). The one soft spot —
  `paillier_t::convert()` public path rebuilds public state from a
  deserialized modulus with only structural checks, and
  `can_rebuild_private_state()` explicitly does not certify primality
  (base_paillier.cpp:15–19, 51) — is a **local trusted-blob**
  deserialization path, not a peer-message path, and the comment defers
  boundary validation to the caller, which the 2P protocol performs.
  No reachable-through-public-API peer path traced.
- **Gate C: ENGINEERING_OBSERVATION** (theoretical only; no concrete
  reachable flaw — per lane rule, not a security candidate). Record:
  `gate-records/CB1-4-paillier-convert.md`.

### CB1-5 — Peer-message deserialization bounds (memory safety / DoS)
- Trace: `converter_t` enforces `MAX_CONVERT_LEN` on length prefixes
  (convert.cpp convert_len), `MAX_CONTAINER_ELEMENTS` on container
  counts, `at_least()` bounds on reads, string length validation;
  `bn_t::convert` caps serialized bignums at
  `MAX_SERIALIZED_BIGNUM_BYTES` (base_bn.cpp:688–713); `mod_t::convert`
  validates the modulus on read (base_mod.cpp:36–46). **Killed at
  Verify — hardened at HEAD.**

### CB1-6 — TDH2 threshold decryption shares
- Trace: ciphertext `verify()` checks label, IV size, scalar ranges and
  both points (tdh2.cpp:43–58); partial decryptions are checked per
  share (`check_partial_decryption_helper`, :104–111) in both combine
  paths; the public API layer additionally curve-checks the public key
  on entry (api/tdh2.cpp:31–33, "DoS resistance and misuse-hardening").
  **Killed at Verify — sound at HEAD.**

### CB1-7 — `weak_agree_random` biasable session randomness
- Trace: the weak (uncommitted, hash-of-both) agree-random variants are
  used **only** for session-ID generation (internal/protocol/sid.h:27–29);
  the committed variant (agree_random.cpp) guards value agreement.
  A malicious peer can grind/abort to bias a session ID — no key,
  nonce or share material derives from it. By-design, honestly named.
- **Gate C: ENGINEERING_OBSERVATION.** Record:
  `gate-records/CB1-7-weak-agree-random-sid.md`.

### CB1-8 — Share reconstruction (Lagrange / access structure)
- Trace: `ac_t::verify_share_against_ancestors_pub_data` verifies shares
  against published commitments before reconstruction
  (secret_sharing.cpp:400–465); Lagrange pids are positive party
  identifiers from the local access structure, not peer-controlled
  wire values. No duplicate-index / zero-pid wire path traced.
  **Killed at Verify — sound at HEAD (code-traced scope).**

## Funnel

- Raw pattern hits (prior enumeration): 11,022 crypto-signing in cb-mpc
  (+180 in cb-mpc-go); stored leads 491 (generic classes).
- **Promoted to deep verification this lane: 8 crypto leads.**
- Killed at Verify (sound/fixed at HEAD): 5 (CB1-2, 3, 5, 6, 8).
- Killed at Gate D: 1 (CB1-1, DUPLICATE GHSA-h3cp-c5xm-jjj8, also
  fixed-at-HEAD).
- Killed at Gate C: 2 (CB1-4, CB1-7 — ENGINEERING_OBSERVATION,
  theoretical/by-design, no concrete reachable flaw).
- **Survivors: 0. No draft created. Nothing submitted (Leo's gate).**
- Gate D status for survivors: n/a — no candidate reached Gate D with a
  NON-DUPLICATE question; the only UNRESOLVED source is the global GHSA
  DB query (rate-limited), mitigated by the successful repo-scoped
  advisory pull + NVD + OSV + disclosed corpus.

## Stop point

Deep per-lead verification of the cb-mpc crypto surface is **complete
for the 8 promoted leads**. Remaining un-traced surface (lower priority,
not promoted): ZK proof internals (Fischlin, small-primes), VOLE/OT
extension internals, HD BIP32 derivation paths, PVE batch internals —
no lead-level signal pointed into them. Crossfyre (P2): not run — a
C++ MPC library has no locally serveable loopback HTTP surface; 0
Crossfyre leads claimed. P4/P5: no survivors, no dry run performed in
this lane.
