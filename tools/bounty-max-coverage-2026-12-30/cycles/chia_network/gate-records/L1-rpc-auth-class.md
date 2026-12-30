# Lead L1 — RPC authentication / CSRF / passphrase class (chia-blockchain)

Source→sink story considered: unauthenticated remote or local caller reaches wallet/full-node RPC
(send_transaction, get_private_key) because RPC credential handling is weak.

## Verify (Step 4) — KILLED at verify + Gate D + Gate C
- Current HEAD (1318d9c8a7a6129fd0d871da2bd7e4b0b34f0a22): RPC and daemon servers build TLS via
  `ssl_context_for_server` with `ssl_context.verify_mode = ssl.CERT_REQUIRED` (chia/server/server.py:70,99)
  — mutual TLS with Chia's private CA is mandatory, not optional.
- Default bind is `self_hostname: "localhost"` (chia/util/initial-config.yaml:5); binding 0.0.0.0 occurs
  only in simulator config code (chia/cmds/sim_funcs.py:108).
- No source→sink story survives: an attacker without a client cert signed by the user's private CA
  cannot complete the TLS handshake, let alone reach send_transaction/get_private_key.

## Gate D — DUPLICATE
Queries: NVD keyword "chia blockchain" (4 hits), OSV PyPI/crates/GIT, web search, CHANGELOG.
Nearest priors — this exact class, three times over:
- CVE-2026-3192 — _authenticate / RPC Credential Handler, improper authentication (CWE-287/306)
- CVE-2026-3193 = GHSA-4g2q-86h2-35w4 — /send_transaction CSRF (CWE-352/862)
- CVE-2026-3194 — send_transaction/get_private_key missing authentication (CWE-306/287)
All three record the vendor's bug-bounty rejection verbatim: "This is by design. The user is
responsible for host security." Difference of any new variant: none material — same surface, same
vendor position, stronger auth in current code. **Verdict: DUPLICATE.**

## Gate C
Classification: engineering observation / by-design configuration risk (host operator exposing RPC),
not a security vulnerability in default configuration. Minimum privilege: would require a user who
deliberately rebinds RPC beyond localhost AND distributes CA certs — no minimum-privilege attacker
exists in the default config. **KILLED — not submittable. suppression_allowed: false** (recorded, not suppressed: future RPC surfaces with non-localhost defaults would reopen this).
