# Authenticated CI + the mitred angle (2026-12-29)

Local design + prototype only. Nothing pushed, dispatched, published or
sent. No GitHub Actions run is claimed — Actions execution remains
UNPROVEN until Leo dispatches it (same status as the 2026-12-19 CI proof
pack and the 2026-12-25 binary-first pack).

## Plain verdict

**Yes — this is a genuine mitred angle, and the trust model is buildable
today from parts already in the programme.** An unauthenticated CI
pipeline is an unauthenticated *publisher*: whoever can trigger a run, a
fork workflow, a tag-pinned action or a persistent runner can ship code
under the project's name. Mitred's answer is to treat a CI run exactly
like a finding — it does not promote on its own say-so. A run becomes
TRUSTED only after identity, authorisation, pinning, provenance and a
publish gate verify in order, each stage receipted, none skippable.

Product shape: **"authenticated CI" as a mitred lane** — the same
forced unified DAG (`mitred.run_cycle`), the same signed-receipt and
FindingPolicy discipline, pointed at the supply chain itself. Sales
line: *your pipeline is part of your attack surface; mitred proves who
ran what, from which commit, on which runner, and what it produced —
before anything is allowed to publish.*

## The trust chain (prototype: `src/ci_trust.py`, one tool, five stages)

`run_ci_cycle(claims, manifest)` is the sole entry; direct stage calls
refuse by name. Stages, in order, each emitting a signed hash-chained
receipt:

1. **authenticate** — GitHub OIDC claims checked: trusted issuer,
   audience `mitred-ci`, expiry/issued-at window, subject bound to
   `repo:<org>/<repo>:ref:<ref>`, `run_id` replay refused.
2. **authorize** — manifest must match the OIDC identity (repo + ref);
   `pull_request_target` banned; fork runs may not hold
   `contents: write`; `write-all` banned; `id-token: write` allowed
   only in the attestation job; runner labels allowlisted and runner
   must be ephemeral.
3. **verify_pins** — every action pinned to a full 40-hex commit SHA
   (tag pins refuse), runner image and tools digest-pinned (`sha256:`).
4. **provenance** — SLSA-v1-shaped provenance: artifact subject +
   sha256, builder = workflow ref, invocation configSource + commit
   digest, materials = the source commit. Provenance hash receipted.
5. **publish_gate** — publishing requires the attestation job and
   `attestations: write`; a build-only run can never silently publish.

Chain verification re-derives every signature and predecessor hash;
tampering with any receipt refuses (`chain: bad signature`).

## Evidence (prototype-package scope)

Tests **14/14 passed** (`tests/test_ci_trust.py`, `evidence/run.txt`):
happy path TRUSTED with 5 receipts and a verifiable chain; refusals for
wrong audience, expired token, subject spoof, run replay, ref mismatch,
`pull_request_target`, fork-with-write, `write-all`, tag-pinned action,
untrusted runner, publish-without-attestation, direct stage call, and
tampered receipt chain. One real bug was caught and fixed during the
build (expiry window accepted already-expired tokens; regression is
`t_expired`).

## How this composes with what already exists

- **2026-12-19 CI proof pack / 2026-12-25 binary-first pack:** lanes,
  deterministic tarballs, checksum-before-extract consumer verify —
  all still UNPROVEN on Actions. This pack adds the missing identity
  layer above them; it does not supersede their evidence status.
- **Fat-LTO dist profile:** build step in the template; speed-first,
  publish-gated.
- **Crossfyre five-engine uniform CI (parallel lane):** engines run
  *inside* the authenticated run as lead-only lanes; their output is
  evidence under the run's provenance, never a verdict.
- **Swiss-cheese / frameworks:** CI compromise maps ATT&CK T1195
  (Supply Chain Compromise) and T1552/T1550-class credential misuse,
  D3FEND hardening/detection countermeasures, CWE-829 (untrusted
  control sphere) / CWE-494-class integrity failures — fixture
  mappings here, to be resolved against the signed framework dataset
  releases before any report claims them.
- **IR replay:** a compromised-run investigation replays from the
  receipt chain — who/what/when is in the receipts, not in mutable logs.

## Production shape (not built, not claimed)

- Replace HMAC prototype signer with **Sigstore keyless signing**
  (Fulcio/Rekor via OIDC) for attestations and **ML-DSA-65** stage
  receipts in the mitred gateway, matching FindingPolicy custody.
- GitHub `release` environment protection rules + required reviewers
  as the human gate on publish; branch protection requiring the
  authenticated workflow as a status check.
- Self-hosted runners only if ephemeral, single-job, image
  digest-pinned and egress-fenced; otherwise GitHub-hosted labels.
- Consumer verification (attestation + provenance digest before
  extract/exec) as the default install route — extends the binary-first
  pack's checksum check to identity.

## Leo gates / owed proof

1. Real action SHAs, reviewed — placeholders in
   `workflows/authenticated-ci.yml` refuse by construction; no SHAs
   were invented for this pack.
2. First dispatch with `publish=false`, then `publish=true` (Leo).
3. Workflow files reach repos only via Leo push or GitHub App
   `workflows` permission — unchanged blocker.
4. Kali/CI proof: Sigstore attestation round-trip, environment
   protection behaviour, runner-image pinning on the real pool.

## Limits

Fixture claims/manifests only; no live OIDC token, no Sigstore, no
Actions run, no real mitred binary. HMAC is a prototype signer.
Framework IDs are fixture mappings. Scope label: **prototype-package
scope** for every number in this pack.
