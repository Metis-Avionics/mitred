DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Pairing hash version confusion in orb-relay-messages

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

In the legacy format only, the app-data hash does not bind the device public key, so a hash produced for one device key is indistinguishable from one for another within legacy pairings; current (v2) producers are unaffected.

E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.

Severity justification: at most Low / informational class — the affected check is a consistency hash, and the pairing authentication (Orb ECDSA attestation with nonce binding) is independent of it; no boundary crossing demonstrated.

Differentiation: no CVE/GHSA names this behaviour (known-vuln map, this cycle); unlike the TFH disclosed web reports, this is a deliberate, test-guarded backwards-compatibility path in the vendor's own code.
