
===== variant 0 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Legacy hash downgrade in Orb pairing app-data verification

E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.

In the legacy format only, the app-data hash does not bind the device public key, so a hash produced for one device key is indistinguishable from one for another within legacy pairings; current (v2) producers are unaffected.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

Severity justification: at most Low / informational class — the affected check is a consistency hash, and the pairing authentication (Orb ECDSA attestation with nonce binding) is independent of it; no boundary crossing demonstrated.

Differentiation: related hardening exists in the same file (v2 length-prefixed, key-bound hash), but the legacy acceptance remains reachable for version 0/1 payloads.

===== variant 1 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# AppAuthenticatedData::verify accepts pre-v2 hashes that do not bind the device key (legacy compat path)

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

The legacy hash can be recomputed by anyone who knows the public app-data fields, because it is an unkeyed hash over non-secret fields.

E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.

Severity justification: requested tier reflects potential, not demonstrated exploitation (local crate tests only).

Differentiation: no CVE/GHSA names this behaviour (known-vuln map, this cycle); unlike the TFH disclosed web reports, this is a deliberate, test-guarded backwards-compatibility path in the vendor's own code.

===== variant 2 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# orb-relay-messages: legacy (v0/v1) app-data hash accepted without device public key binding

E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.

In the legacy format only, the app-data hash does not bind the device public key, so a hash produced for one device key is indistinguishable from one for another within legacy pairings; current (v2) producers are unaffected.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

Severity justification: requested tier reflects potential, not demonstrated exploitation (local crate tests only).

Differentiation: the vendor explicitly guards the adjacent case (device key present in a pre-v2 payload is rejected), which shows the unbound-empty-key acceptance is intentional compat, not an overlooked check.

===== variant 3 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# orb-relay-messages: legacy (v0/v1) app-data hash accepted without device public key binding

E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.

The legacy hash can be recomputed by anyone who knows the public app-data fields, because it is an unkeyed hash over non-secret fields.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

Severity justification: requested tier reflects potential, not demonstrated exploitation (local crate tests only).

Differentiation: the vendor explicitly guards the adjacent case (device key present in a pre-v2 payload is rejected), which shows the unbound-empty-key acceptance is intentional compat, not an overlooked check.

===== variant 4 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Pairing hash version confusion in orb-relay-messages

In the legacy format only, the app-data hash does not bind the device public key, so a hash produced for one device key is indistinguishable from one for another within legacy pairings; current (v2) producers are unaffected.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.

Severity justification: at most Low / informational class — the affected check is a consistency hash, and the pairing authentication (Orb ECDSA attestation with nonce binding) is independent of it; no boundary crossing demonstrated.

Differentiation: the vendor explicitly guards the adjacent case (device key present in a pre-v2 payload is rejected), which shows the unbound-empty-key acceptance is intentional compat, not an overlooked check.

===== variant 5 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Pairing hash version confusion in orb-relay-messages

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

Accepting legacy versions weakens the pairing consistency check compared with v2.

E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.

Severity justification: requested tier reflects potential, not demonstrated exploitation (local crate tests only).

Differentiation: the vendor explicitly guards the adjacent case (device key present in a pre-v2 payload is rejected), which shows the unbound-empty-key acceptance is intentional compat, not an overlooked check.

===== variant 6 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# orb-relay-messages: legacy (v0/v1) app-data hash accepted without device public key binding

E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.

The legacy hash can be recomputed by anyone who knows the public app-data fields, because it is an unkeyed hash over non-secret fields.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

Severity justification: requested tier reflects potential, not demonstrated exploitation (local crate tests only).

Differentiation: the vendor explicitly guards the adjacent case (device key present in a pre-v2 payload is rejected), which shows the unbound-empty-key acceptance is intentional compat, not an overlooked check.

===== variant 7 =====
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

===== variant 8 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# orb-relay-messages: legacy (v0/v1) app-data hash accepted without device public key binding

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

Accepting legacy versions weakens the pairing consistency check compared with v2.

E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.

Severity justification: requested tier reflects potential, not demonstrated exploitation (local crate tests only).

Differentiation: related hardening exists in the same file (v2 length-prefixed, key-bound hash), but the legacy acceptance remains reachable for version 0/1 payloads.

===== variant 9 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Legacy hash downgrade in Orb pairing app-data verification

E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.

In the legacy format only, the app-data hash does not bind the device public key, so a hash produced for one device key is indistinguishable from one for another within legacy pairings; current (v2) producers are unaffected.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

Severity justification: requested tier reflects potential, not demonstrated exploitation (local crate tests only).

Differentiation: related hardening exists in the same file (v2 length-prefixed, key-bound hash), but the legacy acceptance remains reachable for version 0/1 payloads.

===== variant 10 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Legacy hash downgrade in Orb pairing app-data verification

E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.

Accepting legacy versions weakens the pairing consistency check compared with v2.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

Severity justification: impact is bounded to legacy-format pairings; v2 is the current producer format.

Differentiation: the vendor explicitly guards the adjacent case (device key present in a pre-v2 payload is rejected), which shows the unbound-empty-key acceptance is intentional compat, not an overlooked check.

===== variant 11 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Pairing hash version confusion in orb-relay-messages

Accepting legacy versions weakens the pairing consistency check compared with v2.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.

Severity justification: at most Low / informational class — the affected check is a consistency hash, and the pairing authentication (Orb ECDSA attestation with nonce binding) is independent of it; no boundary crossing demonstrated.

Differentiation: the vendor explicitly guards the adjacent case (device key present in a pre-v2 payload is rejected), which shows the unbound-empty-key acceptance is intentional compat, not an overlooked check.

===== variant 12 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Legacy hash downgrade in Orb pairing app-data verification

E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.

The legacy hash can be recomputed by anyone who knows the public app-data fields, because it is an unkeyed hash over non-secret fields.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

Severity justification: requested tier reflects potential, not demonstrated exploitation (local crate tests only).

Differentiation: related hardening exists in the same file (v2 length-prefixed, key-bound hash), but the legacy acceptance remains reachable for version 0/1 payloads.

===== variant 13 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Pairing hash version confusion in orb-relay-messages

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

The legacy hash can be recomputed by anyone who knows the public app-data fields, because it is an unkeyed hash over non-secret fields.

E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.

Severity justification: impact is bounded to legacy-format pairings; v2 is the current producer format.

Differentiation: no CVE/GHSA names this behaviour (known-vuln map, this cycle); unlike the TFH disclosed web reports, this is a deliberate, test-guarded backwards-compatibility path in the vendor's own code.

===== variant 14 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# AppAuthenticatedData::verify accepts pre-v2 hashes that do not bind the device key (legacy compat path)

Accepting legacy versions weakens the pairing consistency check compared with v2.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.

Severity justification: impact is bounded to legacy-format pairings; v2 is the current producer format.

Differentiation: related hardening exists in the same file (v2 length-prefixed, key-bound hash), but the legacy acceptance remains reachable for version 0/1 payloads.

===== variant 15 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# AppAuthenticatedData::verify accepts pre-v2 hashes that do not bind the device key (legacy compat path)

E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.

Accepting legacy versions weakens the pairing consistency check compared with v2.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

Severity justification: at most Low / informational class — the affected check is a consistency hash, and the pairing authentication (Orb ECDSA attestation with nonce binding) is independent of it; no boundary crossing demonstrated.

Differentiation: related hardening exists in the same file (v2 length-prefixed, key-bound hash), but the legacy acceptance remains reachable for version 0/1 payloads.

===== variant 16 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Legacy hash downgrade in Orb pairing app-data verification

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

In the legacy format only, the app-data hash does not bind the device public key, so a hash produced for one device key is indistinguishable from one for another within legacy pairings; current (v2) producers are unaffected.

E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.

Severity justification: at most Low / informational class — the affected check is a consistency hash, and the pairing authentication (Orb ECDSA attestation with nonce binding) is independent of it; no boundary crossing demonstrated.

Differentiation: related hardening exists in the same file (v2 length-prefixed, key-bound hash), but the legacy acceptance remains reachable for version 0/1 payloads.

===== variant 17 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# orb-relay-messages: legacy (v0/v1) app-data hash accepted without device public key binding

The legacy hash can be recomputed by anyone who knows the public app-data fields, because it is an unkeyed hash over non-secret fields.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.

Severity justification: impact is bounded to legacy-format pairings; v2 is the current producer format.

Differentiation: no CVE/GHSA names this behaviour (known-vuln map, this cycle); unlike the TFH disclosed web reports, this is a deliberate, test-guarded backwards-compatibility path in the vendor's own code.

===== variant 18 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Pairing hash version confusion in orb-relay-messages

In the legacy format only, the app-data hash does not bind the device public key, so a hash produced for one device key is indistinguishable from one for another within legacy pairings; current (v2) producers are unaffected.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.

Severity justification: requested tier reflects potential, not demonstrated exploitation (local crate tests only).

Differentiation: the vendor explicitly guards the adjacent case (device key present in a pre-v2 payload is rejected), which shows the unbound-empty-key acceptance is intentional compat, not an overlooked check.

===== variant 19 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Pairing hash version confusion in orb-relay-messages

E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.

The legacy hash can be recomputed by anyone who knows the public app-data fields, because it is an unkeyed hash over non-secret fields.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

Severity justification: impact is bounded to legacy-format pairings; v2 is the current producer format.

Differentiation: the vendor explicitly guards the adjacent case (device key present in a pre-v2 payload is rejected), which shows the unbound-empty-key acceptance is intentional compat, not an overlooked check.

===== variant 20 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Legacy hash downgrade in Orb pairing app-data verification

E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.

The legacy hash can be recomputed by anyone who knows the public app-data fields, because it is an unkeyed hash over non-secret fields.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

Severity justification: impact is bounded to legacy-format pairings; v2 is the current producer format.

Differentiation: related hardening exists in the same file (v2 length-prefixed, key-bound hash), but the legacy acceptance remains reachable for version 0/1 payloads.

===== variant 21 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Pairing hash version confusion in orb-relay-messages

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

The legacy hash can be recomputed by anyone who knows the public app-data fields, because it is an unkeyed hash over non-secret fields.

E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.

Severity justification: requested tier reflects potential, not demonstrated exploitation (local crate tests only).

Differentiation: no CVE/GHSA names this behaviour (known-vuln map, this cycle); unlike the TFH disclosed web reports, this is a deliberate, test-guarded backwards-compatibility path in the vendor's own code.

===== variant 22 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# AppAuthenticatedData::verify accepts pre-v2 hashes that do not bind the device key (legacy compat path)

In the legacy format only, the app-data hash does not bind the device public key, so a hash produced for one device key is indistinguishable from one for another within legacy pairings; current (v2) producers are unaffected.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.

Severity justification: requested tier reflects potential, not demonstrated exploitation (local crate tests only).

Differentiation: no CVE/GHSA names this behaviour (known-vuln map, this cycle); unlike the TFH disclosed web reports, this is a deliberate, test-guarded backwards-compatibility path in the vendor's own code.

===== variant 23 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# AppAuthenticatedData::verify accepts pre-v2 hashes that do not bind the device key (legacy compat path)

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

Accepting legacy versions weakens the pairing consistency check compared with v2.

E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.

Severity justification: at most Low / informational class — the affected check is a consistency hash, and the pairing authentication (Orb ECDSA attestation with nonce binding) is independent of it; no boundary crossing demonstrated.

Differentiation: the vendor explicitly guards the adjacent case (device key present in a pre-v2 payload is rejected), which shows the unbound-empty-key acceptance is intentional compat, not an overlooked check.

===== variant 24 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# orb-relay-messages: legacy (v0/v1) app-data hash accepted without device public key binding

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

In the legacy format only, the app-data hash does not bind the device public key, so a hash produced for one device key is indistinguishable from one for another within legacy pairings; current (v2) producers are unaffected.

E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.

Severity justification: impact is bounded to legacy-format pairings; v2 is the current producer format.

Differentiation: the vendor explicitly guards the adjacent case (device key present in a pre-v2 payload is rejected), which shows the unbound-empty-key acceptance is intentional compat, not an overlooked check.

===== variant 25 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# AppAuthenticatedData::verify accepts pre-v2 hashes that do not bind the device key (legacy compat path)

E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.

Accepting legacy versions weakens the pairing consistency check compared with v2.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

Severity justification: requested tier reflects potential, not demonstrated exploitation (local crate tests only).

Differentiation: related hardening exists in the same file (v2 length-prefixed, key-bound hash), but the legacy acceptance remains reachable for version 0/1 payloads.

===== variant 26 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Legacy hash downgrade in Orb pairing app-data verification

The legacy hash can be recomputed by anyone who knows the public app-data fields, because it is an unkeyed hash over non-secret fields.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.

Severity justification: requested tier reflects potential, not demonstrated exploitation (local crate tests only).

Differentiation: the vendor explicitly guards the adjacent case (device key present in a pre-v2 payload is rejected), which shows the unbound-empty-key acceptance is intentional compat, not an overlooked check.

===== variant 27 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# AppAuthenticatedData::verify accepts pre-v2 hashes that do not bind the device key (legacy compat path)

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

The legacy hash can be recomputed by anyone who knows the public app-data fields, because it is an unkeyed hash over non-secret fields.

E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.

Severity justification: requested tier reflects potential, not demonstrated exploitation (local crate tests only).

Differentiation: related hardening exists in the same file (v2 length-prefixed, key-bound hash), but the legacy acceptance remains reachable for version 0/1 payloads.

===== variant 28 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# AppAuthenticatedData::verify accepts pre-v2 hashes that do not bind the device key (legacy compat path)

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

Accepting legacy versions weakens the pairing consistency check compared with v2.

E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.

Severity justification: impact is bounded to legacy-format pairings; v2 is the current producer format.

Differentiation: related hardening exists in the same file (v2 length-prefixed, key-bound hash), but the legacy acceptance remains reachable for version 0/1 payloads.

===== variant 29 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Pairing hash version confusion in orb-relay-messages

The legacy hash can be recomputed by anyone who knows the public app-data fields, because it is an unkeyed hash over non-secret fields.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.

Severity justification: impact is bounded to legacy-format pairings; v2 is the current producer format.

Differentiation: no CVE/GHSA names this behaviour (known-vuln map, this cycle); unlike the TFH disclosed web reports, this is a deliberate, test-guarded backwards-compatibility path in the vendor's own code.

===== variant 30 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Pairing hash version confusion in orb-relay-messages

The legacy hash can be recomputed by anyone who knows the public app-data fields, because it is an unkeyed hash over non-secret fields.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.

Severity justification: requested tier reflects potential, not demonstrated exploitation (local crate tests only).

Differentiation: related hardening exists in the same file (v2 length-prefixed, key-bound hash), but the legacy acceptance remains reachable for version 0/1 payloads.

===== variant 31 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Pairing hash version confusion in orb-relay-messages

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

The legacy hash can be recomputed by anyone who knows the public app-data fields, because it is an unkeyed hash over non-secret fields.

E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.

Severity justification: requested tier reflects potential, not demonstrated exploitation (local crate tests only).

Differentiation: the vendor explicitly guards the adjacent case (device key present in a pre-v2 payload is rejected), which shows the unbound-empty-key acceptance is intentional compat, not an overlooked check.

===== variant 32 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# orb-relay-messages: legacy (v0/v1) app-data hash accepted without device public key binding

In the legacy format only, the app-data hash does not bind the device public key, so a hash produced for one device key is indistinguishable from one for another within legacy pairings; current (v2) producers are unaffected.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.

Severity justification: at most Low / informational class — the affected check is a consistency hash, and the pairing authentication (Orb ECDSA attestation with nonce binding) is independent of it; no boundary crossing demonstrated.

Differentiation: the vendor explicitly guards the adjacent case (device key present in a pre-v2 payload is rejected), which shows the unbound-empty-key acceptance is intentional compat, not an overlooked check.

===== variant 33 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# AppAuthenticatedData::verify accepts pre-v2 hashes that do not bind the device key (legacy compat path)

In the legacy format only, the app-data hash does not bind the device public key, so a hash produced for one device key is indistinguishable from one for another within legacy pairings; current (v2) producers are unaffected.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.

Severity justification: at most Low / informational class — the affected check is a consistency hash, and the pairing authentication (Orb ECDSA attestation with nonce binding) is independent of it; no boundary crossing demonstrated.

Differentiation: related hardening exists in the same file (v2 length-prefixed, key-bound hash), but the legacy acceptance remains reachable for version 0/1 payloads.

===== variant 34 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Legacy hash downgrade in Orb pairing app-data verification

E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.

The legacy hash can be recomputed by anyone who knows the public app-data fields, because it is an unkeyed hash over non-secret fields.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

Severity justification: impact is bounded to legacy-format pairings; v2 is the current producer format.

Differentiation: the vendor explicitly guards the adjacent case (device key present in a pre-v2 payload is rejected), which shows the unbound-empty-key acceptance is intentional compat, not an overlooked check.

===== variant 35 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# orb-relay-messages: legacy (v0/v1) app-data hash accepted without device public key binding

E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.

In the legacy format only, the app-data hash does not bind the device public key, so a hash produced for one device key is indistinguishable from one for another within legacy pairings; current (v2) producers are unaffected.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

Severity justification: impact is bounded to legacy-format pairings; v2 is the current producer format.

Differentiation: related hardening exists in the same file (v2 length-prefixed, key-bound hash), but the legacy acceptance remains reachable for version 0/1 payloads.

===== variant 36 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# orb-relay-messages: legacy (v0/v1) app-data hash accepted without device public key binding

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

In the legacy format only, the app-data hash does not bind the device public key, so a hash produced for one device key is indistinguishable from one for another within legacy pairings; current (v2) producers are unaffected.

E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.

Severity justification: at most Low / informational class — the affected check is a consistency hash, and the pairing authentication (Orb ECDSA attestation with nonce binding) is independent of it; no boundary crossing demonstrated.

Differentiation: the vendor explicitly guards the adjacent case (device key present in a pre-v2 payload is rejected), which shows the unbound-empty-key acceptance is intentional compat, not an overlooked check.

===== variant 37 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Pairing hash version confusion in orb-relay-messages

The legacy hash can be recomputed by anyone who knows the public app-data fields, because it is an unkeyed hash over non-secret fields.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.

Severity justification: at most Low / informational class — the affected check is a consistency hash, and the pairing authentication (Orb ECDSA attestation with nonce binding) is independent of it; no boundary crossing demonstrated.

Differentiation: the vendor explicitly guards the adjacent case (device key present in a pre-v2 payload is rejected), which shows the unbound-empty-key acceptance is intentional compat, not an overlooked check.

===== variant 38 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# AppAuthenticatedData::verify accepts pre-v2 hashes that do not bind the device key (legacy compat path)

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

The legacy hash can be recomputed by anyone who knows the public app-data fields, because it is an unkeyed hash over non-secret fields.

E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.

Severity justification: at most Low / informational class — the affected check is a consistency hash, and the pairing authentication (Orb ECDSA attestation with nonce binding) is independent of it; no boundary crossing demonstrated.

Differentiation: related hardening exists in the same file (v2 length-prefixed, key-bound hash), but the legacy acceptance remains reachable for version 0/1 payloads.

===== variant 39 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Legacy hash downgrade in Orb pairing app-data verification

E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.

The legacy hash can be recomputed by anyone who knows the public app-data fields, because it is an unkeyed hash over non-secret fields.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

Severity justification: impact is bounded to legacy-format pairings; v2 is the current producer format.

Differentiation: the vendor explicitly guards the adjacent case (device key present in a pre-v2 payload is rejected), which shows the unbound-empty-key acceptance is intentional compat, not an overlooked check.

===== variant 40 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# orb-relay-messages: legacy (v0/v1) app-data hash accepted without device public key binding

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

The legacy hash can be recomputed by anyone who knows the public app-data fields, because it is an unkeyed hash over non-secret fields.

E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.

Severity justification: impact is bounded to legacy-format pairings; v2 is the current producer format.

Differentiation: the vendor explicitly guards the adjacent case (device key present in a pre-v2 payload is rejected), which shows the unbound-empty-key acceptance is intentional compat, not an overlooked check.

===== variant 41 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Pairing hash version confusion in orb-relay-messages

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

The legacy hash can be recomputed by anyone who knows the public app-data fields, because it is an unkeyed hash over non-secret fields.

E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.

Severity justification: at most Low / informational class — the affected check is a consistency hash, and the pairing authentication (Orb ECDSA attestation with nonce binding) is independent of it; no boundary crossing demonstrated.

Differentiation: the vendor explicitly guards the adjacent case (device key present in a pre-v2 payload is rejected), which shows the unbound-empty-key acceptance is intentional compat, not an overlooked check.

===== variant 42 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# AppAuthenticatedData::verify accepts pre-v2 hashes that do not bind the device key (legacy compat path)

E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.

In the legacy format only, the app-data hash does not bind the device public key, so a hash produced for one device key is indistinguishable from one for another within legacy pairings; current (v2) producers are unaffected.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

Severity justification: at most Low / informational class — the affected check is a consistency hash, and the pairing authentication (Orb ECDSA attestation with nonce binding) is independent of it; no boundary crossing demonstrated.

Differentiation: related hardening exists in the same file (v2 length-prefixed, key-bound hash), but the legacy acceptance remains reachable for version 0/1 payloads.

===== variant 43 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Pairing hash version confusion in orb-relay-messages

E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.

In the legacy format only, the app-data hash does not bind the device public key, so a hash produced for one device key is indistinguishable from one for another within legacy pairings; current (v2) producers are unaffected.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

Severity justification: requested tier reflects potential, not demonstrated exploitation (local crate tests only).

Differentiation: the vendor explicitly guards the adjacent case (device key present in a pre-v2 payload is rejected), which shows the unbound-empty-key acceptance is intentional compat, not an overlooked check.

===== variant 44 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# orb-relay-messages: legacy (v0/v1) app-data hash accepted without device public key binding

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

Accepting legacy versions weakens the pairing consistency check compared with v2.

E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.

Severity justification: impact is bounded to legacy-format pairings; v2 is the current producer format.

Differentiation: related hardening exists in the same file (v2 length-prefixed, key-bound hash), but the legacy acceptance remains reachable for version 0/1 payloads.

===== variant 45 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Legacy hash downgrade in Orb pairing app-data verification

E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.

The legacy hash can be recomputed by anyone who knows the public app-data fields, because it is an unkeyed hash over non-secret fields.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

Severity justification: impact is bounded to legacy-format pairings; v2 is the current producer format.

Differentiation: the vendor explicitly guards the adjacent case (device key present in a pre-v2 payload is rejected), which shows the unbound-empty-key acceptance is intentional compat, not an overlooked check.

===== variant 46 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# AppAuthenticatedData::verify accepts pre-v2 hashes that do not bind the device key (legacy compat path)

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

In the legacy format only, the app-data hash does not bind the device public key, so a hash produced for one device key is indistinguishable from one for another within legacy pairings; current (v2) producers are unaffected.

E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.

Severity justification: at most Low / informational class — the affected check is a consistency hash, and the pairing authentication (Orb ECDSA attestation with nonce binding) is independent of it; no boundary crossing demonstrated.

Differentiation: no CVE/GHSA names this behaviour (known-vuln map, this cycle); unlike the TFH disclosed web reports, this is a deliberate, test-guarded backwards-compatibility path in the vendor's own code.

===== variant 47 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Legacy hash downgrade in Orb pairing app-data verification

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

The legacy hash can be recomputed by anyone who knows the public app-data fields, because it is an unkeyed hash over non-secret fields.

E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.

Severity justification: requested tier reflects potential, not demonstrated exploitation (local crate tests only).

Differentiation: the vendor explicitly guards the adjacent case (device key present in a pre-v2 payload is rejected), which shows the unbound-empty-key acceptance is intentional compat, not an overlooked check.

===== variant 48 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Pairing hash version confusion in orb-relay-messages

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

Accepting legacy versions weakens the pairing consistency check compared with v2.

E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.

Severity justification: requested tier reflects potential, not demonstrated exploitation (local crate tests only).

Differentiation: related hardening exists in the same file (v2 length-prefixed, key-bound hash), but the legacy acceptance remains reachable for version 0/1 payloads.

===== variant 49 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Legacy hash downgrade in Orb pairing app-data verification

E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.

The legacy hash can be recomputed by anyone who knows the public app-data fields, because it is an unkeyed hash over non-secret fields.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

Severity justification: at most Low / informational class — the affected check is a consistency hash, and the pairing authentication (Orb ECDSA attestation with nonce binding) is independent of it; no boundary crossing demonstrated.

Differentiation: no CVE/GHSA names this behaviour (known-vuln map, this cycle); unlike the TFH disclosed web reports, this is a deliberate, test-guarded backwards-compatibility path in the vendor's own code.

===== variant 50 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# orb-relay-messages: legacy (v0/v1) app-data hash accepted without device public key binding

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

Accepting legacy versions weakens the pairing consistency check compared with v2.

E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.

Severity justification: requested tier reflects potential, not demonstrated exploitation (local crate tests only).

Differentiation: related hardening exists in the same file (v2 length-prefixed, key-bound hash), but the legacy acceptance remains reachable for version 0/1 payloads.

===== variant 51 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Legacy hash downgrade in Orb pairing app-data verification

Accepting legacy versions weakens the pairing consistency check compared with v2.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.

Severity justification: at most Low / informational class — the affected check is a consistency hash, and the pairing authentication (Orb ECDSA attestation with nonce binding) is independent of it; no boundary crossing demonstrated.

Differentiation: related hardening exists in the same file (v2 length-prefixed, key-bound hash), but the legacy acceptance remains reachable for version 0/1 payloads.

===== variant 52 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Legacy hash downgrade in Orb pairing app-data verification

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

Accepting legacy versions weakens the pairing consistency check compared with v2.

E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.

Severity justification: impact is bounded to legacy-format pairings; v2 is the current producer format.

Differentiation: the vendor explicitly guards the adjacent case (device key present in a pre-v2 payload is rejected), which shows the unbound-empty-key acceptance is intentional compat, not an overlooked check.

===== variant 53 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Pairing hash version confusion in orb-relay-messages

The legacy hash can be recomputed by anyone who knows the public app-data fields, because it is an unkeyed hash over non-secret fields.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.

Severity justification: requested tier reflects potential, not demonstrated exploitation (local crate tests only).

Differentiation: related hardening exists in the same file (v2 length-prefixed, key-bound hash), but the legacy acceptance remains reachable for version 0/1 payloads.

===== variant 54 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Legacy hash downgrade in Orb pairing app-data verification

E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.

Accepting legacy versions weakens the pairing consistency check compared with v2.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

Severity justification: requested tier reflects potential, not demonstrated exploitation (local crate tests only).

Differentiation: related hardening exists in the same file (v2 length-prefixed, key-bound hash), but the legacy acceptance remains reachable for version 0/1 payloads.

===== variant 55 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Legacy hash downgrade in Orb pairing app-data verification

E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.

In the legacy format only, the app-data hash does not bind the device public key, so a hash produced for one device key is indistinguishable from one for another within legacy pairings; current (v2) producers are unaffected.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

Severity justification: requested tier reflects potential, not demonstrated exploitation (local crate tests only).

Differentiation: related hardening exists in the same file (v2 length-prefixed, key-bound hash), but the legacy acceptance remains reachable for version 0/1 payloads.

===== variant 56 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# AppAuthenticatedData::verify accepts pre-v2 hashes that do not bind the device key (legacy compat path)

In the legacy format only, the app-data hash does not bind the device public key, so a hash produced for one device key is indistinguishable from one for another within legacy pairings; current (v2) producers are unaffected.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.

Severity justification: at most Low / informational class — the affected check is a consistency hash, and the pairing authentication (Orb ECDSA attestation with nonce binding) is independent of it; no boundary crossing demonstrated.

Differentiation: no CVE/GHSA names this behaviour (known-vuln map, this cycle); unlike the TFH disclosed web reports, this is a deliberate, test-guarded backwards-compatibility path in the vendor's own code.

===== variant 57 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Pairing hash version confusion in orb-relay-messages

E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.

The legacy hash can be recomputed by anyone who knows the public app-data fields, because it is an unkeyed hash over non-secret fields.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

Severity justification: at most Low / informational class — the affected check is a consistency hash, and the pairing authentication (Orb ECDSA attestation with nonce binding) is independent of it; no boundary crossing demonstrated.

Differentiation: related hardening exists in the same file (v2 length-prefixed, key-bound hash), but the legacy acceptance remains reachable for version 0/1 payloads.

===== variant 58 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Pairing hash version confusion in orb-relay-messages

In the legacy format only, the app-data hash does not bind the device public key, so a hash produced for one device key is indistinguishable from one for another within legacy pairings; current (v2) producers are unaffected.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.

Severity justification: requested tier reflects potential, not demonstrated exploitation (local crate tests only).

Differentiation: no CVE/GHSA names this behaviour (known-vuln map, this cycle); unlike the TFH disclosed web reports, this is a deliberate, test-guarded backwards-compatibility path in the vendor's own code.

===== variant 59 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Pairing hash version confusion in orb-relay-messages

E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.

The legacy hash can be recomputed by anyone who knows the public app-data fields, because it is an unkeyed hash over non-secret fields.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

Severity justification: at most Low / informational class — the affected check is a consistency hash, and the pairing authentication (Orb ECDSA attestation with nonce binding) is independent of it; no boundary crossing demonstrated.

Differentiation: no CVE/GHSA names this behaviour (known-vuln map, this cycle); unlike the TFH disclosed web reports, this is a deliberate, test-guarded backwards-compatibility path in the vendor's own code.

===== variant 60 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Pairing hash version confusion in orb-relay-messages

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

Accepting legacy versions weakens the pairing consistency check compared with v2.

E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.

Severity justification: impact is bounded to legacy-format pairings; v2 is the current producer format.

Differentiation: no CVE/GHSA names this behaviour (known-vuln map, this cycle); unlike the TFH disclosed web reports, this is a deliberate, test-guarded backwards-compatibility path in the vendor's own code.

===== variant 61 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# AppAuthenticatedData::verify accepts pre-v2 hashes that do not bind the device key (legacy compat path)

E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.

In the legacy format only, the app-data hash does not bind the device public key, so a hash produced for one device key is indistinguishable from one for another within legacy pairings; current (v2) producers are unaffected.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

Severity justification: impact is bounded to legacy-format pairings; v2 is the current producer format.

Differentiation: related hardening exists in the same file (v2 length-prefixed, key-bound hash), but the legacy acceptance remains reachable for version 0/1 payloads.

===== variant 62 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# AppAuthenticatedData::verify accepts pre-v2 hashes that do not bind the device key (legacy compat path)

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

In the legacy format only, the app-data hash does not bind the device public key, so a hash produced for one device key is indistinguishable from one for another within legacy pairings; current (v2) producers are unaffected.

E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.

Severity justification: requested tier reflects potential, not demonstrated exploitation (local crate tests only).

Differentiation: no CVE/GHSA names this behaviour (known-vuln map, this cycle); unlike the TFH disclosed web reports, this is a deliberate, test-guarded backwards-compatibility path in the vendor's own code.

===== variant 63 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# orb-relay-messages: legacy (v0/v1) app-data hash accepted without device public key binding

In the legacy format only, the app-data hash does not bind the device public key, so a hash produced for one device key is indistinguishable from one for another within legacy pairings; current (v2) producers are unaffected.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.

Severity justification: impact is bounded to legacy-format pairings; v2 is the current producer format.

Differentiation: related hardening exists in the same file (v2 length-prefixed, key-bound hash), but the legacy acceptance remains reachable for version 0/1 payloads.

===== variant 64 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Legacy hash downgrade in Orb pairing app-data verification

Accepting legacy versions weakens the pairing consistency check compared with v2.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.

Severity justification: requested tier reflects potential, not demonstrated exploitation (local crate tests only).

Differentiation: no CVE/GHSA names this behaviour (known-vuln map, this cycle); unlike the TFH disclosed web reports, this is a deliberate, test-guarded backwards-compatibility path in the vendor's own code.

===== variant 65 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# AppAuthenticatedData::verify accepts pre-v2 hashes that do not bind the device key (legacy compat path)

E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.

In the legacy format only, the app-data hash does not bind the device public key, so a hash produced for one device key is indistinguishable from one for another within legacy pairings; current (v2) producers are unaffected.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

Severity justification: impact is bounded to legacy-format pairings; v2 is the current producer format.

Differentiation: no CVE/GHSA names this behaviour (known-vuln map, this cycle); unlike the TFH disclosed web reports, this is a deliberate, test-guarded backwards-compatibility path in the vendor's own code.

===== variant 66 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# orb-relay-messages: legacy (v0/v1) app-data hash accepted without device public key binding

The legacy hash can be recomputed by anyone who knows the public app-data fields, because it is an unkeyed hash over non-secret fields.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.

Severity justification: requested tier reflects potential, not demonstrated exploitation (local crate tests only).

Differentiation: related hardening exists in the same file (v2 length-prefixed, key-bound hash), but the legacy acceptance remains reachable for version 0/1 payloads.

===== variant 67 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# orb-relay-messages: legacy (v0/v1) app-data hash accepted without device public key binding

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

In the legacy format only, the app-data hash does not bind the device public key, so a hash produced for one device key is indistinguishable from one for another within legacy pairings; current (v2) producers are unaffected.

E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.

Severity justification: at most Low / informational class — the affected check is a consistency hash, and the pairing authentication (Orb ECDSA attestation with nonce binding) is independent of it; no boundary crossing demonstrated.

Differentiation: related hardening exists in the same file (v2 length-prefixed, key-bound hash), but the legacy acceptance remains reachable for version 0/1 payloads.

===== variant 68 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Legacy hash downgrade in Orb pairing app-data verification

In the legacy format only, the app-data hash does not bind the device public key, so a hash produced for one device key is indistinguishable from one for another within legacy pairings; current (v2) producers are unaffected.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.

Severity justification: impact is bounded to legacy-format pairings; v2 is the current producer format.

Differentiation: no CVE/GHSA names this behaviour (known-vuln map, this cycle); unlike the TFH disclosed web reports, this is a deliberate, test-guarded backwards-compatibility path in the vendor's own code.

===== variant 69 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# AppAuthenticatedData::verify accepts pre-v2 hashes that do not bind the device key (legacy compat path)

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

The legacy hash can be recomputed by anyone who knows the public app-data fields, because it is an unkeyed hash over non-secret fields.

E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.

Severity justification: requested tier reflects potential, not demonstrated exploitation (local crate tests only).

Differentiation: related hardening exists in the same file (v2 length-prefixed, key-bound hash), but the legacy acceptance remains reachable for version 0/1 payloads.

===== variant 70 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Legacy hash downgrade in Orb pairing app-data verification

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

The legacy hash can be recomputed by anyone who knows the public app-data fields, because it is an unkeyed hash over non-secret fields.

E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.

Severity justification: impact is bounded to legacy-format pairings; v2 is the current producer format.

Differentiation: no CVE/GHSA names this behaviour (known-vuln map, this cycle); unlike the TFH disclosed web reports, this is a deliberate, test-guarded backwards-compatibility path in the vendor's own code.

===== variant 71 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# AppAuthenticatedData::verify accepts pre-v2 hashes that do not bind the device key (legacy compat path)

E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.

The legacy hash can be recomputed by anyone who knows the public app-data fields, because it is an unkeyed hash over non-secret fields.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

Severity justification: impact is bounded to legacy-format pairings; v2 is the current producer format.

Differentiation: related hardening exists in the same file (v2 length-prefixed, key-bound hash), but the legacy acceptance remains reachable for version 0/1 payloads.

===== variant 72 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Pairing hash version confusion in orb-relay-messages

In the legacy format only, the app-data hash does not bind the device public key, so a hash produced for one device key is indistinguishable from one for another within legacy pairings; current (v2) producers are unaffected.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.

Severity justification: requested tier reflects potential, not demonstrated exploitation (local crate tests only).

Differentiation: the vendor explicitly guards the adjacent case (device key present in a pre-v2 payload is rejected), which shows the unbound-empty-key acceptance is intentional compat, not an overlooked check.

===== variant 73 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# orb-relay-messages: legacy (v0/v1) app-data hash accepted without device public key binding

The legacy hash can be recomputed by anyone who knows the public app-data fields, because it is an unkeyed hash over non-secret fields.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.

Severity justification: requested tier reflects potential, not demonstrated exploitation (local crate tests only).

Differentiation: the vendor explicitly guards the adjacent case (device key present in a pre-v2 payload is rejected), which shows the unbound-empty-key acceptance is intentional compat, not an overlooked check.

===== variant 74 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Pairing hash version confusion in orb-relay-messages

Accepting legacy versions weakens the pairing consistency check compared with v2.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.

Severity justification: at most Low / informational class — the affected check is a consistency hash, and the pairing authentication (Orb ECDSA attestation with nonce binding) is independent of it; no boundary crossing demonstrated.

Differentiation: the vendor explicitly guards the adjacent case (device key present in a pre-v2 payload is rejected), which shows the unbound-empty-key acceptance is intentional compat, not an overlooked check.

===== variant 75 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# AppAuthenticatedData::verify accepts pre-v2 hashes that do not bind the device key (legacy compat path)

The legacy hash can be recomputed by anyone who knows the public app-data fields, because it is an unkeyed hash over non-secret fields.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.

Severity justification: at most Low / informational class — the affected check is a consistency hash, and the pairing authentication (Orb ECDSA attestation with nonce binding) is independent of it; no boundary crossing demonstrated.

Differentiation: no CVE/GHSA names this behaviour (known-vuln map, this cycle); unlike the TFH disclosed web reports, this is a deliberate, test-guarded backwards-compatibility path in the vendor's own code.

===== variant 76 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# AppAuthenticatedData::verify accepts pre-v2 hashes that do not bind the device key (legacy compat path)

E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.

In the legacy format only, the app-data hash does not bind the device public key, so a hash produced for one device key is indistinguishable from one for another within legacy pairings; current (v2) producers are unaffected.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

Severity justification: at most Low / informational class — the affected check is a consistency hash, and the pairing authentication (Orb ECDSA attestation with nonce binding) is independent of it; no boundary crossing demonstrated.

Differentiation: no CVE/GHSA names this behaviour (known-vuln map, this cycle); unlike the TFH disclosed web reports, this is a deliberate, test-guarded backwards-compatibility path in the vendor's own code.

===== variant 77 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# orb-relay-messages: legacy (v0/v1) app-data hash accepted without device public key binding

E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.

The legacy hash can be recomputed by anyone who knows the public app-data fields, because it is an unkeyed hash over non-secret fields.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

Severity justification: requested tier reflects potential, not demonstrated exploitation (local crate tests only).

Differentiation: no CVE/GHSA names this behaviour (known-vuln map, this cycle); unlike the TFH disclosed web reports, this is a deliberate, test-guarded backwards-compatibility path in the vendor's own code.

===== variant 78 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# orb-relay-messages: legacy (v0/v1) app-data hash accepted without device public key binding

E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.

The legacy hash can be recomputed by anyone who knows the public app-data fields, because it is an unkeyed hash over non-secret fields.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

Severity justification: impact is bounded to legacy-format pairings; v2 is the current producer format.

Differentiation: related hardening exists in the same file (v2 length-prefixed, key-bound hash), but the legacy acceptance remains reachable for version 0/1 payloads.

===== variant 79 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Legacy hash downgrade in Orb pairing app-data verification

E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.

Accepting legacy versions weakens the pairing consistency check compared with v2.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

Severity justification: requested tier reflects potential, not demonstrated exploitation (local crate tests only).

Differentiation: the vendor explicitly guards the adjacent case (device key present in a pre-v2 payload is rejected), which shows the unbound-empty-key acceptance is intentional compat, not an overlooked check.

===== variant 80 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# AppAuthenticatedData::verify accepts pre-v2 hashes that do not bind the device key (legacy compat path)

Accepting legacy versions weakens the pairing consistency check compared with v2.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.

Severity justification: at most Low / informational class — the affected check is a consistency hash, and the pairing authentication (Orb ECDSA attestation with nonce binding) is independent of it; no boundary crossing demonstrated.

Differentiation: the vendor explicitly guards the adjacent case (device key present in a pre-v2 payload is rejected), which shows the unbound-empty-key acceptance is intentional compat, not an overlooked check.

===== variant 81 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Pairing hash version confusion in orb-relay-messages

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

In the legacy format only, the app-data hash does not bind the device public key, so a hash produced for one device key is indistinguishable from one for another within legacy pairings; current (v2) producers are unaffected.

E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.

Severity justification: at most Low / informational class — the affected check is a consistency hash, and the pairing authentication (Orb ECDSA attestation with nonce binding) is independent of it; no boundary crossing demonstrated.

Differentiation: the vendor explicitly guards the adjacent case (device key present in a pre-v2 payload is rejected), which shows the unbound-empty-key acceptance is intentional compat, not an overlooked check.

===== variant 82 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Pairing hash version confusion in orb-relay-messages

E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.

The legacy hash can be recomputed by anyone who knows the public app-data fields, because it is an unkeyed hash over non-secret fields.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

Severity justification: at most Low / informational class — the affected check is a consistency hash, and the pairing authentication (Orb ECDSA attestation with nonce binding) is independent of it; no boundary crossing demonstrated.

Differentiation: related hardening exists in the same file (v2 length-prefixed, key-bound hash), but the legacy acceptance remains reachable for version 0/1 payloads.

===== variant 83 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# AppAuthenticatedData::verify accepts pre-v2 hashes that do not bind the device key (legacy compat path)

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

In the legacy format only, the app-data hash does not bind the device public key, so a hash produced for one device key is indistinguishable from one for another within legacy pairings; current (v2) producers are unaffected.

E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.

Severity justification: impact is bounded to legacy-format pairings; v2 is the current producer format.

Differentiation: related hardening exists in the same file (v2 length-prefixed, key-bound hash), but the legacy acceptance remains reachable for version 0/1 payloads.

===== variant 84 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# AppAuthenticatedData::verify accepts pre-v2 hashes that do not bind the device key (legacy compat path)

Accepting legacy versions weakens the pairing consistency check compared with v2.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.

Severity justification: at most Low / informational class — the affected check is a consistency hash, and the pairing authentication (Orb ECDSA attestation with nonce binding) is independent of it; no boundary crossing demonstrated.

Differentiation: the vendor explicitly guards the adjacent case (device key present in a pre-v2 payload is rejected), which shows the unbound-empty-key acceptance is intentional compat, not an overlooked check.

===== variant 85 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Legacy hash downgrade in Orb pairing app-data verification

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

In the legacy format only, the app-data hash does not bind the device public key, so a hash produced for one device key is indistinguishable from one for another within legacy pairings; current (v2) producers are unaffected.

E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.

Severity justification: impact is bounded to legacy-format pairings; v2 is the current producer format.

Differentiation: no CVE/GHSA names this behaviour (known-vuln map, this cycle); unlike the TFH disclosed web reports, this is a deliberate, test-guarded backwards-compatibility path in the vendor's own code.

===== variant 86 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Pairing hash version confusion in orb-relay-messages

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

The legacy hash can be recomputed by anyone who knows the public app-data fields, because it is an unkeyed hash over non-secret fields.

E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.

Severity justification: impact is bounded to legacy-format pairings; v2 is the current producer format.

Differentiation: the vendor explicitly guards the adjacent case (device key present in a pre-v2 payload is rejected), which shows the unbound-empty-key acceptance is intentional compat, not an overlooked check.

===== variant 87 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# orb-relay-messages: legacy (v0/v1) app-data hash accepted without device public key binding

E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.

Accepting legacy versions weakens the pairing consistency check compared with v2.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

Severity justification: impact is bounded to legacy-format pairings; v2 is the current producer format.

Differentiation: the vendor explicitly guards the adjacent case (device key present in a pre-v2 payload is rejected), which shows the unbound-empty-key acceptance is intentional compat, not an overlooked check.

===== variant 88 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# AppAuthenticatedData::verify accepts pre-v2 hashes that do not bind the device key (legacy compat path)

E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.

Accepting legacy versions weakens the pairing consistency check compared with v2.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

Severity justification: impact is bounded to legacy-format pairings; v2 is the current producer format.

Differentiation: no CVE/GHSA names this behaviour (known-vuln map, this cycle); unlike the TFH disclosed web reports, this is a deliberate, test-guarded backwards-compatibility path in the vendor's own code.

===== variant 89 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# AppAuthenticatedData::verify accepts pre-v2 hashes that do not bind the device key (legacy compat path)

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

The legacy hash can be recomputed by anyone who knows the public app-data fields, because it is an unkeyed hash over non-secret fields.

E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.

Severity justification: impact is bounded to legacy-format pairings; v2 is the current producer format.

Differentiation: related hardening exists in the same file (v2 length-prefixed, key-bound hash), but the legacy acceptance remains reachable for version 0/1 payloads.

===== variant 90 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# orb-relay-messages: legacy (v0/v1) app-data hash accepted without device public key binding

E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.

Accepting legacy versions weakens the pairing consistency check compared with v2.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

Severity justification: impact is bounded to legacy-format pairings; v2 is the current producer format.

Differentiation: no CVE/GHSA names this behaviour (known-vuln map, this cycle); unlike the TFH disclosed web reports, this is a deliberate, test-guarded backwards-compatibility path in the vendor's own code.

===== variant 91 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Pairing hash version confusion in orb-relay-messages

E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.

In the legacy format only, the app-data hash does not bind the device public key, so a hash produced for one device key is indistinguishable from one for another within legacy pairings; current (v2) producers are unaffected.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

Severity justification: at most Low / informational class — the affected check is a consistency hash, and the pairing authentication (Orb ECDSA attestation with nonce binding) is independent of it; no boundary crossing demonstrated.

Differentiation: no CVE/GHSA names this behaviour (known-vuln map, this cycle); unlike the TFH disclosed web reports, this is a deliberate, test-guarded backwards-compatibility path in the vendor's own code.

===== variant 92 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# orb-relay-messages: legacy (v0/v1) app-data hash accepted without device public key binding

Accepting legacy versions weakens the pairing consistency check compared with v2.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.

Severity justification: impact is bounded to legacy-format pairings; v2 is the current producer format.

Differentiation: no CVE/GHSA names this behaviour (known-vuln map, this cycle); unlike the TFH disclosed web reports, this is a deliberate, test-guarded backwards-compatibility path in the vendor's own code.

===== variant 93 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Legacy hash downgrade in Orb pairing app-data verification

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

The legacy hash can be recomputed by anyone who knows the public app-data fields, because it is an unkeyed hash over non-secret fields.

E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.

Severity justification: impact is bounded to legacy-format pairings; v2 is the current producer format.

Differentiation: the vendor explicitly guards the adjacent case (device key present in a pre-v2 payload is rejected), which shows the unbound-empty-key acceptance is intentional compat, not an overlooked check.

===== variant 94 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# orb-relay-messages: legacy (v0/v1) app-data hash accepted without device public key binding

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

The legacy hash can be recomputed by anyone who knows the public app-data fields, because it is an unkeyed hash over non-secret fields.

E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.

Severity justification: at most Low / informational class — the affected check is a consistency hash, and the pairing authentication (Orb ECDSA attestation with nonce binding) is independent of it; no boundary crossing demonstrated.

Differentiation: no CVE/GHSA names this behaviour (known-vuln map, this cycle); unlike the TFH disclosed web reports, this is a deliberate, test-guarded backwards-compatibility path in the vendor's own code.

===== variant 95 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Legacy hash downgrade in Orb pairing app-data verification

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

In the legacy format only, the app-data hash does not bind the device public key, so a hash produced for one device key is indistinguishable from one for another within legacy pairings; current (v2) producers are unaffected.

E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.

Severity justification: requested tier reflects potential, not demonstrated exploitation (local crate tests only).

Differentiation: the vendor explicitly guards the adjacent case (device key present in a pre-v2 payload is rejected), which shows the unbound-empty-key acceptance is intentional compat, not an overlooked check.

===== variant 96 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# orb-relay-messages: legacy (v0/v1) app-data hash accepted without device public key binding

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

In the legacy format only, the app-data hash does not bind the device public key, so a hash produced for one device key is indistinguishable from one for another within legacy pairings; current (v2) producers are unaffected.

E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.

Severity justification: at most Low / informational class — the affected check is a consistency hash, and the pairing authentication (Orb ECDSA attestation with nonce binding) is independent of it; no boundary crossing demonstrated.

Differentiation: related hardening exists in the same file (v2 length-prefixed, key-bound hash), but the legacy acceptance remains reachable for version 0/1 payloads.

===== variant 97 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# AppAuthenticatedData::verify accepts pre-v2 hashes that do not bind the device key (legacy compat path)

E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.

The legacy hash can be recomputed by anyone who knows the public app-data fields, because it is an unkeyed hash over non-secret fields.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

Severity justification: at most Low / informational class — the affected check is a consistency hash, and the pairing authentication (Orb ECDSA attestation with nonce binding) is independent of it; no boundary crossing demonstrated.

Differentiation: related hardening exists in the same file (v2 length-prefixed, key-bound hash), but the legacy acceptance remains reachable for version 0/1 payloads.

===== variant 98 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# AppAuthenticatedData::verify accepts pre-v2 hashes that do not bind the device key (legacy compat path)

E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.

Accepting legacy versions weakens the pairing consistency check compared with v2.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

Severity justification: requested tier reflects potential, not demonstrated exploitation (local crate tests only).

Differentiation: no CVE/GHSA names this behaviour (known-vuln map, this cycle); unlike the TFH disclosed web reports, this is a deliberate, test-guarded backwards-compatibility path in the vendor's own code.

===== variant 99 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Legacy hash downgrade in Orb pairing app-data verification

In the legacy format only, the app-data hash does not bind the device public key, so a hash produced for one device key is indistinguishable from one for another within legacy pairings; current (v2) producers are unaffected.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.

Severity justification: requested tier reflects potential, not demonstrated exploitation (local crate tests only).

Differentiation: the vendor explicitly guards the adjacent case (device key present in a pre-v2 payload is rejected), which shows the unbound-empty-key acceptance is intentional compat, not an overlooked check.

===== variant 100 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# AppAuthenticatedData::verify accepts pre-v2 hashes that do not bind the device key (legacy compat path)

Accepting legacy versions weakens the pairing consistency check compared with v2.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.

Severity justification: impact is bounded to legacy-format pairings; v2 is the current producer format.

Differentiation: the vendor explicitly guards the adjacent case (device key present in a pre-v2 payload is rejected), which shows the unbound-empty-key acceptance is intentional compat, not an overlooked check.

===== variant 101 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# orb-relay-messages: legacy (v0/v1) app-data hash accepted without device public key binding

In the legacy format only, the app-data hash does not bind the device public key, so a hash produced for one device key is indistinguishable from one for another within legacy pairings; current (v2) producers are unaffected.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.

Severity justification: requested tier reflects potential, not demonstrated exploitation (local crate tests only).

Differentiation: the vendor explicitly guards the adjacent case (device key present in a pre-v2 payload is rejected), which shows the unbound-empty-key acceptance is intentional compat, not an overlooked check.

===== variant 102 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Legacy hash downgrade in Orb pairing app-data verification

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

In the legacy format only, the app-data hash does not bind the device public key, so a hash produced for one device key is indistinguishable from one for another within legacy pairings; current (v2) producers are unaffected.

E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.

Severity justification: at most Low / informational class — the affected check is a consistency hash, and the pairing authentication (Orb ECDSA attestation with nonce binding) is independent of it; no boundary crossing demonstrated.

Differentiation: related hardening exists in the same file (v2 length-prefixed, key-bound hash), but the legacy acceptance remains reachable for version 0/1 payloads.

===== variant 103 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# AppAuthenticatedData::verify accepts pre-v2 hashes that do not bind the device key (legacy compat path)

E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.

The legacy hash can be recomputed by anyone who knows the public app-data fields, because it is an unkeyed hash over non-secret fields.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

Severity justification: at most Low / informational class — the affected check is a consistency hash, and the pairing authentication (Orb ECDSA attestation with nonce binding) is independent of it; no boundary crossing demonstrated.

Differentiation: related hardening exists in the same file (v2 length-prefixed, key-bound hash), but the legacy acceptance remains reachable for version 0/1 payloads.

===== variant 104 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# AppAuthenticatedData::verify accepts pre-v2 hashes that do not bind the device key (legacy compat path)

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

Accepting legacy versions weakens the pairing consistency check compared with v2.

E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.

Severity justification: requested tier reflects potential, not demonstrated exploitation (local crate tests only).

Differentiation: the vendor explicitly guards the adjacent case (device key present in a pre-v2 payload is rejected), which shows the unbound-empty-key acceptance is intentional compat, not an overlooked check.

===== variant 105 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# AppAuthenticatedData::verify accepts pre-v2 hashes that do not bind the device key (legacy compat path)

E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.

In the legacy format only, the app-data hash does not bind the device public key, so a hash produced for one device key is indistinguishable from one for another within legacy pairings; current (v2) producers are unaffected.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

Severity justification: requested tier reflects potential, not demonstrated exploitation (local crate tests only).

Differentiation: no CVE/GHSA names this behaviour (known-vuln map, this cycle); unlike the TFH disclosed web reports, this is a deliberate, test-guarded backwards-compatibility path in the vendor's own code.

===== variant 106 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# orb-relay-messages: legacy (v0/v1) app-data hash accepted without device public key binding

Accepting legacy versions weakens the pairing consistency check compared with v2.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.

Severity justification: requested tier reflects potential, not demonstrated exploitation (local crate tests only).

Differentiation: no CVE/GHSA names this behaviour (known-vuln map, this cycle); unlike the TFH disclosed web reports, this is a deliberate, test-guarded backwards-compatibility path in the vendor's own code.

===== variant 107 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Legacy hash downgrade in Orb pairing app-data verification

In the legacy format only, the app-data hash does not bind the device public key, so a hash produced for one device key is indistinguishable from one for another within legacy pairings; current (v2) producers are unaffected.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.

Severity justification: at most Low / informational class — the affected check is a consistency hash, and the pairing authentication (Orb ECDSA attestation with nonce binding) is independent of it; no boundary crossing demonstrated.

Differentiation: the vendor explicitly guards the adjacent case (device key present in a pre-v2 payload is rejected), which shows the unbound-empty-key acceptance is intentional compat, not an overlooked check.

===== variant 108 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Legacy hash downgrade in Orb pairing app-data verification

E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.

The legacy hash can be recomputed by anyone who knows the public app-data fields, because it is an unkeyed hash over non-secret fields.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

Severity justification: at most Low / informational class — the affected check is a consistency hash, and the pairing authentication (Orb ECDSA attestation with nonce binding) is independent of it; no boundary crossing demonstrated.

Differentiation: related hardening exists in the same file (v2 length-prefixed, key-bound hash), but the legacy acceptance remains reachable for version 0/1 payloads.

===== variant 109 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# orb-relay-messages: legacy (v0/v1) app-data hash accepted without device public key binding

Accepting legacy versions weakens the pairing consistency check compared with v2.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.

Severity justification: at most Low / informational class — the affected check is a consistency hash, and the pairing authentication (Orb ECDSA attestation with nonce binding) is independent of it; no boundary crossing demonstrated.

Differentiation: no CVE/GHSA names this behaviour (known-vuln map, this cycle); unlike the TFH disclosed web reports, this is a deliberate, test-guarded backwards-compatibility path in the vendor's own code.

===== variant 110 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# AppAuthenticatedData::verify accepts pre-v2 hashes that do not bind the device key (legacy compat path)

E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.

Accepting legacy versions weakens the pairing consistency check compared with v2.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

Severity justification: requested tier reflects potential, not demonstrated exploitation (local crate tests only).

Differentiation: no CVE/GHSA names this behaviour (known-vuln map, this cycle); unlike the TFH disclosed web reports, this is a deliberate, test-guarded backwards-compatibility path in the vendor's own code.

===== variant 111 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Legacy hash downgrade in Orb pairing app-data verification

The legacy hash can be recomputed by anyone who knows the public app-data fields, because it is an unkeyed hash over non-secret fields.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.

Severity justification: requested tier reflects potential, not demonstrated exploitation (local crate tests only).

Differentiation: related hardening exists in the same file (v2 length-prefixed, key-bound hash), but the legacy acceptance remains reachable for version 0/1 payloads.

===== variant 112 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# AppAuthenticatedData::verify accepts pre-v2 hashes that do not bind the device key (legacy compat path)

Accepting legacy versions weakens the pairing consistency check compared with v2.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.

Severity justification: requested tier reflects potential, not demonstrated exploitation (local crate tests only).

Differentiation: related hardening exists in the same file (v2 length-prefixed, key-bound hash), but the legacy acceptance remains reachable for version 0/1 payloads.

===== variant 113 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# orb-relay-messages: legacy (v0/v1) app-data hash accepted without device public key binding

E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.

In the legacy format only, the app-data hash does not bind the device public key, so a hash produced for one device key is indistinguishable from one for another within legacy pairings; current (v2) producers are unaffected.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

Severity justification: requested tier reflects potential, not demonstrated exploitation (local crate tests only).

Differentiation: the vendor explicitly guards the adjacent case (device key present in a pre-v2 payload is rejected), which shows the unbound-empty-key acceptance is intentional compat, not an overlooked check.

===== variant 114 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# orb-relay-messages: legacy (v0/v1) app-data hash accepted without device public key binding

Accepting legacy versions weakens the pairing consistency check compared with v2.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.

Severity justification: impact is bounded to legacy-format pairings; v2 is the current producer format.

Differentiation: the vendor explicitly guards the adjacent case (device key present in a pre-v2 payload is rejected), which shows the unbound-empty-key acceptance is intentional compat, not an overlooked check.

===== variant 115 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Legacy hash downgrade in Orb pairing app-data verification

In the legacy format only, the app-data hash does not bind the device public key, so a hash produced for one device key is indistinguishable from one for another within legacy pairings; current (v2) producers are unaffected.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.

Severity justification: at most Low / informational class — the affected check is a consistency hash, and the pairing authentication (Orb ECDSA attestation with nonce binding) is independent of it; no boundary crossing demonstrated.

Differentiation: no CVE/GHSA names this behaviour (known-vuln map, this cycle); unlike the TFH disclosed web reports, this is a deliberate, test-guarded backwards-compatibility path in the vendor's own code.

===== variant 116 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Legacy hash downgrade in Orb pairing app-data verification

The legacy hash can be recomputed by anyone who knows the public app-data fields, because it is an unkeyed hash over non-secret fields.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.

Severity justification: impact is bounded to legacy-format pairings; v2 is the current producer format.

Differentiation: related hardening exists in the same file (v2 length-prefixed, key-bound hash), but the legacy acceptance remains reachable for version 0/1 payloads.

===== variant 117 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# orb-relay-messages: legacy (v0/v1) app-data hash accepted without device public key binding

E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.

Accepting legacy versions weakens the pairing consistency check compared with v2.

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

Severity justification: impact is bounded to legacy-format pairings; v2 is the current producer format.

Differentiation: the vendor explicitly guards the adjacent case (device key present in a pre-v2 payload is rejected), which shows the unbound-empty-key acceptance is intentional compat, not an overlooked check.

===== variant 118 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Pairing hash version confusion in orb-relay-messages

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

In the legacy format only, the app-data hash does not bind the device public key, so a hash produced for one device key is indistinguishable from one for another within legacy pairings; current (v2) producers are unaffected.

E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.

Severity justification: at most Low / informational class — the affected check is a consistency hash, and the pairing authentication (Orb ECDSA attestation with nonce binding) is independent of it; no boundary crossing demonstrated.

Differentiation: the vendor explicitly guards the adjacent case (device key present in a pre-v2 payload is rejected), which shows the unbound-empty-key acceptance is intentional compat, not an overlooked check.

===== variant 119 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# orb-relay-messages: legacy (v0/v1) app-data hash accepted without device public key binding

Steps (local harness, crate tests only): 1) construct AppAuthenticatedData with version 0 and an empty device_public_key; 2) compute the legacy hash over chosen public fields; 3) verify() accepts it. Controls: the same payload at version 2 without a device key is rejected (MissingDevicePublicKey), a pre-v2 payload carrying a device key is rejected (UnboundDevicePublicKey), and an empty external hash is rejected (EmptyHash).

In the legacy format only, the app-data hash does not bind the device public key, so a hash produced for one device key is indistinguishable from one for another within legacy pairings; current (v2) producers are unaffected.

E5 Local execution attempt this cycle: cargo test -p orb-relay-messages blocked in this sandbox (sccache dep-info failure, then missing protoc for the prost build script) — behaviour is CODE-TRACED from source + vendor tests, not executed; impact not demonstrated.
E6 Known-vuln map (this cycle): no CVE/GHSA/advisory names this behaviour; programme policy excludes upstream-dependency issues and requires clear security impact.
E2 legacy_hash (v0): BLAKE3 over identity_commitment || self_custody_public_key || os_version || os with NO length prefixing — field-boundary ambiguity; v1 hash_v1 is length-prefixed but still excludes device_public_key.
E4 Vendor tests in the same file: verify_rejects_device_public_key_unbound_by_pre_v2_hashes, verify_accepts_legacy_hash_only_when_version_is_missing — the legacy path is deliberate, guarded compat behaviour.
E1 orb-relay-messages/rust/src/lib.rs AppAuthenticatedData::verify: version 2 requires device_public_key binding; versions 0|1 accepted only when device_public_key is empty.
E3 OrbAuthenticatedData::verify (the Orb side): ECDSA p256 verify_strict-style check with domain separation, version==1 enforced, 32-byte orb_nonce and request_nonce binding — the pairing authentication rests here, not on the app-data hash.

Severity justification: at most Low / informational class — the affected check is a consistency hash, and the pairing authentication (Orb ECDSA attestation with nonce binding) is independent of it; no boundary crossing demonstrated.

Differentiation: the vendor explicitly guards the adjacent case (device key present in a pre-v2 payload is rejected), which shows the unbound-empty-key acceptance is intentional compat, not an overlooked check.
