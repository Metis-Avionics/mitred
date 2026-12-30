# Gate record CB1-4 — Paillier deserialization structural-only check

- Candidate: peer-supplied Paillier modulus / private factors accepted
  without primality/validity proof via paillier_t::convert()
  (src/cbmpc/crypto/base_paillier.cpp:15–19, 36–56).
- Gate 3 (minimum privilege / reachability): the convert() path rebuilds
  state from serialized blobs — a local/trusted storage path. The only
  protocol consumer of peer Paillier keys, ECDSA-2P keygen, enforces the
  interactive valid-Paillier proof (ecdsa_2p.cpp:161–195). MP protocols
  use no Paillier. No path traced where a malicious protocol peer's
  Paillier key reaches convert() unchecked through the public APIs
  (include/cbmpc/api/).
- Gate C classification: **ENGINEERING_OBSERVATION** — theoretical
  weakness only; no concrete reachable flaw through the supported public
  APIs. Not a CONFIRMED_SECURITY issue; not submittable (also below the
  programme's High threshold by construction).
- Gate D: not applicable (no security candidate); nearest prior none.
- suppression_allowed=false
