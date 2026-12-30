# Gate record CB1-7 — weak_agree_random used for session IDs

- Candidate: biasable joint randomness — weak_agree_random_p1_first /
  _p2_first (src/cbmpc/protocol/agree_random.cpp) have no commitment
  phase; second mover can grind/abort.
- Gate 3/usage trace: sole caller is session-ID generation
  (include-internal/cbmpc/internal/protocol/sid.h:27–29). No key, nonce,
  or share material derives from the output. The committed variant
  agree_random() exists and guards value agreement elsewhere.
- Gate C classification: **ENGINEERING_OBSERVATION** — by-design,
  honestly named ("weak"), impact limited to session-ID bias, which is
  not a key-compromise or RCE path. Not CONFIRMED_SECURITY.
- Gate D: not applicable (no security candidate).
- suppression_allowed=false
