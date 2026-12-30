# Gate record EXO-1 — Math.random in @exodus/bytes benchmarks
- Source→sink story: NONE at runtime. Math.random hits are in benchmarks/ and tests/ only (code-traced, read-only). Runtime RNG path: crypto/randomBytes.node.js -> crypto.randomBytes; randomBytes.browser.js -> crypto.getRandomValues, both assertSize-guarded.
- Reproduction: NOT EXECUTED — execution-risk block on cloned content prohibited running/importing it. Labelled code-traced only.
- Minimum privilege: n/a (no runtime surface).
- Framework: CWE-338 (weak PRNG) would apply IF runtime; defence: CSPRNG-only runtime (already present).
- Gate D: no map match (not a known CVE). Verdict NON-DUPLICATE but moot.
- Gate C: FAIL — classification ENGINEERING_OBSERVATION / non-security (benchmark-only). Killed at verify/Gate C. Used as P4/P5 DRY RUN candidate (verdict unchanged).
