# DRY RUN — NOT SUBMITTED — gate verdict unchanged (Gate C FAIL)
Variant 1 (winner by exact-selection tie-break; margin 0.0000 — see results)
Title: Math.random usage in @exodus/bytes benchmarks
Fixed evidence block: Math.random appears in bytes/benchmarks/*.bench.js and tests only; runtime RNG in @exodus/crypto uses crypto.randomBytes / crypto.getRandomValues with assertSize. No runtime source→sink. Classification: engineering observation.
