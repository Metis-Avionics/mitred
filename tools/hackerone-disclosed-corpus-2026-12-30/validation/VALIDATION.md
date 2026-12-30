# Matcher validation — regression run, 2026-12-30

Tool: `src/corpus_build.rs` (std-only Rust, rustc 1.101.0), run against
`dataset/gold_matched_set.jsonl` (3,668 records). Raw output:
`validation/VALIDATION-RUN.txt`.

## Regression cases (the December duplicates must find their originals)

| Candidate (our closed submission) | Fingerprint source | Nearest report | Similarity | Verdict |
|---|---|---|---|---|
| #4329581 — Next.js image optimizer cache-key collision / poisoning | title + weakness "Insufficient Verification of Data Authenticity", asset vercel/next.js, lead_source `mitred-cycle` | **#3884838** ✓ | **0.843** | DUPLICATE-CANDIDATE |
| #4329599 — Turborepo Strict Mode credential passthrough | title + weakness "Improper Verification of Cryptographic Signature", asset vercel/turborepo, lead_source `crossfyre:engine-unspecified` | **#3750161** ✓ | **0.679** | DUPLICATE-CANDIDATE |

Both originals are the verified **seed** rows — neither is in the
public feed (see README §Coverage). The matcher ranks each original
first by a wide margin (next-nearest: 0.172 / 0.170, both the *other*
seed, sharing only the token "cache").

The Turborepo case deliberately carries a Crossfyre lead provenance:
matching ran identically, provenance recorded, score unaffected — the
standing rule from Leo's follow-up, demonstrated not just stated.

## Negative control

A deliberately unrelated candidate (quaternion telemetry resource
exhaustion, same programme and asset as the Next.js case) scored a top
similarity of **0.250**, below the 0.30 duplicate-candidate threshold,
verdict NO-MATCH-IN-CORPUS with the lower-bound wording.

Calibration caveat, named: the control's 0.250 is produced **entirely
by the asset-overlap leg** (shared title tokens: none). The asset leg
can lift any same-asset candidate toward the threshold; the margin in
this run is 0.05. Treat 0.30 as a provisional threshold — candidates in
the 0.20–0.45 band go to a human with the shared/differing token lists
attached, which is why the matcher always emits them.

## Scope note

Directus is not in this corpus and not validated here — it is not a
HackerOne case; it remains a Gate C regression fixture only (in the
Rust-port lane's fixture set).
