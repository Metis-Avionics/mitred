# SUBMISSION DRAFT — LOCAL ONLY — NOT SUBMITTED
# Programme: OKG (HackerOne handle: okg) — private programme, no disclosure outside HackerOne.
# Candidate: C1, SURVIVOR as of the 2026-12-30 retry (Gate D NON-DUPLICATE, Gate C CONFIRMED_SECURITY low, reproduction EXECUTED).
# Presentation: P4/P5 survivor-run winner by exact selection, variant V39 (combo 1-1-1-1);
# structure trace>summary>limits>control; evidence order advisory-difference first.
# Leo submits. Nothing in this file has been sent anywhere.

---

**Title:** coins/tron: VerifyMessage / VerifyMessageWithAddress / VerifyMessageV1 index sigTemp[64] without length validation

**Asset:** https://github.com/okx/go-wallet-sdk (SOURCE_CODE), commit `89c5153f4669b0d81658b37bae902b62d495d574`

**Severity (reporter-assessed):** Low — availability only. CWE-248 (Uncaught Exception), CWE-754 (Improper Check for Unusual or Exceptional Conditions). Indicative CVSS v3.1 vector for an integrator-facing deployment: AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L; final severity is the programme's per its policy.

## Why this is not a known/duplicate issue (advisory difference first)

- OSV (api.osv.dev), queried 2026-12-30 for `github.com/okx/go-wallet-sdk`, `github.com/okx/go-wallet-sdk/coins/tron`, a version-pinned query at the affected commit, and a version query: **0 advisories** in all four.
- deps.dev (Google Open Source Insights, which mirrors the GitHub Advisory Database / OSV): the `coins/tron` package has **43 published versions, 0 with advisory keys**; the project record lists no advisories.
- GitHub code search finds `VerifyMessageV1` / `sigTemp` only in `coins/tron/tron.go` and its test at the affected commit — no fix, no prior discussion. GitHub issue search for `VerifyMessage`, `panic`, and `signature tron verify` in this repo returns **no report of this defect** (the three loose matches are an unrelated TON proof-binding issue, a Tron build failure, and a memo feature request).
- No CVE in NVD names this SDK or this defect; no disclosed HackerOne report covers it (local disclosed-report corpus: 0 hits in 34,359 records; public disclosed search negative).
- One source could not be re-read: the repo-scoped GitHub Advisory REST listing still returns a shared-egress rate limit. Its contents, when published, propagate to the global Advisory Database that OSV and deps.dev mirror — both negative above. This limitation is stated, not hidden.

## Code trace (the defect)

`coins/tron/tron.go` at the affected commit:

- `VerifyMessage` (line 493): hex-decodes the caller-supplied `signature` into `sigTemp`, then unconditionally reads `sigTemp[64]`, `sigTemp[:32]` and `sigTemp[32:64]`. **No length check.**
- `VerifyMessageWithAddress` (line 522): `sig := append([]byte{sigTemp[64]}, sigTemp[:64]...)`. **No length check.**
- `VerifyMessageV1` (line 550): same pattern. **No length check.**

Any signature string that hex-decodes to fewer than 65 bytes — including the empty string — therefore triggers a Go runtime panic (`index out of range [64] with length N`, or slice-bounds out of range) instead of an error return.

The fix pattern already exists in the same repository, which is what makes this a gap rather than a design choice:

- `coins/ethereum/eth.go` — `EcRecoverPubKey` / `EcRecoverPubKeyBytes`: `if len(signatureData) < 65 { return nil, errors.New("signature too short") }`.
- `coins/bitcoin/message.go` — `MPCSignedMessage`: length check before indexing `sigBs[64]`.
- `coins/solana/sol.go` — `VerifySignedMessage*`: explicit length checks on address and signature.

## Summary

The canonical use of a `VerifyMessage*` API is an integrator (exchange, wallet backend, merchant service) verifying a signature *presented by an untrusted counterparty*. Presenting a short or empty signature string is all it takes to panic the calling goroutine/process if the panic is unrecovered. No privilege beyond being able to present a signature for verification is needed — that is the function's purpose. No keys, funds, or signature-forgery impact are claimed.

## Reproduction (executed, not just traced)

Go test harness (`tron_verify_panic_test.go`, cases: signatures decoding to 0, 1 and 62 bytes × the three functions, plus a 65-byte control), run sandboxed with go1.25.5 against the affected commit on 2026-12-30. Full output is on file with the reporter; excerpt:

```
=== RUN   TestTronVerifyShortSignature
    VerifyMessage(sig 0 bytes) panicked: runtime error: index out of range [64] with length 0
    VerifyMessageWithAddress(sig 0 bytes) panicked: runtime error: slice bounds out of range [:64] with capacity 0
    VerifyMessageV1(sig 0 bytes) panicked: runtime error: slice bounds out of range [:64] with capacity 0
    VerifyMessage(sig 1 bytes) panicked: runtime error: index out of range [64] with length 1
    VerifyMessageWithAddress(sig 1 bytes) panicked: runtime error: slice bounds out of range [:64] with capacity 1
    VerifyMessageV1(sig 1 bytes) panicked: runtime error: slice bounds out of range [:64] with capacity 1
    VerifyMessage(sig 62 bytes) panicked: runtime error: index out of range [64] with length 62
    VerifyMessageWithAddress(sig 62 bytes) panicked: runtime error: slice bounds out of range [:64] with capacity 62
    VerifyMessageV1(sig 62 bytes) panicked: runtime error: slice bounds out of range [:64] with capacity 62
--- FAIL: TestTronVerifyShortSignature (0.02s)
```

(The FAIL is the harness's design: it reports a test error on any recovered panic. All 9 short-signature cases panicked.)

Steps for a maintainer: place the harness file in `coins/tron/` of a checkout at the affected commit and run `go test -run TestTronVerifyShortSignature -v .`, or call any of the three functions directly with `signature = ""`.

## Limits of this report

- Availability only: process crash / denial of service of the integrating service. No confidentiality or integrity impact, no key or funds impact, no verification bypass — a short signature never verifies as valid; it crashes before a verdict.
- Real-world impact depends on the integrator not recovering panics around the call; the library itself offers no error path for this input class, unlike its sibling chains.
- The 62-byte case is the largest short case executed; every length < 65 follows the same unconditional-index path.

## Control

The 65-byte control signature in the same harness run did **not** panic (it returns a verification result/error through the normal path), confirming the panic is specific to the missing length check and not to the harness or environment.

## Suggested fix

Validate length before indexing in all three functions, matching the sibling pattern, e.g. at the top of each:

```go
if len(sigTemp) != 65 {
    return errors.New("invalid signature length")
}
```

(exact error semantics are the maintainers' choice; `coins/ethereum` uses a `< 65` "signature too short" check.) Add the short-signature cases above as regression tests.
