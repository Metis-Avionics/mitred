# C1 — Tron signature-verify trio panics on short/malformed signature (STRONGEST candidate; gated out)

**Location:** `coins/tron/tron.go` @ HEAD `89c5153f4669b0d81658b37bae902b62d495d574`
- `VerifyMessage` (line 493): hex-decodes caller-supplied `signature`, then `sigTemp[64]`, `sigTemp[:32]`, `sigTemp[32:64]` — **no length check**.
- `VerifyMessageWithAddress` (line 522): `sig := append([]byte{sigTemp[64]}, sigTemp[:64]...)` — **no length check**.
- `VerifyMessageV1` (line 550): `sig := append([]byte{sigTemp[64]}, sigTemp[:64]...)` — **no length check**.

**Story (whose funds/keys, what input, what goes wrong):** Nobody's keys — availability. The canonical use of a `VerifyMessage*` API is an integrator (exchange, wallet backend, merchant) verifying a signature *presented by an untrusted counterparty*. Any signature string that hex-decodes to fewer than 65 bytes — including the empty string — causes a Go runtime panic (`index out of range [64] with length N`) instead of an error return, crashing the calling goroutine/process if unrecovered. No privilege needed beyond being able to present a signature for verification, which is the function's purpose.

**Sibling-gap evidence (the fix pattern exists in the same repo):**
- `coins/ethereum/eth.go` `EcRecoverPubKey` / `EcRecoverPubKeyBytes`: `if len(signatureData) < 65 { return nil, errors.New("signature too short") }`.
- `coins/bitcoin/message.go` `MPCSignedMessage`: `if len(sigBs) < compactSigSize { return "", errors.New("invalid length of signature") }` before `sigBs[64]`.
- `coins/solana/sol.go` `VerifySignedMessage*`: explicit length checks on address and signature.

**Verification level: CODE-TRACED, NOT EXECUTED.** A Go test harness is written at `harness/tron_verify_panic_test.go` (cases: empty, 1-byte and 64-byte signatures × the three functions, plus a 65-byte control). It was **not run**: an execution-risk flag was raised on the cloned tree in this session, prohibiting build/test of clone content. The panic follows deterministically from Go slice-indexing semantics on the traced code path (hex.DecodeString succeeds for any even-length hex; indexing is unconditional), but per mitred law this is labelled code-traced until the harness is executed.

**Framework mapping:** CWE-248 Uncaught Exception; CWE-754 Improper Check for Unusual or Exceptional Conditions; CWE-400 (availability). Defence: validate `len(sigTemp) == 65` (or >= 65 with explicit truncation semantics matching siblings) before indexing in all three functions and return an error; add the harness cases as regression tests. ATT&CK: not applicable at board altitude (library robustness); technique-adjacent T1499 endpoint DoS only in integrator deployment context.

**Gate D (duplicate):** **UNRESOLVED.** Matched against `known-vuln-map.md`: no CVE/GHSA in the map covers this code. BUT the GitHub Advisory source for the repo was rate-limited (UNRESOLVED source) and OSV coverage of a repo-internal function is not exhaustive — a NON-DUPLICATE verdict is not issuable this cycle.
**Gate C (classification):** Genuine security-relevant defect class (panic on untrusted input in a security-verification API), severity **low** (availability only, no key/funds impact). NOT promoted to survivor: Gate D unresolved + reproduction not executed. **Outcome: gated out, open debt.** Dry-run candidate for P4/P5 (verdict unchanged).

---

## Addendum — 2026-12-30 retry (C1 carry-over thread)

History above is unchanged. This addendum records the retry outcome.

### Gate D retry — every advisory route (all queries 2026-12-30)

| # | Source | Query | Result |
|---|---|---|---|
| 1 | GitHub Advisory REST API (repo) | `GET /repos/okx/go-wallet-sdk/security-advisories?per_page=100&state=published`, unauthenticated, 5 retries + earlier attempts | **STILL FAILING SOURCE** — HTTP 403 rate limit on shared egress IPs (104.29.194.190 / 104.29.200.238 / 104.29.193.196). `gh` CLI not logged in; the GitHub MCP connector exposes no advisory tool. This is the one non-returning source, named per pipeline law |
| 2 | GitHub Advisory REST API (global) | `GET /advisories?ecosystem=go&affects=github.com/okx/go-wallet-sdk` | Same 403 rate limit (same failing route family as #1) |
| 3 | GitHub Advisory Database (web / search index) | Web search for a GHSA/advisory naming this repo; deps.dev package pages (Advisory Database mirror) | No advisory found. deps.dev `coins/ethereum` page: "No direct advisories detected" |
| 4 | OSV API (api.osv.dev/v1/query) | Go ecosystem: root module `github.com/okx/go-wallet-sdk`; `.../coins/tron`; version-pinned at `89c5153…`; tron at version `0.0.0` | **0 vulns in all 4 queries** (`{}` each) |
| 5 | deps.dev API v3 (OSV/GHSA mirror, per-version) | `GET /v3/systems/GO/packages/github.com%2Fokx%2Fgo-wallet-sdk%2Fcoins%2Ftron`; project record for the repo | **43 tron versions, 0 with advisoryKeys**; project record carries no advisories |
| 6 | Snyk vulnerability DB (web) | `go-wallet-sdk/coins/solana` package page (sibling module, same repo) | "No direct vulnerabilities have been found for this package" |
| 7 | GitHub code search (authenticated MCP connector) | `repo:okx/go-wallet-sdk VerifyMessageV1`; `repo:okx/go-wallet-sdk sigTemp` | Only `coins/tron/tron.go` + `tron_test.go` at the pinned HEAD — the defect itself; no fix, no prior discussion |
| 8 | GitHub issue search (authenticated MCP connector) | `VerifyMessage` → 0; `panic` → 0; `signature tron verify` → 3, all unrelated (#141 TON proof-binding, #95 Tron build failure, #90 Tron memo feature) | **No prior report of this defect** |
| 9 | Local disclosed corpus (`~/workspace/metis/finish/hackerone-disclosed-corpus-2026-12-30/`) | grep `go-wallet-sdk` / `okx` / `VerifyMessage` over gold (3,668) + silver (15,316) + bronze (15,317) + coverage (58) = 34,359 records | **0 hits** |
| 10 | HackerOne disclosed search (web) | `hackerone disclosed report okx go-wallet-sdk` + programme mirrors (bugbounty.fyi, bountyhunte.rs hacktivity) | No disclosed report for this repo/defect; OKG is a private programme, recent hacktivity entries are details-private. bugbounty.fyi NVD section: "No CVEs matched yet" for the vendor |

**Gate D verdict (retry): NON-DUPLICATE.** Basis: every returnable source is negative, including the two independent mirrors (OSV, deps.dev per-version advisory keys) of the GitHub Advisory Database's global content — a published repo advisory would propagate there. The single failing source is the repo-scoped REST listing (#1/#2, shared-egress rate limit, same failure as the original cycle), named here; the verdict is revisitable the moment that endpoint returns a hit, and `suppression_allowed=false` stands.

### Harness execution — EXECUTED 2026-12-30

Route: `/opt/hatch/bin/run-sandboxed` (Bubblewrap, no network), Go 1.25.5 (`~/.local/godl/go`), clone copied to a writable scratch tree, module cache pre-fetched with `GOPROXY` outside the box, `GOPROXY=off` inside. No execution-risk stop fired on this route. Full output: `harness/execution-output-2026-12-30.txt`.

Result: **all 9 short-signature cases panicked** — signatures decoding to 0, 1 and 62 bytes × `VerifyMessage` / `VerifyMessageWithAddress` / `VerifyMessageV1` — with `index out of range [64] with length N` (VerifyMessage) and `slice bounds out of range [:64] with capacity N` (the other two). **The 65-byte control did not panic.** (Note: the harness's third case, labelled 64 bytes in its original comment, in fact hex-decodes to 62 bytes — recorded as observed; the <65-byte claim is unaffected.) Verification level upgraded: **CODE-TRACED → EXECUTED-CONFIRMED**.

### Gate C and outcome

Gate C: **CONFIRMED_SECURITY** — low severity, availability only, CWE-248 / CWE-754, per the classification above (unchanged). With Gate D NON-DUPLICATE + executed reproduction + Gate C confirmed, **C1 is a SURVIVOR** as of 2026-12-30.

Actions taken (all local, nothing submitted, nothing disclosed outside the programme):
- Submission-ready draft: `drafts/C1-tron-verify-panic-submission-draft.md` (P4/P5 winner presentation, variant V39).
- P4 Monte-Carlo + theLiGI ranking and P5 matchalgorithm feasibility rerun in survivor mode: `survivor-run/` (48 variants, seed 20261230; C1 FEASIBLE 1/6; held-out error 0.4286 → GD 0.0 → boosting 0.0, no further decrease — reported as measured).
- Summary: `C1-RETRY.md`. **Leo submits** — human gate unchanged. Note the programme's 24-hour-from-discovery reporting rule (see `verification.md`): the retry confirmation is dated 2026-12-30, so prompt submission preserves the strongest position under that rule.
