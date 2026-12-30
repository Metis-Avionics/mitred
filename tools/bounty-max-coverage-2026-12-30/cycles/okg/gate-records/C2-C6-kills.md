# C2–C6 — triage kills (all code-traced at HEAD 89c5153f4669b0d81658b37bae902b62d495d574)

## C2 — `math/rand` in zksync / go-ethereum vendored code — KILLED at Verify
`coins/zksync/core/types.go:146` and `crypto/go-ethereum/common/types.go:144`: `func (h Hash) Generate(rand *rand.Rand, size int)` is the `testing/quick` / fuzz value-generator interface inherited verbatim from upstream go-ethereum. It generates test/fuzz values, never key material, nonces, or entropy for signing. No untrusted-input→secret path. Kill reason: pattern false positive; upstream test-helper semantics.

## C3 — Tron V1 Ethereum-header message signing — KILLED at Verify
`coins/tron/tron.go` `GetMessageHashV1(data, useTronHeader)` / `VerifyMessageV1(..., useTronHeader)`: when `useTronHeader=false` the digest uses the `\x19Ethereum Signed Message:\n32` header, making a Tron V1 signature cross-verifiable as Ethereum personal-sign over the same 32-byte payload. This is a **caller-selected compatibility mode** (explicit boolean in the public API, mirroring TronLink/TronWeb legacy V1 behaviour), not something an attacker can force on a victim signer: the signing side chooses the header. No boundary crossed by SDK code. Kill reason: by-design cross-chain compatibility parameter; signer-side choice. (Noted for integrators: never accept V1/Ethereum-header mode where chain binding matters — advisory note, not a finding.)

## C4 — Tron `SignTypedMessage` ignores its `addPrefix`/`version` arguments — Gate C kill (engineering observation)
`coins/tron/tron.go:472`: `func SignTypedMessage(message string, privateKey string, addPrefix bool, version int)` computes `hash := TypedMessageHash(message, true, 2)` — both parameters are silently ignored; every call signs as version 2 with prefix. A caller asking for V1 gets a V2 signature and no error. This is an API-contract defect that can break interoperability, but the signer is the key holder themselves; no attacker input and no cross-boundary effect. Gate C classification: **engineering observation, not a security issue**. Killed.

## C5 — BIP32 path-string parser quirks — KILLED at Verify
`crypto/go-bip32/bip32.go` `NewChildKeyByPathString`: silently skips any path component equal to `m` (not just the leading one) and parses indices with `ParseUint(part, 10, 31)`. Consequences are limited to deriving a different (deterministic) child key than a caller might expect from a malformed path — the caller supplies both the key and the path (same trust domain, minimum-privilege proof fails: no lower-privilege party reaches this with attacker-controlled input in the SDK's own flows). No boundary crossed. Kill reason: input-validation wart in a same-trust-domain helper.

## C6 — Cosmos `ValidateAddress` is format-only — KILLED at Verify
`coins/cosmos/cosmos.go:167`: `ValidateAddress(address, hrp)` checks bech32 decodability + HRP equality only — no checksum-length/account-length semantics beyond bech32's own checksum (bech32 decoding does verify its checksum). Format+checksum+HRP is the documented meaning of address *validation* in this SDK family (compare Bitcoin `ValidateUTXOAddress`, which properly uses `btcutil.DecodeAddress` + `IsForNet` — also traced, clean). A format-valid address is not a claim of account existence anywhere in the API contract. Kill reason: matches documented semantics; no story where this check is a security boundary that fails open.

## Also traced clean (no candidate raised)
- `crypto/go-bip39`: `crypto/rand` entropy, checksum validation in `EntropyFromMnemonic`/`IsMnemonicValid` — Milk Sad class (CVE-2023-39910) absent.
- `coins/ethereum/eth.go` `SignTx`: legacy path goes through `SignLegacyTx` with caller chainId (EIP-155 binding is caller's responsibility by API design); EIP-1559/7702 via go-ethereum types. No missing chain binding inside SDK code.
- Private-key logging scan: no hits (only a commented-out Aptos advisory print).
- `coins/avax` signing: `sig[64]` indexing is on the locally produced 65-byte compact signature, not untrusted input.
