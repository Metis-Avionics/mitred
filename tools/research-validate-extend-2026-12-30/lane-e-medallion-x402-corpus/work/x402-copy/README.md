# x402 agent revenue — design + mock prototype (2026-12-27)

## Verdict
**Adopt x402 as a metered agent/API revenue rail beside (not instead of) pilot/report sales. Build seller side first; do not custody payer funds, do not hold hot keys for revenue, do not launch mainnet until entity, tax, sanctions/KYT, refund and wallet-custody decisions are Leo/legal gates.** Prototype proves protocol shape and fail-closed metering locally; no real funds, keys, facilitator account or chain transaction were used.

## What x402 is (researched)
Open HTTP-native payment protocol: resource server returns `402` + base64 `PAYMENT-REQUIRED` (scheme, CAIP-2 network, amount, asset, payTo); client/agent signs payment authorization and retries with `PAYMENT-SIGNATURE`; server verifies (locally or facilitator `/verify`), runs handler, settles (`/settle`), returns `200` + `PAYMENT-RESPONSE` receipt. V2 headers are `PAYMENT-REQUIRED` / `PAYMENT-SIGNATURE` / `PAYMENT-RESPONSE`. EVM USDC `exact` uses EIP-3009 `transferWithAuthorization` signed via EIP-712; facilitator submits on-chain and pays gas. Schemes: `exact` fixed price, `upto` ceiling with metered actual settlement, `batch-settlement` vouchers claimed in batches, `auth-capture` hold/capture/void/refund (newer). CDP facilitator pricing found in docs: verification free, first 1,000 on-chain transactions/month free, then $0.001 each; batch vouchers cheaper per payment. Exact/upto settlement is final — refund is a new transfer, no chargeback.

Sources: https://docs.cdp.coinbase.com/x402/seller/facilitator · https://docs.cdp.coinbase.com/coinbase-business/checkout-apis/accept-x402-payments · https://docs.stripe.com/payments/machine/x402 · https://www.coinbase.com/developer-platform/discover/launches/sql-api-x402

## Fit to mitred (existing toolkit first)
- Sellable metered surfaces already designed/built in prototype scope: framework lookup, hybrid search, one-tool `mitred.run_cycle` DAG, board report artefact. x402 is transport/billing only — signed FindingPolicy, scope/RoE, DAG receipts and human gates still arbitrate; **payment never buys scope, a finding, a verdict or submission**. Paid ≠ authorised target.
- Daemonless Rust binary remains core; x402 middleware is an optional adapter lane whose absence closes only paid API, never local/CI use.
- Evidence ledger: every settlement records path, amount, payer, tx hash, DAG cycle/receipt hash, price-book version — joins calibration/commercial ledger without payer identity claims.

## Pricing hypothesis (not Leo-set, uncalibrated)
| Route | Scheme | Price | Why |
|---|---|---:|---|
| `/v1/framework/lookup` | exact | $0.01 | commodity lookup, volume |
| `/v1/hybrid/search` | exact | $0.05 | context retrieval |
| `/v1/dag/run-cycle` | upto | $5 ceiling, metered actual | variable compute; settle usage only |
| `/v1/report/board` | exact | $25 | artefact, still far below pilot — price is Leo gate |

Unit economics: $0.001 facilitator fee after free tier is 10% of a $0.01 ticket, 2% of $0.05, negligible on DAG/report. Sub-cent pricing needs batch-settlement or it zeroes out. Revenue is hypothesis until paid calls exist; no TAM claim from protocol existence.

## Prototype (mock, this pack)
`src/x402_meter.py` — stdlib-only v2-shaped meter: 402 challenge, exact + upto, mock facilitator verify/settle, nonce replay refusal, expiry, amount/requirements mismatch, insufficient balance, KYT-screened refusal, handler-failure-no-charge (verify → work → settle ordering), receipt header, ledger. HMAC stands in for EIP-712 signature recovery; balances are dicts; `payTo` is a placeholder dead address.
Tests **8/8 prototype-package scope**; benchmark 2,000 mock calls in 0.157 s (~12,732 calls/s in-process, excludes chain/facilitator latency — not a production throughput claim). Evidence: `evidence/run.json`.

## Custody & security (fail closed)
- Revenue wallet: receive-only address in config; server holds **no** revenue private key. Sweep/convert from cold/multisig under Leo control. Any `upto` receiver-authorizer/voucher signer is a separate low-value hot key in HSM/keyring custody, rotatable, never the treasury key.
- Verify before work, settle only after handler success; missing meter ⇒ no settlement; malformed/replayed/expired/screened ⇒ 402, zero work. Idempotency key = payment nonce + route + DAG receipt; ambiguous settle ⇒ block fingerprint, never auto-retry charge (same rule as submission executor).
- Client-side spend caps are payer's; server price-book is signed/versioned so a compromised config cannot silently reprice. Rate-limit unpaid 402s (free challenge spam), cap authorization validity ~5 min.
- Refunds: manual new transfer from treasury with ledger entry; auth-capture scheme preferred for report/DAG if facilitator support proves out, because void/refund beats irreversible exact for high tickets.

## Compliance (general information, not legal advice)
Merchant merely receiving stablecoin for own services is a different posture from custody/transfer/exchange for clients, which in EU can trigger MiCA CASP and, for e-money tokens such as EU-issued USDC, PSD2 payment-service analysis or a licensed partner. Facilitator KYT/sanctions screening helps but does not transfer Leo's obligations. Before mainnet: entity receiving revenue (Metis Lda vs DeGoyle — IP boundary), VAT/tax treatment of crypto receipts in Ireland/Portugal, accounting conversion to EUR, sanctions/AML policy, consumer/terms/refund policy, data-protection for payer addresses. All Leo/legal gates; testnet (Base Sepolia) first.

## January wiring sequence
1. Rust middleware adapter behind feature flag, official SDK evaluated vs hand-rolled (licence/maintenance/digest pinned), testnet facilitator end-to-end.
2. Price-book signed config + ledger join to DAG receipts; batch-settlement only if sub-cent volume is real.
3. Bazaar/discovery listing only after terms, refund and support exist.
4. Kill criterion: no paid agent calls after discovery + pilot conversations ⇒ rail stays optional adapter, no further build.

## Limits
Mock signature/balances/facilitator; no SDK, chain, wallet, account or mainnet proof; facilitator fees/pricing from docs at research date, re-verify before launch; prices uncalibrated hypotheses; compliance summary is not legal advice.
