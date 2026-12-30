# TRON DAO (java-tron) — P1 Known-Vulnerability Map (Gate D evidence)

Corpus pull: **2026-12-30**. Sources queried:
- **OSV API**: no Maven/OSV package record under the java-tron coordinates queried — 0 records returned. java-tron publishes few formal advisories; the operative corpus here is public disclosures (below).
- **Public disclosures (web search, 2026-12-30)** — these define the duplicate field:
- **Disclosed corpus** (local): dataset records **0 disclosed reports** for handle `tron_dao` — the local corpus does **not** capture this programme's real disclosure history; the public sources below govern Gate D.

| ID / source | Component | Class (CWE) | Status |
|---|---|---|---|
| Public disclosure, blog.phor.net ("TRON VM storage collision vulnerability") | TVM storage (`actuator/.../vm/program/Storage.java`): storage keys truncated to 128 bits (`PREFIX_BYTES = 16`) → slot collisions, possible network fork | CWE-697 (incorrect comparison / spec deviation) | Publicly disclosed with PoC description; any candidate in this class is Gate D DUPLICATE |
| Public third-party audit, drbinary.ai (Dec 2026) — HIGH | `ValidateMultiSign` precompile 0xA (`PrecompiledContracts.java`): signature dedup/threshold weakness | CWE-347 (improper verification of cryptographic signature) | Publicly published finding; Gate D DUPLICATE for this class |
| Public third-party audit, drbinary.ai — HIGH | PBFT data sync (`PbftDataSyncHandler.java`): signature validation skipped when the SR signature list is empty | CWE-347 / CWE-862 | Publicly published finding; Gate D DUPLICATE for this class |
| Public third-party audit, drbinary.ai — HIGH | JSON-RPC log filters (`LogFilterAndResult.java`): unbounded filter queues → OOM/CPU DoS; plus JSON-RPC port not enforcing `disabledApi` policy | CWE-400 / CWE-862 | Publicly published finding; Gate D DUPLICATE for this class |
| Public third-party audit, drbinary.ai — ~13 lower items | Relay handshake replay, JSON-RPC batch multiplier, Lite-FN ACL gaps, sync-path thread-safety, ADV block-fetch caps, TVM refund edge cases, exchange pool wrap | various | Publicly published; duplicate risk for each named class |

Adjacent-variant steering (for a cleared re-run): sibling precompiles beside 0xA, other message handlers beside PBFT sync, other JSON-RPC filter types, and inter-advisory gaps in the resource model. **This cycle could not execute that steering**: the java-tron clone was interrupted by the runtime execution-risk stop and was not read or enumerated (see `enumerate.json`).
