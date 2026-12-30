# Gate / kill records — TRON DAO cycle, 2026-12-30

No candidate was promoted from this cycle's own enumeration (enumeration was blocked). The classes below are gated out **in advance** on P1-map evidence so a future re-run does not re-derive them (`suppression_allowed: false` throughout — these are reviewable Gate D records, not exemptions):

| # | Class (source: P1 known-vuln map) | Gate D | Gate C |
|---|---|---|---|
| TRON-K1 | TVM storage-key 128-bit truncation / slot collision (blog.phor.net public disclosure, with PoC) | **DUPLICATE** — publicly disclosed | CWE-697; would otherwise be CONFIRMED_SECURITY-class, but disclosure precedes any submission |
| TRON-K2 | ValidateMultiSign precompile 0xA threshold/dedup weakness (drbinary.ai public audit, Dec 2026) | **DUPLICATE** — publicly published finding | CWE-347 |
| TRON-K3 | PBFT sync accepting empty SR signature list (drbinary.ai public audit) | **DUPLICATE** — publicly published finding | CWE-347/CWE-862 |
| TRON-K4 | JSON-RPC log-filter unbounded accumulation + disabledApi not enforced on JSON-RPC port (drbinary.ai public audit) | **DUPLICATE** — publicly published finding | CWE-400/CWE-862 |

Verification level for all four: **not code-verified in this cycle** (clone blocked by the execution-risk stop). The Gate D verdicts rest on the public disclosures themselves: whether or not each is already fixed at HEAD, reporting the same class would collide with the prior public disclosure. A re-run in a cleared environment should verify fix-status at HEAD and hunt only the adjacent variants named in `known-vuln-map.md`.
