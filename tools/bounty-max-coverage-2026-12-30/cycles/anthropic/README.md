# Anthropic — mitred bounty cycle, 2026-12-30 (bounty-max-coverage)

Programme: HackerOne `anthropic`. **HUMAN GATE: nothing submitted; Leo submits.** Local-harness, code-level verification only; no Anthropic live APIs called, no credentials used, no third parties contacted. Standing prerequisites P1–P5 applied (see `../STANDING-PREREQUISITES.md`).

Scope determination (`verification.md`): the `github.com/anthropics` SOURCE_CODE asset is in scope at the non-core tier (archived repos/forks excluded unless impact shown); SDKs also sit under the core `API & SDKs` asset and Claude Code under the core `Claude Code` asset; `github.com/modelcontextprotocol` is explicitly out of scope and was not touched. **Recorded gap:** the live H1 page could not be crawled this cycle (browser service failure); scope rests on the H1 policy text via search + two mirrors (bugbounty.fyi read 5 Dec 2026; vulns.co capture 2026-12-15) — re-verify live before any submission.

## Clones (Step 3, `clones/`, shallow, `--depth 1`)
| Repo | HEAD | Files |
|---|---|---:|
| anthropic-sdk-typescript | 36669d1d1fb1e2fc17c687b97b3cf6291d5ee919 | 1,520 |
| anthropic-sdk-python | d95e7cfb36b3e0096bb969283ec6e069e849c8b1 | 4,332 |
| anthropic-sdk-go | 19ce2ccab06577327faba97ecd633b0cc6ec61a2 | 712 |
| claude-agent-sdk-python | 6194733ee06e0a032d1c34afaafe0363d23aeb1e | 174 |
| claude-agent-sdk-typescript | d4a2192f785bdfd1b2e7a0f561ce1ed2b4986b1f | 37 |
| claude-code | 705f5bd48dadf27760f57b10db3c4b70f8691dc7 | 3,497 |

Total files inventoried: **10,272** (`enumerate.json`). Excluded: modelcontextprotocol org (out of scope); archived/fork org repos (scope note); remaining org repos (resource limit — 4 lanes concurrent; SDKs + agent tooling prioritised by attack surface).

**Structural findings (decisive, like Plaid):**
- **claude-code repo contains no CLI source** — plugins dir is a README, plus examples (gateway/hooks/MDM), scripts and docs. The Claude Code binary that carries the 30 known advisories is closed; its class space is mapped in `known-vuln-map.md` but not auditable from this asset.
- **claude-agent-sdk-typescript repo contains no SDK source** — examples (session stores), CI scripts and docs only; the SDK ships as an npm bundle. Its Python sibling is full source and was audited.

## Funnel
- **P1 known-vuln map first** (`known-vuln-map.md`): 35 unique advisories (OSV, 2026-12-30) — 30 claude-code, 4 in the SDK memory-tool cluster, 1 agent-SDK argument injection; Go/Ruby/Rust/TS-agent packages zero-hit.
- Leads generated (Rust pattern scanner `harness/enumerate.rs`, 10 classes, P3-compliant): raw class hits ~17,500 across generated code; **2,267 stored leads** (capped 60/class/repo) in `enumerate.json`. Crossfyre (P2): fixture mode only — **0 programme leads** (no serveable HTTP surface in scope; see `crossfyre/README.md`).
- Leads triaged by code reading: the generated-API bulk (baseURL/api-key field definitions across the three SDKs — integrator-configured values, no untrusted-input story) killed in bulk at triage; all remaining classes read at their real implementations.
- Candidates promoted: **2** (ANT-1 memory-tool residual escape; ANT-2 agent-SDK argument-injection siblings).
- Kills: ANT-1 at **Verify (executed repro — boundary holds at HEAD)** + Gate D duplicate-class; ANT-2 at **Verify (code-traced — mitigation is transport-wide)** + Gate D duplicate-class. Full records: `gate-records/ANT-1.md`, `gate-records/ANT-2.md`.
- Survivors: **0**. `drafts/` empty. P4/P5 ran as a labelled **dry run** on ANT-1 (`dry-run/`): 48 variants, 38 feasible, candidate INFEASIBLE, held-out error 0.5556 → 0.0000 (GD) → 0.0000 (boosting, no further decrease).

## Why the promoted candidates died
1. **ANT-1 (strongest lead).** The memory-tool escape class was real — in 0.86.0. Anthropic's fix rebuilt the tool on a hardened fd-relative secure-fs root in both Python and TS (mirrored ports, identical path-parsing semantics). Executed reproduction at HEAD (control + 5 escape variants): control works, **every escape refused**, nothing outside the root read or created. Go SDK never had the tool. No residual variant, and the class is CVE-covered → Gate D duplicate-class, Gate C no-vulnerability-at-HEAD.
2. **ANT-2.** The CVE-2026-96620 fix in claude-agent-sdk-python is not a point patch: the whole subprocess transport routes values through `--flag=value` single-arg construction with a leading-dash collapse, and resume IDs are UUID-validated. No sibling option reaches argv unprotected (code-traced across the 1,690-line transport).

## Other lead classes, killed at triage (code-read)
- **Base-URL / SSRF**: SDK base URLs are integrator-configured (`ANTHROPIC_BASE_URL` etc.); the "attacker" would be the developer configuring their own client with their own key. No untrusted-input→request path in repo code.
- **API-key handling/logging**: header construction only; no secret logging found in SDK source; no TLS-verification disabling anywhere in the clones (grep-verified: no `InsecureSkipVerify`, `verify=False`, `rejectUnauthorized: false`).
- **Deserialisation**: JSON-only in SDK data paths; no pickle/yaml.load/eval sinks outside tests and docs.
- **MCP trust boundary**: in-scope repos *configure* MCP servers from developer-supplied config (agent SDK passes `mcp_servers` through to the CLI by design); the MCP org itself is out of scope, and no in-scope code loads MCP servers from untrusted remote input.
- **Permission-bypass flags** (`bypassPermissions`, `dangerouslySkipPermissions`): documented, user-opt-in CLI/SDK options — programme policy and the class's own advisory history treat unconsented bypass as the vuln, not the existence of the flag; no unconsented path found in repo code (and the CLI carrying those paths is closed binary).

## Cycle verdict
**Settled, zero survivors.** The in-scope source surface is real and was genuinely audited at its highest-value points — and Anthropic's recent fix wave (secure-fs memory tools, agent-SDK argv hardening) is thorough at HEAD: both promoted candidates were adjacent-variant hypotheses against fresh CVEs, and both died on executed/code-traced evidence, not on assumption. Nothing is submission-ready; nothing was submitted.

Open debt: (a) live H1 page re-crawl before any future submission (browser service was down this cycle); (b) voyage active enumeration remains UDP-blocked in this sandbox (toolchain environment debt, shared with other cycles); (c) unauditable-by-construction surfaces — Claude Code binary, TS agent SDK bundle, remaining org repos — if Leo ever wants a dedicated cycle within programme rules; (d) full differential audit of the two secure-fs ports (1,053-line TS / 1,467-line Python) beyond the path-parsing layer was beyond this cycle's resources; the executed repro covered the memory-tool attack surface they serve.
