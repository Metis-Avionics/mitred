# Anthropic (HackerOne handle: anthropic) — Step 1 Scope Verification

Fetch: https://hackerone.com/anthropic via browser.open — **attempted 2026-12-30; the browser service failed (tool error, exit 1) on both attempts**, so the live page could not be crawled directly in this cycle. Scope evidence below is from (a) the HackerOne policy text returned verbatim in search results (crawled 1 day before this cycle), (b) bugbounty.fyi's copy of the programme (policy read 5 Dec 2026, checked word-for-word against the original per that page), and (c) vulns.co's scope capture (2026-12-15). Cross-checked against dataset `candidates.json` (handle anthropic: offers_bounties=true, response_efficiency 97%, in_scope_count 15, source_code_assets `github.com/anthropics`, asset types AI_MODEL / OTHER / SOURCE_CODE / URL). **Gap recorded honestly: no direct live-page crawl this cycle; re-verify on the live page before any submission.**

## Bounty table (live policy, per mirrors)
| Severity | Core assets | Non-core assets |
|---|---|---|
| Critical | $7,500–$10,000 | $3,000–$5,000 |
| High | $3,000–$5,000 | $1,000–$2,500 |
| Medium | $1,000–$2,500 | $250–$750 |
| Low | $250–$750 | $100–$250 |

Rules of note: detailed reproducible reports; one vulnerability per report (chaining allowed to show impact); multiple vulns from one underlying issue = one bounty; documentation-only fixes $100 at discretion; Research Preview/Beta products treated as non-core for 1 month after release; public zero-days patched <7 days awarded case-by-case.

## Scope (15 in-scope assets, 1 excluded)
- **Web (6)**: claude.ai, api.anthropic.com, console.anthropic.com, docs.anthropic.com, support.anthropic.com, anthropic.atlassian.com — **NOT exercised**: this cycle is local-harness only; no Anthropic live APIs/services were called and no credentials used.
- **Products/areas (8)**: API & SDKs (core), Claude Code (core), Official Clients, Claude Desktop Extensions and Claude.ai MCP servers, Infrastructure & Internal Apps/Services, Leaked Employee API Keys, Claude Duet (added 10 Dec 2026), + 1 further OTHER row in the vulns.co capture.
- **Source code (1)**: `github.com/anthropics` — SOURCE_CODE, bounty-eligible, **non-core** tier.
- **OUT OF SCOPE (1)**: `https://github.com/modelcontextprotocol` (the MCP org) — issues in Anthropic's own *implementation* of MCP in its products are in scope under those assets, but the modelcontextprotocol org repos are not.

## CRITICAL SCOPE DETERMINATION (the directory-asset question)
The dataset asset is the whole `github.com/anthropics` org. Determination from the programme evidence:
1. The asset row itself is `github.com/anthropics` as a single SOURCE_CODE asset, bounty-eligible up to Critical at the **non-core** rate.
2. Per the scope summary of the programme (bugbounty.fyi mirror of the H1 scope CSV): **archived repos and forks are excluded unless impact on Anthropic assets is shown.** Non-archived, first-party repos of the org are in scope.
3. The SDKs additionally sit under the **core** `API & SDKs` asset, and Claude Code under the **core** `Claude Code` asset — so SDK / Claude-Code-product findings are argued under those core assets, while other org repos are non-core.
4. `github.com/modelcontextprotocol` is explicitly out of scope and was **not** cloned or audited.
5. Policy notes bearing on repo work: GitHub Action vulnerabilities in in-scope repos are treated as **non-core** unless shown to impact core assets; a remediation project for Claude Code permission-modal bypasses is acknowledged in the policy (that class is heavily worked — see known-vuln map: 30 advisories on @anthropic-ai/claude-code); model content/jailbreak/hallucination issues are **out of scope** for this programme (Model Safety programme is separate).

**Audit set chosen (in scope, non-archived, highest attack surface):** anthropic-sdk-typescript, anthropic-sdk-python, anthropic-sdk-go (API SDKs — core asset), claude-agent-sdk-python, claude-agent-sdk-typescript (agent tooling under API & SDKs / Claude Code surface), claude-code (core asset; repo holds plugins/examples/docs — the CLI itself is a closed binary, see README). Excluded: modelcontextprotocol org (out of scope), archived/fork repos (excluded by scope note), all other org repos (resource limit; lower code-level attack surface than SDKs/agent tooling).

## Out-of-scope classes bearing on this cycle
- Model safety / content issues (jailbreaks, harmful content, hallucinations) — separate programme.
- General security/email best practices or missing SSL/TLS best practices without a working PoC.
- Auto-accept-edits mode behaviour in Claude Code (policy: user's responsibility, not a vulnerability).
- Prompt injection / model behaviour that is not a code vulnerability — classified at Gate C per programme rules (this programme pays for infrastructure/code vulnerabilities).

## Verdict
**PROCEED**: bounty table exists; code is genuinely in scope (org SOURCE_CODE asset + core API & SDKs / Claude Code assets). Cycle proceeds on local clones only.
