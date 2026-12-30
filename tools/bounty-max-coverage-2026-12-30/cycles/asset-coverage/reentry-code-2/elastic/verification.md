# Elastic — verification

Scope: ONLY the "Software Supply Chain" asset — `.github/workflows` across github.com/elastic plus dependency confusion. Elastic product code is out of scope for this lane and was not examined as candidate space (its large ESA CVE corpus is logged in the map as exclusion context).

Coverage honesty: **sampled triage, not a cycle of the asset.** 3 repos (go-ucfg, elastic-agent-client, apm-agent-go), 16 workflow files, sparse-cloned `.github` only. The org has hundreds of repos; no org-wide claim is made. Dependency-confusion limb unexercised (requires proof of download by Elastic systems — not producible locally).

Verification mode: code-traced (workflow YAML reading). Candidates E1 (Gate C hardening observation) and E2 (killed at Verify — safe form) in gate-records/E1-E2-kills.md. Gate D sources resolved: OSV 0 (go-ucfg), GitHub Advisory API 0 (apm-agent-go).

Crossfyre (P2): not run — YAML surface, no loopback target; recorded in enumerate.json.
P4/P5: no survivors; dry run not performed in this lane.

**Result: triage-only (3-repo sample of an org-wide asset). 2 candidates, 0 survivors. Nothing submitted — human gate with Leo.**
