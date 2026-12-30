# Elastic — gate records (sampled workflows only; see known-vuln-map.md sampling honesty)

## E1 — Actions referenced by mutable tag instead of commit SHA — Gate C kill (hardening observation)
Across the 16 sampled workflow files, actions are overwhelmingly tag-pinned: `actions/checkout@v7`, `actions/setup-go@v7`, `actions/upload-artifact@v7`, `octokit/graphql-action@v2.x`, and Elastic's own `elastic/oblt-actions/*@v1`. A compromised or moved tag could substitute action code in CI. However: (a) no concrete compromised/moved tag or reachable impact was identified — this is a posture observation, not a confirmed security issue; (b) tag-pinning of first-party `actions/*` and own-org `oblt-actions` is the near-universal industry default, and Elastic demonstrably SHA-pins where the trust stakes are explicit (see E2's labeler). Gate C classification: **engineering/hardening observation, not a CONFIRMED security issue**. Killed. Dependency-confusion limb: not exercised — the asset requires verifiable proof an Elastic system downloaded a confused dependency, which cannot be produced from local code reading; recorded unexercised, not claimed.

## E2 — `pull_request_target` in apm-agent-go — KILLED at Verify
- `labeler.yml`: trigger kept deliberately for fork labelling; header comment states no PR code is checked out or run; top-level `permissions: {}`; the single action is **SHA-pinned** (`AlexanderWert/issue-labeler@32be4a3c3d8f009c2741af471994337c34b4cb6f`) with job-scoped write permissions limited to issues/pull-requests. This is the textbook safe form of the pattern.
- `github-commands-comment.yml`: `pull_request_target` on opened; top-level `permissions: contents: read`, job adds `pull-requests: write`; the only step invokes Elastic's own `elastic/oblt-actions/elastic/github-commands@v1` — no checkout of PR head in the workflow. Residual exposure is trust in the first-party action (folds into E1's observation), not a workflow-level flaw.
Kill reason: dangerous-trigger pattern present but implemented in its safe form; no untrusted code execution path traced.

## Also traced clean (sample only)
- No `${{ github.event.* }}` interpolation into `run:` shell in the sample (event values appear only as action inputs carrying node IDs).
