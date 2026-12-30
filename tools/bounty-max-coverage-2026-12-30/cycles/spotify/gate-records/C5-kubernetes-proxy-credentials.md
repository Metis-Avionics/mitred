# C5 — Kubernetes proxy forwards session credentials to user-influenced clusters
- Verify: not independently reproduced (code-traced only).
- Gate D: DUPLICATE — GHSA-27GW-FW83-XFPP, published, fixed in plugin-kubernetes-backend 0.21.13 (advisory predates HEAD; matching a known advisory = duplicate regardless of release state).
- Framework: CWE-359; defence: do not forward session credentials to user-selected clusters.
- Gate C: not reached. Feasibility: INFEASIBLE.
