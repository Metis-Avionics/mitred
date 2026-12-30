# C2 — Proxy-backend credential forwarding / overlapping routes
- Story: overlapping proxy routes or default forwarding leaks Backstage Authorization to target.
- Verify (code-traced): KILLED. router.ts strips all non-allowlisted headers; Authorization only forwarded when credentials policy = 'forward'; credentials default 'require' with httpAuth check; '..' path guard present.
- Framework: CWE-212/359 credential exposure; defence present (header allowlist).
- Gate D: DUPLICATE class — GHSA-472h-9c5j-prrr (inconsistent credential enforcement for overlapping proxy routes), GHSA-9ghw-48h5-v2w5 (proxy-backend improper input validation). Fixed versions predate HEAD.
- Gate C: not reached. Feasibility: INFEASIBLE.
