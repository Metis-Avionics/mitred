# C4 — Scaffolder symlink / archive-extraction path traversal
- Story: template workspace symlink escapes via debug:log / fs:delete / tar-zip extraction.
- Verify: KILLED as known/fixed class; no distinct unpatched sibling action identified in this pass.
- Framework: CWE-22 / CWE-59; defence: workspace confinement checks.
- Gate D: DUPLICATE — CVE-2026-24046 (fixed backend-defaults 0.12.2+, scaffolder-backend 2.2.2/3.0.2/3.1.1, scaffolder-node 0.11.2/0.12.3).
- Gate C: not reached. Feasibility: INFEASIBLE.
