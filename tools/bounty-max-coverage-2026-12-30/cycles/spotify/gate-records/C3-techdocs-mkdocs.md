# C3 — TechDocs mkdocs.yml markdown_extensions / plugin config RCE
- Story: SCM-controlled mkdocs.yml imports Python objects via markdown_extensions / plugins / hooks.
- Verify (code-traced): KILLED — mkdocsPatchers/sanitizeMkdocsYml surface is extensively hardened at HEAD (dedicated fixtures for hooks, merge-key hooks, parser differentials, plantuml cmd, env tags). No new bypass variant identified in this pass.
- Framework: CWE-502 deserialization / CWE-94 code injection; defence: mkdocs config sanitizer (present).
- Gate D: DUPLICATE class — CVE-2026-106558 (GHSA-4488-j8vj-vqqv family), plus TechDocs cluster GHSA-q38j-6vcm-2f5m and sanitizer-bypass advisories in known-vuln-map.
- Gate C: not reached. Feasibility: INFEASIBLE.
