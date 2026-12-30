# Finnair (VDP) — P1 Known-Vulnerability Map (pull 2026-12-30)
Target: asset "GitHub (FinnairOyj)" — the FinnairOyj GitHub org's public repos.
| Source | Query | Result |
|---|---|---|
| GitHub API | GET /orgs/FinnairOyj | org exists (id 4728017) |
| GitHub API | GET /orgs/FinnairOyj/repos?per_page=100 and /users/FinnairOyj/repos | **[] — zero public repositories** |
| Local disclosed corpus (silver) | finnair | 0 hits |
Map: empty — there is no public code to map vulnerabilities against.
