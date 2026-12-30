# Known-vulnerability map — Files.com (handle: files) — reentry-code-1, 2026-12-30

P1 pull BEFORE enumeration. Sources queried 2026-12-30 (browser search): GitHub Advisory Database / NVD / VulnCheck via search, Files.com developer docs reference in reentries.json.
Counts: advisories found for a product named "files-sdk" = 2 (GHSA-cqxm-fxgj-p356 / CVE-2026-158890, GHSA-crhc-3hp7-ph5j) — **both are haydenbleasel/files-sdk (npm storage library), NOT Files.com's SDKs**. This is a name-collision trap, recorded explicitly. Advisories found for Files.com's own SDKs (Files-com/files-sdk-{go,javascript,python,ruby,java,php,dotnet}, Files.com MCP): **0** in searched sources. Disclosed H1 corpus (reentries.json): 3 local, programme disclosed_reports=0 in directory snapshot.
Gate D status for Files.com SDKs: **UNRESOLVED** — no clone/OSV bulk pull was completed (execution_blocked, see verification.md); absence in web search is not a clean Gate D pass.
Steering: API-key handling, path/file-name handling in upload/download, URL construction — none verified without code.

| ID | Component | Class | Status for this programme |
|---|---|---|---|
| CVE-2026-158890 / GHSA-cqxm-fxgj-p356 | haydenbleasel/files-sdk <1.5.0, .meta.json sidecar overwrite, CWE-706 | metadata overwrite / stored XSS | OUT OF SCOPE product — not Files.com |
| GHSA-crhc-3hp7-ph5j | haydenbleasel/files-sdk <=3.3.0, fixed 3.3.1 | case-folding metadata overwrite, CWE-178 | OUT OF SCOPE product — not Files.com |
