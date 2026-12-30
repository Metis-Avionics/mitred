# Known-vulnerability map — Files.com (handle: files) — REFRESHED 2026-12-30 (analysis completion, group 1)

Sources queried 2026-12-30 (this pass): browser search over NVD / GitHub Advisory Database / VulnCheck / Tenable / HackerFeeds for CVE-2026-158890 and for Files-com/files-sdk; pkg.go.dev API surface for `github.com/Files-com/files-sdk-go/v3/file`; raw text read of `files-sdk-go/master/iter.go` (see verification.md). Base map: `cycles/asset-coverage/reentry-code-1/files/known-vuln-map.md` (same date, earlier pass).

## Result of refresh
- **No new advisory naming Files.com or any Files-com SDK was found.** The only "files-sdk" advisories in every refreshed source remain the haydenbleasel/files-sdk pair.
- CVE-2026-158890 detail confirmed in refreshed sources: haydenbleasel/files-sdk 1.0.0–<1.5.0, `resolveKeyPath()` does not reject keys ending in `.meta.json`, CWE-706, fixed 1.5.0 (NVD published 2026-12-23). Product is **not** Files.com — name collision, unchanged.

| ID | Component | Class | Status for this programme |
|---|---|---|---|
| CVE-2026-158890 / GHSA-cqxm-fxgj-p356 | haydenbleasel/files-sdk <1.5.0 | .meta.json sidecar overwrite, CWE-706 | OUT OF SCOPE product — not Files.com |
| GHSA-crhc-3hp7-ph5j | haydenbleasel/files-sdk <=3.3.0 | case-folding metadata overwrite, CWE-178 | OUT OF SCOPE product — not Files.com |
| (none) | Files-com/files-sdk-{go,javascript,python,ruby,java,php,dotnet}, Files.com MCP | — | 0 advisories found in searched sources, both passes |

Gate D status: **still UNRESOLVED in the strict sense** — no OSV bulk pull against the Files-com package names was run (that is an execution-side step, owed in execution-owed.md). Web/advisory search absence is recorded as absence-in-search, not as a clean Gate D pass.
Steering (unchanged, now sharpened in verification.md): local-path construction on download, remote-path/URL construction on upload and ZIP download.
suppression_allowed=false
