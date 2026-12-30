# Verification (static, analysis-side) — Files.com (files) — 2026-12-30

Status: **EXECUTION-BLOCKED — analysis completed to the static limit. No clone, build, test or execution of third-party code; no workaround of the execution-risk check; no live testing.**

## What was actually read this pass (plain-text routes)
1. `files-sdk-go` `iter.go` at master, via raw.githubusercontent.com text fetch — full file read (674 lines). Findings: pagination/cursor handling only; parameters exported through `lib.Params.ToValues()` / `url.Values`. No file-path or download-URI construction in this file. Negative result, recorded: the F-C2 surface is **not** in iter.go.
2. pkg.go.dev API surface for `files-sdk-go/v3/file` (multiple v3 tags): the download/upload surface that F-C2 must live in, if anywhere:
   - `DownloaderParams{ RemotePath, RemoteFile, LocalPath, TempPath }` — "Folder path where the file(s) will be downloaded to before being moved to LocalPath".
   - `Client.DownloadToFile(params, filePath)`, `Client.Downloader(params) *Job`, `DownloadStatus.LocalPath()/RemotePath()`.
   - `DownloadV2TargetClassifier func(downloadURI string) TransferV2TargetClass` and `Client.DownloadUri(...)` — the SDK classifies and follows a server-supplied download URI.
   - Repo README (via GitHub page): "When a mismatch moved the request that created a ZIP download, a relative download URI is fetched from the origin" — a relative-URI resolution step exists in the ZIP-download path.

## F-C2 source trace — honest limit
Hypothesis: a server-controlled remote path/name (or download URI) reaches a local filesystem path or request URL without dot-segment / separator / scheme validation, so a download writes outside the caller's chosen local directory (or a request is redirected off-origin).
- SUPPORTING (static, API-surface level): the SDK joins a remote tree onto a caller `LocalPath` (`DownloaderParams`), moves via a `TempPath`, and resolves relative download URIs against an origin. Those are exactly the three joins where this class lives.
- NOT ESTABLISHED: whether the join sanitises `..`, absolute paths, backslash separators, or symlinks; whether the classifier pins scheme/host. The implementing files (file download/transfer internals) were not read — pkg.go.dev exposes signatures, not bodies, and no further verbatim raw-file URL for those files was returned by search in this pass. **Reading stops there; nothing stronger is claimed.**
- PRIVILEGE/CONTEXT (Gate C pre-check): the attacker position would be a Files.com user able to create/rename files in a shared folder that a victim's SDK/CLI syncs down — plausible in-product (Files.com keys are path-restrictable per the SDK README), but minimum-privilege reachability is **not proven** statically.

## Crossfyre (P2)
Not run — no locally serveable loopback surface without a clone; 0 engine leads claimed, pin v0.1.50 not verified here. Unchanged from base lane.
suppression_allowed=false
