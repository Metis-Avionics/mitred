# Execution owed — Files.com (files) — for Leo's January Kali run

Nothing here was run in this environment. Each harness names what settles the candidate.

## F-E1 — OSV bulk pull (closes Gate D for F-C2)
- Target: OSV API / osv-scanner against package names `github.com/Files-com/files-sdk-go`, npm `@files/files-sdk` (verify exact published name at run time), PyPI `files_sdk`, RubyGems `files.com`, Maven/Packagist/NuGet equivalents, plus the Files.com MCP repo once its repo name is confirmed from Files.com developer docs.
- Output that settles it: query dump with 0 hits per package (Gate D passes to "no known match") or a hit list to adjudicate.

## F-E2 — Download path-escape harness (settles F-C2)
- Target repo: `Files-com/files-sdk-go` — **pin the HEAD commit at clone time and record it here before running** (no pinned commit is known from this analysis pass; do not run unpinned).
- Build/run: a local mock Files.com API (loopback only) serving a folder listing / ZIP download whose entries carry names: `../escape.txt`, `a/../../escape2.txt`, an absolute path, a backslash-separated `..\escape3.txt`, and a symlink entry if the format admits one; run `Client.Downloader` / ZIP download into a temp `LocalPath`.
- Control: same harness with a benign name — must land inside LocalPath.
- Output that settles it: file listing of the parent of LocalPath after the run. Any file written outside LocalPath = candidate confirmed (proceed to cross-check + privilege proof); all contained = F-C2 killed on evidence.
- Second leg: mock server returning a relative/absolute download URI pointing off-origin; record whether the SDK follows it with the API key / session headers attached. Header capture at the second origin settles the URI sub-lane.
suppression_allowed=false
