# Harness-run scratch (cleaned 2026-12-30 after successful execution)
The bulky scratch tree (SDK copy, 141M module cache, build cache) was deleted
after the run; full test output is preserved at
../harness/execution-output-2026-12-30.txt.
Rerun recipe: copy clones/go-wallet-sdk to a writable dir, copy
../harness/tron_verify_panic_test.go into coins/tron/, prefetch modules with
GOMODCACHE=<scratch>/modcache `go mod download` in coins/tron (go1.25.5 at
~/.local/godl/go), then run inside /opt/hatch/bin/run-sandboxed with the Go
tree as --input, the scratch dir as --output, GOPROXY=off, GOROOT/GOMODCACHE/
GOCACHE/GOPATH pointed into the scratch dir.
