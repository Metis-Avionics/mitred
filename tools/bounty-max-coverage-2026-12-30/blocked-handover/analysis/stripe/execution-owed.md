# Execution owed — Stripe (stripe) — for Leo's January Kali run

## S-E1 — OSV bulk pull (closes Gate D formally for S-C3, S-C4)
- Targets: OSV for munkisrv (Go module `github.com/stripe/munkisrv`), stripe-go, stripe-python, stripe-ruby, stripe-php, stripe-java, stripe-node (control — must return the #1575014-adjacent record set or explain its absence), stripe/ai Agent Toolkit, link-cli, purl, mpp-rb/mpp-java/mpp-rs, Metronome SDKs.
- Output that settles it: per-package hit dumps filed beside this record.

## S-E2 — munkisrv signing/traversal harness (settles S-C3 narrowed)
- Target repo: `stripe/munkisrv` @ **pinned commit `39d609b46363d4d534a3c7fdb57f6e23b9fb9496`** (HEAD as read 2026-12-30; if HEAD has moved by January, re-pin and note the delta).
- First (static, at the clone): read the `/repo/pkgs/*` and `/repo/*` handlers in `cmd/munkisrv` — does the pkgs handler check the requested path against the embedded repo before signing? Record file/line either way.
- Build/run: build `go build ./cmd/munkisrv`; config with a throwaway CloudFront keypair (self-generated RSA key, dummy distribution URL — no real CloudFront needed; the signed URL is the output artifact). Loopback only.
- Probes: (1) a real pkg path (control — expect a signed redirect); (2) a non-existent pkg name; (3) `../` and `%2e%2e%2f` variants aimed outside pkgs; (4) a path naming a different distribution-style prefix; (5) `/repo/*` traversal against the embedded tree.
- Output that settles it: for each probe, the redirect Location (signed or not) + HTTP status. A signed URL minted for a non-repo / out-of-tree resource = candidate confirmed; signing restricted to existing embedded pkgs = S-C3 killed on evidence.

## S-E3 — Sibling-SDK dot-segment harness (settles S-C4)
- Target repos: stripe-go, stripe-python, stripe-ruby, stripe-php, stripe-java — pin each HEAD at clone time and record it.
- Build/run per SDK: point the SDK at a loopback mock Stripe API that logs the raw request path; call a retrieve-style method with identifiers `.` , `..`, `a/../b`, and a URL-encoded variant; control with a normal ID.
- Output that settles it: the raw path the mock receives per SDK. A retrieve normalised into a list/collection path (the #1575014 effect) in any sibling = candidate confirmed for that SDK; literal/encoded-safe handling in all = S-C4 killed on evidence.
suppression_allowed=false
