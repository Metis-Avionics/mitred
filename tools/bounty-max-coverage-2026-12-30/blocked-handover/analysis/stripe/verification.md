# Verification (static, analysis-side) — Stripe (stripe) — 2026-12-30

Status: **EXECUTION-BLOCKED — analysis completed to the static limit. No clone, build, test or execution; no workaround; no live testing.**

## S-C3 — munkisrv signed-URL hypothesis: source trace
Read this pass (plain-text routes): GitHub repo page + README for stripe/munkisrv at HEAD `39d609b46363d4d534a3c7fdb57f6e23b9fb9496`; pkg.go.dev module and `config` package pages.
Established from the README/design (vendor's own words):
- Three endpoints: `GET /healthz`, `GET /repo/*` (static embedded Munki repo files, ETag), `GET /repo/pkgs/*` — **"Redirects to signed CloudFront URLs for package downloads."**
- Signing uses `github.com/aws/aws-sdk-go-v2/feature/cloudfront/sign` (canned-policy `URLSigner.Sign` per that library's documented API).
- **"This service does not provide authentication or authorization — users are expected to handle both outside of this web service (e.g., via a reverse proxy, network policy, or service mesh)."**
- The Munki repo files are **embedded** in the server; `/healthz` opens embedded `catalogs/all`.

Trace consequences — the hypothesis is sharpened, and part of it is cut away:
1. **Gate C cut:** "unauthenticated user can obtain a signed URL" is, on the vendor's own design statement, **by-design behaviour** when deployed without the expected external auth layer. Stripe's scope text judges impact only on Stripe's internal use. A bare no-auth observation is an engineering observation, not a finding — do not submit that framing.
2. **What survives as a real hypothesis:** whether the `/repo/pkgs/*` handler (a) signs **any** path placed after the prefix — including paths that are not packages in the embedded repo, `..` segments, URL-encoded separators, or paths outside the pkgs tree — thereby minting a CloudFront signed URL for an arbitrary distribution resource; and (b) whether the static `/repo/*` handler can be traversed out of the embedded tree. Either would be a signed-URL / CloudFront-access bypass **within** the design, not a complaint about the design.
3. **NOT ESTABLISHED:** the handler body. `cmd/munkisrv` is a `main` package — pkg.go.dev shows "There is no documentation for this package", and no verbatim raw-file URL for the handler was returned by search in this pass. Whether the handler checks existence against the embedded FS before signing is exactly the unread leg. Nothing stronger is claimed.

## S-C4 (new, from enumeration-by-map) — dot-segment identifiers in non-Node SDKs
H1 #1575014 is specifically Node: stripe-node passed the identifier into a Node `http` path that normalised `.`/`..`. Whether stripe-go / stripe-python / stripe-ruby / stripe-php / stripe-java build resource URLs by string concatenation without dot-segment rejection is a **separate, per-SDK question** the base lane did not separate from S-C1. Static trace limit: SDK URL construction was not read in this pass (same raw-route limit). Recorded as its own candidate so the Node duplicate kill is not over-extended to siblings it does not cover.
suppression_allowed=false
