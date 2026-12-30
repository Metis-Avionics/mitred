# Known-vulnerability map — arc-bbp (standing prerequisite, Leo 2026-12-30)

Built BEFORE/DURING enumeration per the Directus playbook rule: pull the target's known-CVE/advisory corpus first; a candidate matching a known CVE/advisory is a Gate D DUPLICATE; the map steers enumeration to adjacent unpatched variants and inter-advisory gaps. Standing prerequisite for every programme attack, not a one-off.

## Corpus-pull record (2026-12-30)

| Source | Query | Count | Notes |
|---|---|---|---|
| OSV.dev querybatch | every package+version in arc-node/Cargo.lock, malachite/code/Cargo.lock, arc-remote-signer/go.sum (1,682 unique packages) | 78 vuln instances, 64 unique IDs | raw: corpus/osv-results.json, corpus/osv-details.json |
| GitHub Advisory Database (REST, unauthenticated) | ecosystem=rust listing + per-repo advisories/releases for circlefin/{arc-node,arc-remote-signer,malachite} | BLOCKED: API rate limit exceeded (shared egress IP) | corpus gap recorded; GHSA coverage partially via OSV GHSA-* IDs below |
| HackerOne disclosed reports (arc-bbp) | dataset disclosed_reports=0; web search of hacktivity mirrors | 2 relevant disclosed reports (below) | dataset field appears stale vs mirrors |
| Project changelogs / SECURITY.md in clones | local grep | arc-node CHANGELOG v0.9.0 remote-signer hardening; malachite SECURITY.md scope list | below |
| NVD keyword search | web search (malachite / circlefin) | no NVD CVE naming the three repos themselves | all CVEs below are dependency-level |

## Programme-disclosed / vendor-known issues (highest Gate D weight)

| ID | Component | Issue | Status in cloned HEAD |
|---|---|---|---|
| HackerOne #3578199 (disclosed, resolved) | malachite core-consensus BoundedQueue | Memory exhaustion via vote flooding: buffer limited distinct heights but NOT votes per height; signature verification after buffering | FIXED at HEAD 0a7347f3: BoundedQueue has per_key_capacity (PushRejection::PerKeyFull). Re-report = DUPLICATE. Adjacent check: engine MessageBuffer capped 1024, sync per-height capped — no unbounded sibling found. |
| HackerOne #3966160 (disclosed 2026-11-15, resolved, High 7.5) | arc-node RPC (Boa/revm-inspectors) | Unauthenticated process termination / DoS via custom JS tracers debug_traceCall/debug_traceTransaction | Different surface from this cycle's candidates; tracer-DoS = DUPLICATE |
| Vendor-known (arc-node CHANGELOG v0.9.0) | arc-node crates/remote-signer | v2 protocol adds kind/height/round + watermark double-sign protection; client states falling back to v1 'would bypass the watermark entirely'; v0.9.0 rejects insecure remote endpoints, adds pubkey pinning | v1's lack of watermark is KNOWN to vendor, addressed in v2 — central to Gate D for candidate ARC-1 |

## Dependency advisories in pinned lockfiles (OSV)
Programme rule: previously known vulnerable libraries without a working PoC are OUT OF SCOPE — map entries for duplicate-matching / variant-steering, not candidates.

| ID | Aliases | Affected (locked) | Fixed | Summary |
|---|---|---|---|---|
| GHSA-259r-337f-4rfw | CVE-2026-63209, GO-2026-5841 | github.com/klauspost/compress@1.18.0 (Go, go.sum) | 1.18.7 | Compress/s2: Integer Overflow or Wraparound and Out-of-bounds Write in compress |
| GHSA-2v4p-qf9q-27wj | CVE-2026-84445, GO-2026-6443 | google.golang.org/grpc@1.83.1 (Go, go.sum) | 1.84.0-dev.0.20260825144003-d5a41119e0e3, 1.82.2, 1.85.0-dev.0.20260825072537-93e31b48545e, 1.83.2 | gRPC-Go xDS servers: Denial of Service (DoS) via crash due to missing `:authority` and `Host` headers |
| GHSA-49pp-h3pg-v763 | CVE-2026-162188 | go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc@1.38.0 (Go, go.sum); go.opentelemetry.io/otel/exporters/otlp/otlptrace@1.38.0 (Go, go.sum) | 1.48.0, 0.24.0 | OpenTelemetry-Go: Malformed HTTP input can cause loss of unrelated spans in an OTLP export batch |
| GHSA-6gx8-r37x-4vw8 | CVE-2026-37236 | github.com/grpc-ecosystem/grpc-gateway/v2@2.27.2 (Go, go.sum) | 2.29.0 | grpc-gateway: HTTP method override can bypass upstream method-based access controls |
| GHSA-8wmf-6v46-5gfg |  | go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc@1.38.0 (Go, go.sum); go.opentelemetry.io/otel/exporters/otlp/otlptrace@1.38.0 (Go, go.sum); go.opentelemetry.io/otel/sdk@1.44.0 (Go, go.sum) | — |  |
| GHSA-c8m5-c952-6cm4 |  | rustls@0.23.45 (crates.io, clones/malachite/code/Cargo.lock) | — |  |
| GHSA-fjhj-hvgg-j937 |  | go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc@1.38.0 (Go, go.sum); go.opentelemetry.io/otel/exporters/otlp/otlptrace@1.38.0 (Go, go.sum) | — |  |
| GHSA-fpmh-frq8-7rj8 |  | github.com/klauspost/compress@1.18.0 (Go, go.sum) | — |  |
| GHSA-fw7p-63qq-7hpr | CVE-2026-26958, GO-2026-4503 | filippo.io/edwards25519@1.0.0 (Go, go.sum) | 1.1.1 | filippo.io/edwards25519 MultiScalarMult produces invalid results or undefined behavior if receiver is not the identity |
| GHSA-g3pw-h497-xqr9 |  | go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc@1.38.0 (Go, go.sum) | — |  |
| GHSA-gcjh-h69q-9w9g |  | github.com/google/cel-go@0.27.0 (Go, go.sum) | — |  |
| GHSA-h2v8-394m-p7vv |  | rustls@0.23.45 (crates.io, clones/malachite/code/Cargo.lock) | — |  |
| GHSA-q7gw-24fr-5p69 |  | go.opentelemetry.io/otel/sdk@1.44.0 (Go, go.sum); go.opentelemetry.io/otel/trace@1.44.0 (Go, go.sum) | — |  |
| GHSA-vp88-798v-h67f |  | rustls@0.23.45 (crates.io, clones/malachite/code/Cargo.lock) | — |  |
| GHSA-w44r-93j7-qv28 |  | rustls@0.23.45 (crates.io, clones/malachite/code/Cargo.lock) | — |  |
| GO-2026-4503 | CVE-2026-26958, GHSA-fw7p-63qq-7hpr | filippo.io/edwards25519@1.0.0 (Go, go.sum) | 1.1.1 | Invalid result or undefined behavior in filippo.io/edwards25519 |
| GO-2026-5026 | CVE-2026-39821 | golang.org/x/net@0.55.0 (Go, go.sum) | 1.25.13, 1.26.6, 0.57.0, 1.27.0-rc.3 | Invoking failure to reject ASCII-only Punycode-encoded labels in golang.org/x/net/idna |
| GO-2026-5841 | CVE-2026-63209, GHSA-259r-337f-4rfw | github.com/klauspost/compress@1.18.0 (Go, go.sum) | 1.18.7 | OOB read in github.com/klauspost/compress/s2 |
| GO-2026-5942 | BIT-golang-2026-46600, CVE-2026-46600 | golang.org/x/net@0.55.0 (Go, go.sum) | 0.56.0, 1.26.6, 1.27.0-rc.3 | Parsing an invalid SVCB or HTTPS RR can panic in golang.org/x/net/dns/dnsmessage |
| GO-2026-5970 | CVE-2026-56852 | golang.org/x/text@0.37.0 (Go, go.sum) | 0.39.0 | Infinite loop on invalid input in golang.org/x/text |
| GO-2026-6094 | GHSA-gcjh-h69q-9w9g | github.com/google/cel-go@0.27.0 (Go, go.sum) | 0.30.0 | JSON private fields exposed via NativeTypes and ParseStructTag in github.com/google/cel-go |
| GO-2026-6179 | BIT-golang-2026-56865, CVE-2026-56865 | golang.org/x/mod@0.35.0 (Go, go.sum) | 1.25.13, 0.40.0, 1.26.6, 1.27.0-rc.3 | Fix transparency log tile verification bypass in golang.org/x/mod/sumdb/tlog |
| GO-2026-6180 | BIT-golang-2026-56864, CVE-2026-56864 | golang.org/x/mod@0.35.0 (Go, go.sum) | 1.25.13, 0.40.0, 1.26.6, 1.27.0-rc.3 | Ignore unrelated, unauthenticated hashes in Lookup in golang.org/x/mod/sumdb |
| GO-2026-6443 | CVE-2026-84445, GHSA-2v4p-qf9q-27wj | google.golang.org/grpc@1.83.1 (Go, go.sum) | 1.84.0-dev.0.20260825144003-d5a41119e0e3, 1.82.2, 1.85.0-dev.0.20260825072537-93e31b48545e, 1.83.2 | Server panic via missing authority or Host headers in google.golang.org/grpc |
| GO-2026-6505 | CVE-2026-81870, GHSA-8wmf-6v46-5gfg | go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc@1.38.0 (Go, go.sum); go.opentelemetry.io/otel/exporters/otlp/otlptrace@1.38.0 (Go, go.sum); go.opentelemetry.io/otel/sdk@1.44.0 (Go, go.sum) | 1.45.0 | OpenTelemetry-Go: Exporter config logging may leak endpoint URLs in info logs in go.opentelemetry.io/otel/exporters/otlp |
| GO-2026-6603 |  | golang.org/x/net@0.55.0 (Go, go.sum) | — |  |
| GO-2026-6610 | BIT-golang-2026-78660, CVE-2026-78660 | golang.org/x/net@0.55.0 (Go, go.sum) | 1.27.2, 1.26.9, 0.60.0 | HTTP/2 transport accepts malformed framing-related headers in net/http |
| GO-2026-6611 |  | golang.org/x/net@0.55.0 (Go, go.sum) | — |  |
| GO-2026-6612 |  | golang.org/x/net@0.55.0 (Go, go.sum) | — |  |
| GO-2026-6617 |  | golang.org/x/net@0.55.0 (Go, go.sum) | — |  |
| GO-2026-6629 | CVE-2026-56851, GHSA-gx9w-9qq8-m485 | golang.org/x/text@0.37.0 (Go, go.sum) | 0.41.0 | Panic parsing crafted input in x/text/secure/precis in golang.org/x/text |
| GO-2026-6860 | CVE-2026-78661, GHSA-75pg-wvh3-34jr | golang.org/x/net@0.55.0 (Go, go.sum) | 0.62.0 | Avoid quadratic complexity when coalescing text nodes in html in golang.org/x/net |
| GO-2026-6865 | CVE-2026-116591, GHSA-fpmh-frq8-7rj8 | github.com/klauspost/compress@1.18.0 (Go, go.sum) | 1.20.2 | Panic on two-block frames in github.com/klauspost/compress |
| GO-2026-6866 | CVE-2026-97045 | golang.org/x/net@0.55.0 (Go, go.sum) | 0.62.0 | Check all ancestor namespace transitions when rendering raw text in html in golang.org/x/net |
| GO-2026-6974 | CVE-2026-128085, GHSA-q7gw-24fr-5p69 | go.opentelemetry.io/otel/sdk@1.44.0 (Go, go.sum); go.opentelemetry.io/otel/trace@1.44.0 (Go, go.sum) | 1.47.0 | AttributeValueLengthLimit bypass via U+FFFD runes in go.opentelemetry.io/otel/sdk |
| GO-2026-6975 | CVE-2026-128086, GHSA-rrfc-gjm9-cgrj | go.opentelemetry.io/otel@1.44.0 (Go, go.sum) | 1.47.0 | Memory allocation amplification in W3C baggage parsing in go.opentelemetry.io/otel |
| GO-2026-7051 | BIT-golang-2026-97044, CVE-2026-97044 | golang.org/x/net@0.55.0 (Go, go.sum) | 1.27.5, 1.26.12, 0.64.0 | Excessive CPU consumption in IDNA processing in net/http |
| GO-2026-7052 |  | golang.org/x/net@0.55.0 (Go, go.sum) | — |  |
| RUSTSEC-2024-0388 |  | derivative@2.2.0 (crates.io, clones/arc-node/Cargo.lock) | — | `derivative` is unmaintained; consider using an alternative |
| RUSTSEC-2024-0436 |  | paste@1.0.15 (crates.io, clones/malachite/code/Cargo.lock) | — | paste - no longer maintained |
| RUSTSEC-2025-0134 |  | rustls-pemfile@2.2.0 (crates.io, clones/arc-node/Cargo.lock) | — | rustls-pemfile is unmaintained |
| RUSTSEC-2025-0141 |  | bincode@1.3.3 (crates.io, clones/arc-node/Cargo.lock) | — |  |
| RUSTSEC-2026-0173 |  | proc-macro-error2@2.0.1 (crates.io, clones/arc-node/Cargo.lock) | — | proc-macro-error2 is unmaintained |
| RUSTSEC-2026-0183 |  | git2@0.20.4 (crates.io, clones/arc-node/Cargo.lock) | — |  |
| RUSTSEC-2026-0184 |  | git2@0.20.4 (crates.io, clones/arc-node/Cargo.lock) | 0.21.0 | Potential undefined behavior with Signature from a buffer-created BlameHunk |
| RUSTSEC-2026-0346 | CVE-2026-123609, GHSA-c8m5-c952-6cm4 | rustls@0.23.45 (crates.io, clones/malachite/code/Cargo.lock) | 0.23.46 | `Debug` impls for client session values expose TLS secrets |
| RUSTSEC-2026-0347 | CVE-2026-123612, GHSA-vp88-798v-h67f | rustls@0.23.45 (crates.io, clones/malachite/code/Cargo.lock) | 0.23.46 | Buffered application data sent to outer server after ECH rejection |
| RUSTSEC-2026-0348 | CVE-2026-123610, GHSA-h2v8-394m-p7vv | rustls@0.23.45 (crates.io, clones/malachite/code/Cargo.lock) | 0.23.46 | Brotli certificate decompression can allocate up to 1 GiB before authentication |
| RUSTSEC-2026-0349 | CVE-2026-123611, GHSA-w44r-93j7-qv28 | rustls@0.23.45 (crates.io, clones/malachite/code/Cargo.lock) | 0.23.46 | Unauthenticated ServerHello can downgrade later connections to classical key exchange |
| RUSTSEC-2026-0382 | BIT-golang-2026-111943, CVE-2026-111943, GO-2026-6809, RUSTSEC-2026-0381, RUSTSEC-2026-0383 | rustls-webpki@0.103.15 (crates.io, clones/malachite/code/Cargo.lock) | 0.104.0-alpha.8, 0.103.16 | Certificate verification may accept distrusted intermediates |
| RUSTSEC-2026-0386 |  | tokio@1.53.2 (crates.io, clones/malachite/code/Cargo.lock) | 1.51.6, 1.53.3 | `AsyncFd::new` and related constructors violate I/O safety |
| RUSTSEC-2026-0387 |  | crypto-bigint@0.5.5 (crates.io, clones/malachite/code/Cargo.lock) | 0.7.6 | Multiple timing variability issues in operations intended to be constant-time |
| RUSTSEC-2026-0441 |  | pin-utils@0.1.0 (crates.io, clones/arc-node/Cargo.lock) | — | `pin-utils` is unmaintained |
| RUSTSEC-2026-0486 | GHSA-jh2m-fhpj-3vr7 | rustix@1.1.4 (crates.io, clones/arc-node/Cargo.lock); rustix@1.1.5 (crates.io, clones/malachite/code/Cargo.lock) | 1.1.6 | xattr functions mark unwritten bytes as initialized when given a zero-length buffer |
| RUSTSEC-2026-0542 |  | humantime@2.4.0 (crates.io, clones/malachite/code/Cargo.lock) | — | humantime is unmaintained |
| RUSTSEC-2026-0543 |  | chrono@0.4.45 (crates.io, clones/malachite/code/Cargo.lock) | — | chrono is unmaintained |
| RUSTSEC-2026-0592 | GHSA-hrj5-67jp-wqp9 | url@2.5.8 (crates.io, clones/malachite/code/Cargo.lock) | 2.5.9 | Stack overflow in `Url::origin()` on nested `blob:` URLs |
| RUSTSEC-2026-0620 |  | curve25519-dalek@4.1.3 (crates.io, clones/malachite/code/Cargo.lock); curve25519-dalek@5.0.0 (crates.io, clones/malachite/code/Cargo.lock) | 4.1.4, 5.1.0 | Scalar Multiplication Arithmetic Bug in AVX-512 Backend |
| RUSTSEC-2026-0626 | GHSA-hxgq-9wwm-g797 | snow@0.10.0 (crates.io, clones/malachite/code/Cargo.lock) | 0.9.7, 0.10.2 | `HandshakeState` error rollback does not restore the `CipherState`, leading to unauthenticated DoS and potential encrypt |
| RUSTSEC-2026-0649 |  | serde_json@1.0.151 (crates.io, clones/malachite/code/Cargo.lock); serde_json@1.0.154 (crates.io, clones/arc-node/Cargo.lock) | 1.0.157 | Deserializing RawValue from Map skips JSON validation |
| RUSTSEC-2026-0650 |  | serde_json@1.0.151 (crates.io, clones/malachite/code/Cargo.lock); serde_json@1.0.154 (crates.io, clones/arc-node/Cargo.lock) | 1.0.157 | Parsing Value from untrusted input can overflow stack |
| RUSTSEC-2026-0659 |  | serde_json@1.0.151 (crates.io, clones/malachite/code/Cargo.lock); serde_json@1.0.154 (crates.io, clones/arc-node/Cargo.lock) | 1.0.156 | Deserialization of `bool` in a map key can produce non-UTF-8 error message |
| RUSTSEC-2026-0706 |  | git2@0.20.4 (crates.io, clones/arc-node/Cargo.lock); git2@0.21.0 (crates.io, clones/arc-node/Cargo.lock) | 0.22.0 | Potential undefined behavior when calling DiffBinaryFile::data() |
| RUSTSEC-2026-0731 |  | libgit2-sys@0.18.5+1.9.4 (crates.io, clones/arc-node/Cargo.lock) | — |  |
