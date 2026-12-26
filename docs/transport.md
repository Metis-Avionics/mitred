# Transport: off webhooks, onto QUIC + GraphQL (+ SSE)

Leo's direction, 2026-12-18 01:23: get off webhooks, probably SSE or
similar; the platform is built on QUIC + GraphQL, maybe GraphQL-WS.

The shape that follows from it:

```text
GitHub / providers ──webhook──▶ ┌─────────────────┐
                     ──poll───▶ │ ingress edge     │  signature-validating
                                │ (quarantined)    │  receiver / poller
                                └────────┬─────────┘
                                         │ republish (validated + provenance)
                                         ▼
                          ┌──────────────────────────────┐
                          │ sequenced hash-chained log   │  one seq space,
                          │ (replayable, retention floor)│  global resume
                          └──────┬───────────┬───────────┘
                    QUIC streams │           │ GraphQL subscriptions
                    (internal)   │           │ (graphql-ws) + SSE
                                 ▼           ▼ (external)
                          mitred workers   dashboard / consumers
```

Webhooks exist only at the edge, because GitHub offers webhooks or
polling and nothing else — no SSE, no QUIC, no subscription to
consume. Past the edge, nothing speaks webhook: every consumer is a
cursor over one replayable, sequence-numbered log, so ordering,
resume and gap semantics are defined once and shared by all three
transports.

`crates/mitred-transport` is the plain-data core: standalone crate
(own `[workspace]`, not a parent-workspace member), no sibling deps,
no sockets, no async runtime. Deps: `serde =1.0.228`,
`serde_json =1.0.157`, `sha2 =0.10.9`. It proves the protocol logic
the wire stacks will carry; mounting it is wiring, listed at the end.

## Source verification (2026-12-18, this tree vs local snapshot)

Leo-side = `~/workspace/metis/finish/mitred` (branch
`finish/tempo-2026-12-18`). Snapshot = `~/workspace/metis/mitred`
(read-only reference; its dashboard work is not in Leo's tree).

| Piece | Leo-side | Local snapshot | Verdict |
|---|---|---|---|
| Webhook HMAC core | `crates/mitred-live/src/webhook.rs`: `verify_signature` (GitHub `X-Hub-Signature-256`, constant-time, empty secret refused) + deterministic push/PR/intel/verification translation | — | **Exists** (just landed). This is the ingress edge's validator; transport takes its output, never re-verifies. |
| Hash-chained event log | `crates/mitred-live/src/event_log.rs`: `GraphEvent {v, seq, recorded_at, source, kind, payload, prev_hash, hash}`, `SHA256(prev_hash \|\| "\n" \|\| canonical_json)`, JSONL, verify-before-replay | — | **Exists** for graph events. `mitred-transport`'s log mirrors the scheme for transport events (stream field added, payload = JSON object). Unifying the two logs is wiring, Leo's call. |
| HTTP server | `crates/mitred-serve`: axum `=0.8.9` + tokio `=1.54.1`, loopback `127.0.0.1:8857`, six JSON routes, no streaming route, no WebSocket, no SSE | dashboard `server.rs`: axum `=0.7.9`, TLS 1.3 TCP, `/health`, `/ready`, `POST /graphql`, `/` | **Exists** both sides, request/response only. No streaming surface anywhere yet. |
| QUIC | Absent: no quinn/h3 in any Leo-side manifest or source (grep over `crates/`, `docs/`, root `Cargo.toml`: zero hits outside this doc) | `mitred-dashboard`: quinn `=0.11.12` (`rustls-aws-lc-rs`), h3 `=0.0.9`, h3-quinn `=0.0.12`, rustls `=0.23.48`, rcgen `=0.14.12`; `transport.rs` builds endpoints, `quic_health_probe`/`serve_quic_health` do a bidi-stream `health`→`ok` roundtrip; HTTP/3 + GraphQL-over-QUIC explicitly **not** mounted | **Snapshot only**, health-probe grade. Versions verified on crates.io 2026-12-11 per snapshot `Cargo.toml`. |
| GraphQL | Absent Leo-side (no async-graphql anywhere) | async-graphql `=7.2.1` (stable 7.x, not 8.0.0-rc), Query+Mutation schema, `EmptySubscription` (`graphql.rs:465`), `POST /graphql` only | **Snapshot only, no subscriptions.** `EmptySubscription` is the exact seam a real subscription root replaces. |
| GraphQL-WS / WebSocket | Absent | Absent: no `graphql-transport-ws`, no tungstenite, no WS route in the dashboard | **Absent everywhere.** This crate's `graphql_ws` module is the first piece. |
| SSE | Absent (only false positive: sum-of-squares `sse` in `mitred-matchgorithm`) | Absent | **Absent everywhere.** This crate's `sse` module is the first piece. |
| Polling ingress | Absent (no poller; webhook core is transport-agnostic, receiver is caller's) | Absent | **Absent.** `poll_decision` + `Provenance::Polled` define the interface; the HTTP poller is wiring. |

Cargo cache availability (checked 2026-12-18, `~/.cargo/registry`):
quinn 0.11.12, h3 0.0.9, h3-quinn 0.0.12, rustls 0.23.48,
aws-lc-rs 1.19/1.20, rcgen 0.14.12, async-graphql 7.2.1 (+derive/
parser/value), axum 0.7.9 + 0.8.9, tokio 1.54.1,
tokio-tungstenite 0.28/0.29, tungstenite 0.27–0.29 are all cached.
**Not cached:** `async-graphql-axum` (the usual WS glue) — wiring
either fetches it online or, preferably, drives axum's WebSocket
upgrade directly into this crate's session machine, which already
implements the protocol. Adopt-vs-build ruling: adopt quinn +
async-graphql at wiring time (proven, pinned, cached); build the
thin protocol core now, because resume/gap/auth semantics are
mitred's own and no library decides them for us.

## Ingress quarantine

- The receiver is isolated and dumb: terminate TLS, read the raw
  body, verify the signature with mitred-live's `verify_signature`,
  hand the validated payload to `Republisher`. Unauthenticated
  deliveries record nothing (mitred-live already rules this).
  The poller is the same shape for providers without webhooks:
  conditional fetch (ETag), `poll_decision` rules changed vs
  not-modified, changed content is validated then republished.
  Missing ETags never prove "unchanged".
- `ValidatedIngress` carries payload + `Provenance` attestation
  (signature-verified by whom/how/when, polled from where, or
  internal producer). There is no constructor for unvalidated
  input: empty verifier, unlisted signature algorithm (allowlist:
  `hmac-sha256`, `ed25519`), non-slug provider/event-type and
  non-object payloads are refused. Signature verification itself
  stays mitred-live's — the interface takes already-validated
  payloads, so the secret never enters this crate or the log.
- Republishing appends one event: stream `ingress/{provider}`,
  kind `ingress.{provider}.{event_type}`, payload = provenance
  envelope wrapping the untouched provider payload. Dedupe on
  `(provider, delivery_id)`: GitHub redelivery returns
  `Duplicate { original_seq }` and appends nothing. The dedupe set
  rebuilds from the log after restart (`rebuild_from_log`), since
  delivery ids are recorded in every republished event.
- Downstream, a webhook is indistinguishable from any other log
  event. That is the point of the quarantine.

## The sequenced log (underneath everything)

`SequencedEventLog`: global seq from 0 across all streams,
`hash = SHA256(prev_hash || "\n" || canonical_json(event with hash
blanked))` — same construction as mitred-live's chain, so the two
can be unified or cross-anchored later. Canonical JSON relies on
serde_json without `preserve_order` (object keys sort); payloads
must be JSON objects; labels (stream/kind/source) are bounded and
control-char-free, because they land in SSE `event:` lines and log
lines where a newline would be frame injection. `recorded_at` is
caller-supplied; the core reads no wall clock.

Resume semantics, one definition for QUIC hello, SSE
`Last-Event-ID` and GraphQL subscription cursors
(`SubscriberCursor`):

- Cursor = last durably processed global seq. Replay = retained
  events with `seq > cursor`, optionally stream-filtered (filtered
  seqs legitimately skip; the cursor is still global, so resume is
  unambiguous across graphs).
- Retention floor (`prune_before`): a cursor older than the floor
  is a typed `ReplayError::Gap` refusal. The consumer must resync
  from a snapshot, then resume. Never silently fast-forwarded past
  missed events — a gap the consumer doesn't know about is a
  correctness bug wearing a transport costume.
- Cursor ahead of head is `ReplayError::FutureCursor` (another
  log's cursor, or forged). Refused, never clamped.
- Delivery advancing a cursor must be strictly monotonic;
  duplicate/regressed delivery is a typed refusal, never applied
  twice.
- Chain verification (sequence, linkage, every hash) runs before
  any replay is trusted; tamper/reorder/gap/forgery refuse the
  whole log. Tail truncation is indistinguishable from a shorter
  honest log without an external anchor — same closure as
  mitred-live; `head_hash` is the anchor point.

## Internal transport: QUIC streams

Design (codec proven in `stream.rs`; wire is wiring):

- **One stream per graph/topic subscription** on a shared QUIC
  connection. Per-stream flow control gives per-graph backpressure;
  a stalled intel consumer cannot head-of-line-block codebase
  updates. This is the property that justifies QUIC internally
  over a single TCP/WebSocket pipe.
- **Streams, not datagrams.** Graph updates need reliable ordered
  delivery with replay; datagrams are for loss-tolerant telemetry.
  If a future telemetry feed wants datagrams, it does not go
  through this log.
- **Framing:** `u32` big-endian length + canonical JSON
  (`StreamMessage`), 1 MiB frame bound refused at the length
  prefix before buffering the body. Same bytes ride a TCP fallback
  unchanged.
- **Handshake:** first frame is `hello {stream, resume_after,
  auth_ref}`. Server authorises `auth_ref` (mTLS identity in the
  wiring layer; anonymous internal subscriptions do not exist —
  empty `auth_ref` cannot even be constructed), then replays from
  the log, then live events. Gap/future/unauthorised are typed
  `refusal` frames and the stream closes; an unauthorised
  subscriber learns nothing about head, floor or contents.
- **Ordering:** within a stream, events arrive in seq order;
  decoder refuses duplicate/regressed seqs and hash-mismatched
  events as they arrive. Cross-stream ordering is the log's global
  seq whenever a consumer needs it.
- **Backpressure:** bounded per-subscriber queue in the wiring
  layer on top of QUIC flow control. Overflow disconnects the
  subscriber — never unbounded buffering, never silent drops —
  and it resumes from its cursor. The log is what makes
  disconnect-and-resume safe instead of lossy.
- **Heartbeat** frames carry the log head seq, so an idle
  subscriber can prove it is caught up rather than inferring from
  silence.
- TLS posture inherits the snapshot dashboard's rulings: TLS 1.3
  only, hybrid X25519MLKEM768 via aws-lc-rs, 0-RTT disabled.
  Internal auth is mTLS (client certs) at wiring time; `auth_ref`
  is the plain-data seam for the authorised identity.

### QUIC closure — not proven on the wire here

quinn `=0.11.12` is in the cargo cache, but a loopback QUIC test
cannot pass in this sandbox: UDP **send** is blocked. Evidence,
2026-12-18 (Python, loopback):

```text
udp bind ok ('127.0.0.1', 53484)
udp send FAIL errno=1 Operation not permitted
```

Bind succeeds, `sendto` is `EPERM` — the same sandbox UDP block
behind mitred's known `quic_health_probe_roundtrip` failure.
Taking a quinn dependency now would add the aws-lc-rs native build
to prove nothing runnable, and an `#[ignore]`d or mocked test
would be a fake green. So: no quinn dep, framing/resume proven
hermetically, wire explicitly unproven.

**Kali/CI step that closes it:** on Leo's Kali box (or a CI runner
with UDP loopback), add a wiring crate pinning quinn `=0.11.12`
(`rustls-aws-lc-rs`), rustls `=0.23.48`, rcgen `=0.14.12` (all
cached; snapshot `transport.rs` is the reference for endpoint
construction), serve `answer_hello` replay + live appends on
`accept_bi` streams, and run a loopback test: hello with
`resume_after` → replay frames → live event → disconnect →
reconnect with cursor → only missed events. That test passing is
the QUIC proof; until then QUIC is design + codec, labelled as such.

## External consumers: GraphQL-WS subscriptions

`graphql_ws.rs` implements the graphql-ws protocol
(`graphql-transport-ws` subprotocol) as validated serde types plus
a server-side session state machine. It does not execute GraphQL —
async-graphql does that at wiring time, replacing the snapshot's
`EmptySubscription` with a subscription root whose resolvers read
cursors over the log.

- `connection_init` (auth in `payload`; browsers cannot set WS
  headers) parks the session in `AwaitingAuth`. **The machine never
  acks on its own**: the caller checks credentials, then
  `authorise_init(true)` → `connection_ack`, or `false` → close
  `4403` and the auth payload is dropped. Ack payloads must never
  echo credentials.
- `subscribe` before ack closes `4401`; second init `4429`;
  duplicate live operation id `4409`; unparseable/unknown-type/
  shape-invalid messages `4400` (all per protocol). Init timeout
  `4408` is the wiring layer's timer.
- Each subscription parks `Pending` until
  `authorise_subscription`; `next` for a pending/unknown/completed
  id is a typed refusal, so data cannot flow ahead of
  authorisation even if the wiring layer tries. Refusal emits the
  protocol `error` (array of GraphQL errors, terminates the id, no
  `complete` follows). Field errors ride inside `next`, per
  protocol.
- Client `complete` cancels and frees the id; unknown-id complete
  is ignored per protocol (it may race a server complete).
  `ping`/`pong` any time, payload echoed.
- Bounds: message ≤ 256 KiB, query ≤ 64 KiB, id ≤ 128 bytes,
  `operationName` must be a GraphQL `Name`, `variables` must be an
  object. Unknown fields refused (`deny_unknown_fields`) — shape
  drift is a protocol error, not something to silently absorb.
- Subscription resume: the GraphQL schema (wiring) exposes the
  cursor — e.g. `graphEvents(afterSeq:)` — and each `next` payload
  carries the event seq, so a reconnecting client resubscribes
  from its last seen seq and the log's gap/future rules apply
  unchanged. A gap surfaces as a subscription `error` telling the
  client to resync, never a silent skip.

## External consumers: SSE

`sse.rs`: `text/event-stream` codec for consumers that want the
simple thing (dashboards, curl, anything behind a proxy that eats
WebSockets).

- Frame per log event: `id:` = global seq, `event:` = kind,
  `data:` = canonical JSON of the whole event (hash included —
  consumers can verify the chain themselves). Deterministic field
  order and LF endings; multi-line data split per spec; event
  names/comments carrying CR/LF refused (frame injection).
- Resume is `Last-Event-ID`: parsed strictly (plain decimal u64;
  empty/signed/padded/non-numeric/overflow refused — a malformed
  token must not silently become "from the beginning" or "from
  now"), then the log's replay rules decide. Gap → the endpoint
  answers with an error/resync signal, not a partial stream
  pretending to be complete.
- Heartbeat comment frames (`: heartbeat`, or `: head <seq>` via
  `comment_frame`) keep intermediaries from timing out and carry
  no id, so they never move a resume cursor.
- Decoder is incremental and chunk-boundary safe (including CRLF
  split across chunks), spec-shaped (comments consumed, unknown
  fields ignored, no-data frames not dispatched, NUL id ignored),
  with one hardening: undispatched frame over 1 MiB is a typed
  refusal.
- SSE vs GraphQL-WS: same log, same cursors. SSE is the
  zero-client-library firehose per stream; GraphQL-WS is the
  typed, queryable, per-tenant-filtered surface. Both are
  first-class; neither is the other's fallback hack.

## Auth boundaries (fail-closed)

| Boundary | Rule |
|---|---|
| Webhook receiver | Signature verified before anything is recorded; bad signature = refused, nothing logged. Secret stays in the receiver. |
| Poller | TLS + provider credentials stay in the poller; only validated content + provenance crosses. |
| Ingress → log | Attestation required and allowlisted; provenance recorded, secrets/signatures never recorded. |
| Internal QUIC | mTLS at wiring; `auth_ref` required, authorised before replay; unauthorised learns nothing (no head/floor leakage). |
| GraphQL-WS | No ack before caller authorises init; no `next` before caller authorises that subscription; per-tenant filtering is the resolver's authorisation, enforced by the pending state. |
| SSE | Endpoint auth (session/token) is wiring; resume tokens are plain seqs — they authorise nothing by themselves, the endpoint re-authorises every reconnect. |
| Log/frames | No secret material in events, acks, refusals or errors. Errors name ids and shapes, never payloads or credentials. |

## Proven now vs wiring later

Proven in `crates/mitred-transport` (standalone scope, hermetic):
sequenced hash-chained log with retention floor and typed
gap/future resume refusals; cursor monotonicity; strict
`Last-Event-ID` parsing; SSE encode/decode incl. chunk boundaries,
heartbeats, injection refusal, oversize refusal; GraphQL-WS
message validation + session machine (4400/4401/4403/4409/4429,
pending-authorisation seam, ping/pong, cancel/reuse); ingress
republisher with provenance attestation, dedupe and restart
rebuild; poll decision; stream framing incl. hello/replay/refusal
answers and tamper refusal; end-to-end ingress → log → all three
consumer shapes. Exact test count is reported with the workstream
result, not restated here where it would go stale.

Wiring later (Leo-approved steps, in dependency order):

1. Workspace membership for `mitred-transport` (and its relation
   to `mitred-live`'s log: unify, or cross-anchor head hashes).
2. Ingress receiver binary: axum route → `verify_signature` →
   `Republisher`; poller task for non-webhook providers.
3. SSE endpoint on the serve surface: auth, `Last-Event-ID`
   resume, heartbeat timer, bounded per-client queue with
   disconnect-and-resume on overflow.
4. GraphQL subscription root (async-graphql `=7.2.1`) +
   WebSocket upgrade driving `GraphqlWsSession`; init timeout
   (`4408`); per-tenant authorisation in resolvers.
5. QUIC internal service (quinn `=0.11.12`, mTLS) on Kali/CI where
   UDP loopback works, with the loopback resume test named above
   as the proof gate. HTTP/3 (h3/h3-quinn) only if external QUIC
   is wanted — internal streams do not need it.

Closures, plain: no sockets or wire protocol is proven by this
crate; QUIC on the wire is unproven (evidence above); GraphQL
execution, schema design and tenant filtering are wiring; auth
mechanisms (mTLS, sessions, tokens) are boundaries here, not
implementations; tail-truncation anchoring is the caller's, as
with mitred-live.
