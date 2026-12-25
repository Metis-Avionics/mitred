# mitred-transport

Plain-data transport core for mitred (Leo direction 2026-12-18: off
webhooks, onto QUIC + GraphQL, maybe GraphQL-WS, SSE or similar).
Standalone crate — own `[workspace]`, not a parent-workspace member,
no sibling deps, no sockets, no async runtime.

- `log` — sequenced, hash-chained, replayable event log with
  retention floor; typed gap/future-cursor resume refusals;
  `SubscriberCursor` + strict `Last-Event-ID` parsing.
- `ingress` — webhook/poller quarantine: already-validated payload
  + provenance attestation in, one deduplicated sequenced event
  out. Signature verification stays mitred-live's.
- `stream` — internal QUIC-ready framing: length-prefixed canonical
  JSON, hello/resume handshake, heartbeat with head seq, typed
  refusal frames. Codec proven; QUIC on the wire is a recorded
  closure (sandbox UDP send is `EPERM`).
- `graphql_ws` — graphql-ws (`graphql-transport-ws`) validated
  message shapes + fail-closed session state machine. No ack and
  no `next` before caller authorisation.
- `sse` — `text/event-stream` encoder/decoder with
  `Last-Event-ID` resume over the same log.

Design, source-verification table, auth boundaries and the
proven-vs-wiring split: `docs/transport.md`.

```sh
cargo test   --manifest-path crates/mitred-transport/Cargo.toml
cargo clippy --manifest-path crates/mitred-transport/Cargo.toml --all-targets
```
