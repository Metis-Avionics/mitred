# fixtures/test-server/ — throwaway target server

A minimal server that scanner gates and red-team scenarios run
against. It exists so mitred never needs a real system to test
against during development.

Nothing here yet — the working fixture lives in the PoC and migrates
in when its worker reports done:

- PoC: `~/workspace/metis/security-gates/test-server/` — a small
  Rust Axum server (test data only, dedicated test tenant).
- Migrates to: `fixtures/test-server/` (same code, same purpose).

Rules: test data only, never production data; the server runs on
a `test_only` target listed in `mitred.toml` `[scope]`; it is
started by the gate scripts, not by hand, so runs are reproducible.
