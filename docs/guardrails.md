# Guardrails — the safety design of mitred

> Status (2026-12-19, fail-open sweep): **scope gate enforced in the
> CLI runners.** `mitred scan` and `mitred campaign` call
> `mitred_scope::validate_run` before touching a target (campaign
> active probes require a `test_only` allowlisted target), `mitred
> prove` is a typed Scaffold refusal until it takes real
> finding/target/checklist inputs, and native/OSCP/verify runners are
> loopback-typed at the type level. Remaining closures are recorded
> in `docs/FAILOPEN-SWEEP-2026-12-19.md`.

Mitred is whitehat tooling for proving vulnerabilities and reporting
them for bounty and remediation. The guardrails below are what make
that whitehat rather than blackhat — and what would make open sourcing
mitred defensible later. The safety line is **proof, not harm**.

## 1. Scope + authorization, fail-closed

No scan, probe, red-team scenario, or PoC runs without an explicit
scope + authorization record in `mitred.toml` (`[scope]`):

- **Owner** — who authorized the run.
- **Basis** — one of:
  - `own repo` — systems you own; or
  - `bounty program` — a bug-bounty program's published scope and rules
    of engagement, recorded in `[scope.program]`: program name,
    platform, in-scope URLs/domains, allowed testing types, and the
    out-of-scope list.
  - `written permission` — ref + date (for engagements outside a
    program).
- **Expiry** — `scope.expires`; runs on or after that date are refused.
- **Targets** — the allowlist. Only listed targets may be touched,
  including localhost services.

Refusal conditions (all fail-closed, non-zero exit, message naming the
rule): no scope record; target not in the allowlist; target on the
program's out-of-scope list; testing type not in the program's allowed
list; scope expired; target looks like production and the operation is
a red-team scenario or PoC without an explicit test-only flag.
Production is never a default.

Enforcement point: `mitred_scope::validate_run`, called by the CLI
runners (`scan`, `campaign`) before doing anything; loopback-typed
runners (native, OSCP, verify) additionally refuse non-loopback
targets by construction. The allowlist is the enforcement point, not
a suggestion. Basis must be one of the three forms above; a bounty
basis requires a real `[scope.program]` (name, platform, scope URLs,
allowed types — an empty allowed-types list allows nothing), and
unknown config fields are refused so a typo cannot drop a
restriction.

## 2. Proof, not harm

Proof is the product. Mitred must be able to develop and demonstrate
proof-of-concept exploitation for severe findings — RCE, credential
theft, command-and-control demonstration, zero-days — because a report
that only asserts a vulnerability is worthless, and a report that
proves it gets fixed and gets paid.

The safety line is harm, not proof. Every PoC must satisfy all of
these hard rules, checked against a per-PoC checklist before it runs:

| Rule | Meaning |
|---|---|
| Non-destructive | No data destruction, no service degradation, no state change the target cannot absorb. Prefer read-only proof. |
| Minimal evidence | Only the minimum needed to prove impact: a single record, never a dump; a redacted credential, never a vault; a canary file. |
| No persistent backdoors | Nothing left running, no accounts created and kept, no implants. |
| No lateral movement beyond the proof | Move only as far as the finding requires to demonstrate impact — then stop. |
| Time-boxed sessions | Every PoC has a start and an end; sessions are closed, not left open. |
| Cleanup | Every artefact created by the PoC is removed afterwards, and the cleanup is recorded. A PoC with no cleanup record is incomplete. |

### Per-PoC checklist (required before any PoC runs)

- [ ] Target in scope allowlist; testing type allowed by the program
- [ ] Finding and impact statement written down first
- [ ] PoC plan states the minimal evidence it will collect
- [ ] Non-destructive method chosen (read-only preferred)
- [ ] Time box set (start / end)
- [ ] Cleanup plan written (what artefacts, how removed)
- [ ] After the run: evidence recorded, artefacts removed, cleanup recorded

## 3. Disclosure + delivery

- Reports go to the right recipient only (vendor security contact or
  the bounty program), via the configured channel.
- Coordinated disclosure: default 90-day embargo, follow-ups at 30 and
  60 days (see `mitred.toml` `[disclosure]`). Public disclosure only
  after the embargo, only for fixed findings, and only within the
  program's rules.
- Status is tracked: draft → sent → triaged → fixed → paid. Payout
  tracking is a nice-to-have field, not a promise.
- Credentials for submission channels (platform API tokens, SMTP
  passwords) are environment variables, never in the repo or the
  config file, and never logged.

## 4. Evidence hygiene

Reports contain findings with evidence excerpts and secrets redacted —
tokens, passwords, keys, PII never in reports or logs — except the
minimal PoC evidence needed to prove impact, handled under the
proof-not-harm rules (a single record, a redacted credential, a canary
file). The redactor in `mitred.report` runs before anything is written
to `reports/`.

## 5. What is scaffold vs enforced

| Guardrail | Scaffolded now | Enforced |
|---|---|---|
| `[scope]` config schema | yes (`mitred.toml`) | yes — unknown fields, basis, target shape, schema version refused at load |
| `mitred-scope` crate | yes | yes — `validate_run`/`check_scope_record` |
| Per-PoC checklist | yes (this doc) | partial — `mitred prove` refuses typed until real inputs exist; no fabricated all-true checklist |
| `[disclosure]` config schema | yes (`mitred.toml`) | schema only |
| `mitred-proof` runner | typed Scaffold | refuses, never returns success |
| Evidence redaction | in `mitred-report` | yes |
| Scope gate in runners | yes | yes — CLI `scan`/`campaign`; loopback-typed native/OSCP/verify |
