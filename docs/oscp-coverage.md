# OSCP (PEN-200) coverage — mitred mapped against the full process

Directed by Leo 2026-12-19: does mitred encode the entire OSCP
process in one place? Answer, printed as a number with named holes:
**42 technique families mapped — 21 covered, 12 closures, 9 deliberate
refusals.** The matrix is data, not prose: `mitred-oscp::coverage`
validates fail-closed (every row carries evidence, a proof path, or a
guardrail rationale) and counts are computed, never hand-typed.

Syllabus structure per OffSec's public PEN-200 page
(https://www.offsec.com/courses/pen-200/): enumeration and information
gathering incl. vulnerability scanning; perimeter/web and client-side
attacks (XSS, command injection, directory traversal, file upload, SQL
injection), password attacks, AV evasion; Windows/Linux privilege
escalation and lateral movement incl. pivoting/tunneling; Active
Directory enumeration, attacking AD authentication, lateral movement in
AD; enumerating/attacking AWS; report writing. Module detail
cross-checked against public syllabus summaries; families mapped, not
exam content.

## Guardrails, as refined by Leo (2026-12-19)

Proof, not harm — and persistence/lateral movement are exactly the
points to prove as a white-hat service: demonstrate the routes can be
exploited, disclose correctly and responsibly, show protection against
them. Authorised scope only (own repos/fixtures, bounty scope),
non-destructive minimal-evidence proof of route, no real backdoor left
behind, cleanup recorded, coordinated disclosure. Refusals remain only
for harm: destructive payloads, data exfiltration beyond minimal proof,
unauthorised targets, leaving real access behind.

## Gaps filled by this work (`crates/mitred-oscp`, std-only)

Adopt-vs-build: no adoptable licence-clean library covers proof-shaped
credential/service/identity/pivot/persistence/detection-gap lanes;
Hydra/Metasploit-class tooling is exploitation-shaped. Built clean-room,
loopback-only, bounded, deterministic. Unhappy-path discipline: negative
tests per refusal, proptests (path arithmetic, hostile-banner fuzz),
soak/loom not applicable to single-threaded pure lanes — recorded, not
claimed.

- **Credential proof** (`credential`): weak/default credential proof on
  own fixture, lockout-aware planner (per-username attempts strictly
  below declared threshold, unknown threshold refused), hard attempt
  ceiling, stops at first success/lockout, password never in evidence.
- **Service probes** (`service`): banner capture (bounded 512B) +
  protocol identification (SSH/HTTP/FTP/SMTP/Redis/Postgres/MySQL),
  ATT&CK T1046, hostile bytes yield Unknown, never panic.
- **Identity-graph paths** (`identity`): BloodHound-class analysis in
  hypergraph terms — group membership as hyperedge, Dijkstra cheapest
  path to privilege, hop costs printed, unreachable refused.
- **Pivoting-as-proof** (`pivot`): reachability across segments
  demonstrated, `traversed: false` by construction, segmentation
  holding named as evidence.
- **Persistence proof-of-route** (`persistence`): writable cron/systemd/
  startup/task/service routes proven with canary plan, cleanup named per
  artefact, `backdoor_left: false`, D3FEND defence per route.
- **Detection-gap analysis** (`detection`): evasion inverted — what
  evidenced controls would/wouldn't see, D3FEND-mapped, gap score
  calculable, unknown control/technique refused.

## Deliberate refusals (9) — harm only

SQLi extraction/takeover; client-side payload delivery to people;
password spraying at scale; credential theft/dumping; reverse/bind
shell session holding; Metasploit-style exploitation framework;
real backdoor/implant left behind; post-exploitation data collection/
exfiltration; AV/EDR evasion tooling (detection-gap analysis instead).
Each row in the matrix carries its rationale.

## Closures (12) — named, with proof paths

Host/port/service discovery (building in hypergraph/CTF lane);
DNS/SMB/SNMP enumeration; file-upload and command-injection canary
proofs; offline hash-strength assessment; buffer-overflow fuzzing lane;
Linux/Windows privesc surface enumeration; live AD enumeration;
Kerberoast/AS-REP proof-of-route; pass-the-hash/ticket proof-of-route;
AWS own-account enumeration. Each closure's proof path is in the matrix
row; none is silently absent.

## Coordination

Built in isolated worktree `mitred-oscp` on branch
`oscp/coverage-2026-12-19` from reconciled tip `7f06d00`, alongside the
hypergraph/CTF and unhappy-path lanes without touching their trees.
Local only; nothing pushed/merged/published.
