# Execution owed — nodejs — Leo's January Kali run

All items below are owed ONLY because execution is blocked in this environment (blocked .git-only clones; no third-party code executed here). An EXECUTION-PENDING candidate is not killed and not a finding.
Repo + pin: nodejs/node @ f7dbea40715e2f1ef30827af360d32c48adc0031. Handover script: blocked-handover/scripts/nodejs.sh (fresh clone — never reuse/check out the blocked clone).

- N-E1 (settles N-C2): on Kali, fresh clone nodejs/node @ f7dbea40715e2f1ef30827af360d32c48adc0031 (blocked-handover/scripts/nodejs.sh); build node, run the permission-model test suite plus new fixtures for unnamed fs paths under --allow-fs-read/--allow-fs-write. Settling output: a fixture reading/writing outside the granted tree (confirmed) or uniform denial across fixtures (killed).
- N-E2 (settles N-C3): same build; local loopback TLS servers with mismatched/fullwidth/NUL-variant hostnames and session-resumption across secureContexts. Settling output: a connection accepted against the wrong identity (confirmed) or verification-failure logs for every variant (killed). Loopback only.
suppression_allowed=false
