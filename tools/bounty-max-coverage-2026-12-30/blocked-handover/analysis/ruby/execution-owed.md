# Execution owed — ruby — Leo's January Kali run

All items below are owed ONLY because execution is blocked in this environment (blocked .git-only clones; no third-party code executed here). An EXECUTION-PENDING candidate is not killed and not a finding.
Repo + pin: ruby/ruby @ 01b99842a907236d81c09fb829d9cb8da91cd8cc. Handover script: blocked-handover/scripts/ruby.sh (fresh clone — never reuse/check out the blocked clone).

- R-E1 (settles R-C2/R-C3): on Kali, fresh clone ruby/ruby @ 01b99842a907236d81c09fb829d9cb8da91cd8cc, branch master per blocked-handover/scripts/ruby.sh (autogen + configure steps are in that script); build ruby, then run timed parser fixtures (candidate parser inputs, 10x size scaling) and deserialisation fixtures against the built interpreter. Settling output: timing curve showing super-linear blow-up on attacker-controlled input via a named reachable entry point, or linear timing + safe-load rejection logs (kills the lead).
suppression_allowed=false
