# Execution owed — concretecms — Leo's January Kali run

All items below are owed ONLY because execution is blocked in this environment (blocked .git-only clones; no third-party code executed here). An EXECUTION-PENDING candidate is not killed and not a finding.
Repo + pin: concretecms/concretecms (scope asset URL names the legacy concrete5/concrete5, which is this repo's former name) @ 27150636784869995251b763c2371679a57891cb. Handover script: blocked-handover/scripts/concretecms.sh (fresh clone — never reuse/check out the blocked clone).

- CC-E1 (settles CC-C2/CC-C3): on Kali, fresh clone concretecms/concretecms @ 27150636784869995251b763c2371679a57891cb (blocked-handover/scripts/concretecms.sh); install Concrete locally (PHP + MySQL/MariaDB in containers), create a low-privilege editor account, and exercise unnamed controllers/blocks for unserialize, SSRF-validator and CSRF/IDOR fixtures. Settling output: low-priv session achieving the forbidden action / server-side fetch to a loopback target (confirmed) or a clean denial matrix (killed). Local instance only.
suppression_allowed=false
