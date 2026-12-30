# Execution owed — discourse — Leo's January Kali run

All items below are owed ONLY because execution is blocked in this environment (blocked .git-only clones; no third-party code executed here). An EXECUTION-PENDING candidate is not killed and not a finding.
Repo + pin: discourse/discourse @ ccc95e30402a68c62a5116201c82c96de003789b. Handover script: blocked-handover/scripts/discourse.sh (fresh clone — never reuse/check out the blocked clone).

- D-E1 (settles D-C2/D-C3): on Kali, fresh clone discourse/discourse @ ccc95e30402a68c62a5116201c82c96de003789b (blocked-handover/scripts/discourse.sh); run Discourse locally (discourse_dev / Docker), create low-privilege accounts, exercise sibling upload-conversion paths with crafted image fixtures and sibling ID/synonym endpoints. Settling output: low-priv read of a file outside the upload tree or mutation of a restricted tag (confirmed) or clean denial/rejection matrix (killed). Local instance only.
suppression_allowed=false
