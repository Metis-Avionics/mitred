# Execution owed — defectdojo — Leo's January Kali run

All items below are owed ONLY because execution is blocked in this environment (blocked .git-only clones; no third-party code executed here). An EXECUTION-PENDING candidate is not killed and not a finding.
Repo + pin: DefectDojo/django-DefectDojo @ 49676ee666f1a0053df6ef4d72f0f90dad8bf50a. Handover script: blocked-handover/scripts/defectdojo.sh (fresh clone — never reuse/check out the blocked clone).

- DD-E1 (settles DD-C2): on Kali, fresh clone DefectDojo/django-DefectDojo @ 49676ee666f1a0053df6ef4d72f0f90dad8bf50a (do NOT reuse the blocked clone); run the handover script blocked-handover/scripts/defectdojo.sh; then run DefectDojo locally (docker-compose / Django test settings) with two low-privilege test accounts and exercise the permission/API paths adjacent to CVE-2023-48171. Settling output: request/response pair showing a low-priv user reaching a forbidden permission action (candidate confirmed) or a clean 403 matrix across those paths (candidate killed at verification).
- DD-E2 (settles DD-C3): same clone/pin; feed crafted scanner-report fixtures (XXE, zip-slip, unsafe deserialisation payloads) through the importers in a local instance. Settling output: parser trace / filesystem or XXE callback evidence on loopback only, or clean rejection logs for every fixture.
suppression_allowed=false
