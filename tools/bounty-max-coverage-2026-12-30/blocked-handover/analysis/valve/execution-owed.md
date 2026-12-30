# Execution owed — valve — Leo's January Kali run

All items below are owed ONLY because execution is blocked in this environment (blocked .git-only clones; no third-party code executed here). An EXECUTION-PENDING candidate is not killed and not a finding.
Repo + pin: ValveSoftware/source-sdk-2013 (clone on record; programme scope asset is the valvesoftware org, 21 in-scope assets) @ 93cc9fd08e7fcf31c91429bedf205f4d369eadea. Handover script: blocked-handover/scripts/valve.sh (fresh clone — never reuse/check out the blocked clone).

- V-E1 (settles V-C2): on Kali, fresh clone ValveSoftware/source-sdk-2013 @ 93cc9fd08e7fcf31c91429bedf205f4d369eadea (blocked-handover/scripts/valve.sh); build the SDK game/client targets, then fuzz the named sibling parser with crafted network/file inputs under ASan. Settling output: ASan crash trace reachable from an untrusted input path (confirmed) or a clean fuzz run + bounds-check trace (killed).
suppression_allowed=false
