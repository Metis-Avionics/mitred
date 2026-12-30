# Gate records — discourse — 2026-12-30

## D-C1 — Candidate identical to #3738834 (convert_heif! /tmp read) or #3689633 (tag-synonym IDOR)
Gate D: KILLED — DUPLICATE for those exact instances (report IDs above). Settled on map evidence.
suppression_allowed=false

## D-C2 — Adjacent variant: image/upload processing confusion or path read in a sibling upload path (the convert_heif! regression proves this subsystem regresses)
Gate D: #3738834/#213558/#228377 kill their named paths only. Gate C: NOT REACHED. Outcome: EXECUTION-PENDING. Source readable via contents API (lib/ listing incl. backup_restore, cooked_post_processor confirmed); deep trace of the upload pipeline is owed, not claimed.
suppression_allowed=false

## D-C3 — Adjacent variant: per-object authz (IDOR) via sibling ID/synonym/alias paths, following #3689633
Gate D: no anchor for unnamed paths. Gate C: NOT REACHED — minimum-privilege reachability must be shown by execution. Outcome: EXECUTION-PENDING.
suppression_allowed=false

The disclosed corpus is a lower bound: programmes disclose selectively, so absence of a match is not proof of non-duplication.
Funnel for discourse: see group2-ledger.jsonl and the completion report. Nothing submitted — human gate held.
