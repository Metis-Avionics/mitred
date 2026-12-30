# Semtech — verification

Scope: re-entry evidence names nine Lora-net repos inside one DOWNLOADABLE_EXECUTABLES asset ("Any LoRa Software product"); VDP (offers_bounties=false); local-code cycle only, hardware out of lane scope. All nine repos cloned shallow (HEADs in enumerate.json) and pattern-scanned; packet-forwarder downlink/config paths code-traced in sx1302_hal and packet_forwarder.

Verification mode: **code-traced only**. No firmware was built or executed (no cross toolchain/hardware in sandbox; nothing was blocked by an execution-risk check — execution was not attempted because the targets are embedded gateway firmware with no local harness surface). Candidates S1–S3 all died at Verify/Gate C on code/document tracing (gate-records/S1-S3-kills.md). Gate D: OSV n/a for these repos; GitHub Advisory API resolved (0 advisories for sx1302_hal); web corpus found no CVE for any of the nine repos.

Crossfyre (P2): not run — no locally serveable loopback HTTP surface; recorded not-run with engines named in enumerate.json.
P4/P5: no survivors; dry run not performed in this lane (recorded as lane debt in LANE.md).

**Result: cycled (local code). 3 candidates, 0 survivors. Nothing submitted — human gate with Leo.**
