# Semtech — gate records (all code-traced at the clone HEADs in enumerate.json)

## S1 — Unauthenticated UDP packet-forwarder protocol — Gate C kill (by-design protocol property)
The Semtech UDP packet-forwarder protocol (packet_forwarder/PROTOCOL.TXT, mirrored in sx1302_hal) carries no authentication or encryption between gateway and network server: any host that can reach the gateway's UDP ports can inject downlink (txpk) datagrams or spoof uplinks. This is a **documented property of the reference protocol**, not a code defect: the protocol spec itself defines the datagram format with no auth field, and Semtech's authenticated successor (LoRa Basics Station, CUPS/LNS over TLS) exists precisely as the hardened replacement. Minimum-privilege/boundary analysis: the forwarder is designed to run on a trusted gateway↔server link. Gate C classification: **known by-design protocol property / engineering observation — not a submittable security issue** against this code. Also Gate D-adjacent: the property is exhaustively publicly documented (TTN forum corpus). Killed. (Programme is a VDP in any case.)

## S2 — `sprintf`/`strcat` in legacy util_* tools — KILLED at Verify
Hits in lora_gateway `util_spectral_scan` (`sprintf(log_file_name, "%s", arg_s)`, `strcat(log_file_name, ".csv")`), `util_tx_continuous`, `util_pkt_logger`, and gateway_2g4_hal/one_channel_hub `util_net_downlink`: these are **operator-run local CLI test/diagnostic utilities**; the overflowable inputs are the operator's own argv and local config files — same trust domain, no lower-privilege or remote party reaches them (minimum-privilege proof fails). Vendored parson.c sprintf uses are into parson's own bounded serialisation buffers (upstream library code). sx1302_hal mainline code uses snprintf/strncpy-with-termination consistently. Kill reason: pattern false positives in same-trust-domain tooling; no boundary crossed.

## S3 — sx1302_hal packet-forwarder segfault (public issue #115) — Gate C kill (engineering/reliability)
Public GitHub issue Lora-net/sx1302_hal#115 reports a segfault in `thread_up()` on a specific OpenWRT/USB setup. Reliability defect, publicly disclosed (Gate D would kill any re-report of the same crash), and no security boundary or attacker-controlled trigger is established in the report. Gate C: **engineering observation**. Killed.

## Also traced clean (no candidate raised)
- sx1302_hal `thread_down` txpk handling: base64 payload decoded with `b64_to_bin(str, strlen(str), txpkt.payload, sizeof txpkt.payload)` — bounded by destination size; JSON config arrays checked against `LGW_MULTI_NB` caps.
- Historical lgw_receive buffer overflow: fixed in an old release per changelog (known-vuln map) — class checked, not present at HEAD.
