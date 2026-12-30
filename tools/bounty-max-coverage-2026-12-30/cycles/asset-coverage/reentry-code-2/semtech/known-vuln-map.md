# Semtech (HackerOne handle: semtech) — P1 Known-Vulnerability Map

Corpus pull: 2026-12-30. Programme is a **VDP (offers_bounties=false)**; disclosed-report count in local corpus: **0**. Standing rule P1: every candidate matched against this map; a match is a Gate D DUPLICATE kill with ID logged.

## Scope basis
Re-entry evidence (`cycles/widening/reentries.json`): the nine repos below are listed inside the instruction text of one DOWNLOADABLE_EXECUTABLES asset ("Any LoRa Software product"); no SOURCE_CODE asset exists. Local-code cycle only; hardware findings out of this lane's scope.

## Corpus-pull record
| Source | Query | Result |
|---|---|---|
| OSV API (api.osv.dev/v1/query) | C firmware repos have no OSV package ecosystem entry | n/a — no package records exist for these repos |
| GitHub Advisory API | `GET /repos/Lora-net/sx1302_hal/security-advisories` | **200, 0 advisories** (resolved, not rate-limited) |
| Web corpus (browser.search 2026-12-30) | "LoRa packet_forwarder lora_gateway CVE vulnerability Semtech SX1302" | **No CVE assigned to any of the nine repos.** Hits: protocol-design discussion (TTN forum), public crash issue Lora-net/sx1302_hal#115 (segfault on OpenWRT/USB setup — reliability, publicly disclosed), consultancy marketing |
| Repo changelogs in clones | sx1302_hal / lora_gateway CHANGELOG history | Historical fix recorded in upstream changelog text: "Fixed possible buffer overflow in lgw_receive()" (old version line, already fixed at HEAD) |
| Local disclosed corpus (coordinator record) | semtech | 0 disclosed reports |

## Map — known/fixed and genre entries
| ID / ref | Component | Class | Status at cloned HEADs |
|---|---|---|---|
| (no CVE) lgw_receive overflow fix | Lora-net/sx1302_hal libloragw | Buffer overflow (CWE-120) | Fixed in an old release per changelog; not present as a candidate at HEAD |
| GH issue Lora-net/sx1302_hal#115 | sx1302_hal packet forwarder | Crash/segfault (reliability) | Publicly disclosed issue — any crash candidate in this area is Gate D-adjacent (publicly known) and Gate C engineering unless a security boundary is shown |
| PROTOCOL.TXT (by design) | packet_forwarder / sx1302_hal UDP protocol | No authentication/encryption on the gateway↔server UDP protocol (CWE-306 by design) | Documented protocol property; the authenticated successor is LoRa Basics Station. Steering note, not a finding |
| Genre: downstream JSON (txpk) parsing | packet_forwarder lora_pkt_fwd.c thread_down | Untrusted network-server JSON → fixed buffers | Traced at HEAD: `b64_to_bin(str, strlen(str), txpkt.payload, sizeof txpkt.payload)` is size-bounded; config parsing uses strncpy+termination and snprintf throughout sx1302_hal |

## Clone HEADs (shallow, /tmp/rc2-clones)
usp `cdbe2c5b3572a7eda374828130b512898d3423ba` · usp_zephyr `d2195460d5e3ac6cd425dd1ef96558610efd52c6` · sx1302_hal `4b42025d1751e04632c0b04160e0d29dbbb222a5` · sx1302_spi_usb_bridge `d167e1c2d2c402259205bb3f2dce66f555139862` · LoRa_Basics_ModemE `ac9dadef834873f1641ce532568a30bc641254f7` · one_channel_hub `0d1023fe11a973421a945aeab7dee1ad7d63a241` · lora_gateway `a955619271b5d0a46d32e08150acfbc1eed183b7` · packet_forwarder `d0226eae6e7b6bbaec6117d0d2372bf17819c438` · gateway_2g4_hal `f14f5cf2e4caf3789bc32159fba5c10363166591`
