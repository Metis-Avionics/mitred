# Tor Project — P1 Known-Vulnerability Map (pull 2026-12-30)
Target: Tor Browser source, gitlab.torproject.org/tpo/applications/tor-browser (sole asset, OTHER, bounty-eligible).
| Source | Query | Result |
|---|---|---|
| Local disclosed corpus (silver) | torproject | **53 hits — highest of any re-entry; duplicate-rich** |
| Clone HEAD | gitlab tpo/applications/tor-browser | 45fd9a0bce34972aaf5d3e7b11462bedcf76e7d6 (blobless, no checkout) |
Map note: Tor Browser is a Firefox ESR fork; the overwhelming majority of its known-vuln corpus is upstream Mozilla Firefox CVEs (MFSA advisories per ESR cycle), which are Gate D duplicates by construction and out of scope as Tor-specific findings. Tor-specific surface = the tor-browser overlay (TorButton/Tor Launcher successor code, branding, build config, NoScript integration). A per-CVE MFSA enumeration was not reproduced here; it is the upstream corpus and any candidate must be checked against the MFSA for its ESR base.
