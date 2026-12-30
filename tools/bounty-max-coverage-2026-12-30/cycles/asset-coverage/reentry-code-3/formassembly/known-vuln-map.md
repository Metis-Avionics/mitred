# FormAssembly — P1 Known-Vulnerability Map (pull 2026-12-30)
Target: WP-FormAssembly WordPress plugin (formassembly-web-forms), current 3.0.3.
| Source | Query | Result |
|---|---|---|
| OSV (CVE-2023-49768 record) | formassembly-web-forms | stored XSS <=2.0.10, fixed 2.0.11, GHSA-m8jr-vj2v-4pc2 |
| CVE aggregates (Wordfence/Patchstack mirrors) | WP-FormAssembly | 3 CVEs total, all medium, all <=2.0.11 |
| Local disclosed corpus (silver) | formassembly | 6 hits |
Map: CVE-2023-49768 stored XSS <=2.0.10 (fix 2.0.11); CVE-2024-13501 stored XSS via shortcode <=2.0.11 (fix 3.0.0); CVE-2022-45852 auth. arbitrary file read <=2.0.5 (fix 2.0.6).
Steering: the 3.0.x rewrite is a single-file plugin; enumeration checked the shortcode attribute output paths (CVE-2024-13501 class) and the tfa_next redirect/SSRF surface in 3.0.3.
