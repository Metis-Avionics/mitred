# 3CX — P1 Known-Vulnerability Map (pull 2026-12-30)
Target: 3CX Live Chat WordPress plugin (wp-live-chat-support), current release 10.0.19 (wordpress.org zip, readme Stable tag 10.0.19).
| Source | Query | Result |
|---|---|---|
| WPVulnerability via bzOS/laskyr (NVD+WPScan+Wordfence+Patchstack aggregate) | wp-live-chat-support | 17 known entries, 1 critical; every fix <= 9.4.3; current 10.0.19: 0 unpatched |
| Local disclosed corpus (silver) | "3cx" | 0 hits (reentries.json local count: 0) |
| OSV | WordPress plugin ecosystem not covered by OSV query used | recorded as source gap, WPVulnerability aggregate used instead |
Map (all fixed before the enumerated version 10.0.19):
CVE-2019-12498 missing authz on REST calls <8.0.33 (9.8); CVE-2018-12426 unauth RCE file upload Pro <8.0.07; CVE-2019-11185 arbitrary file upload <=8.0.26; LFI <=9.4.2 fixed 9.4.3; CVE-2019-14950 stored XSS <8.0.27; CVE-2019-9913/CVE-2018-18460/CVE-2018-11105/CVE-2017-18507/CVE-2017-18508/CVE-2016-10879/CVE-2014-10386 XSS class <8.0.18 and older.
Steering: enumeration checked for a recurrence of the CVE-2019-12498 class (unprotected ajax/REST entry points) in 10.0.19 — the only wp_ajax registration is wp_ajax_check_update (authenticated, no nopriv variant). No candidate matched any map ID.
