# 3CX — verification (2026-12-30)
Scope: re-entry evidence names ONLY the WordPress plugin as public code (OTHER asset, eligible_for_bounty=true). 3CX Phone System/SBC are binaries, out of this lane's code scope.
Code-traced verification of 10.0.19 (37 files): sole wp_ajax registration is `wp_ajax_check_update` in includes/class-wplc-plugin.php:163 — authenticated-only, no `wp_ajax_nopriv_` anywhere (scanner class php_unauth_ajax = 0 hits). Nonce checks present in 2 files, capability checks in 3. The historical CVE-2019-12498 unprotected-function class does not recur in the enumerated surface.
Candidates promoted: 0. Survivors: 0. Outcome: cycled (enumeration + P1 + code-traced verify complete), no candidate.
