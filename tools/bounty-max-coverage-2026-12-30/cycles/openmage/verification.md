# openmage — Batch 1 lane D deep verification, 2026-12-30
Prior state: 14,606 files / 570 stored leads (magento-lts clone). Note from inventory: openmage code assets are bounty-eligible=false (VDP-side) — paid survivors are structurally 0 here regardless of findings; the cycle is run for coverage/verification value.
Method note: same execution-risk constraint — code-trace + plain file viewing only; nothing executed/git-processed in the clone.

## P1 refresh
Prior OSV pull reused: 26 advisories for magento-lts, including the two steering entries for the deserialisation class — **GHSA-fg79-cr9c-7369** (Phar deserialisation → RCE, fixed 20.17.0) and **GHSA-jrgf-vfw2-hj26** (RCE via PHP object injection via SOAP requests, fixed 19.4.8 / 20.0.4) — plus upload/RCE neighbours (GHSA-3j5q-7q7h-2hhv, GHSA-h632-p764-pjqm, GHSA-5vpv-xmcj-9q85). Disclosed corpus gold: openmage 5 rows. GitHub Advisory repo API UNRESOLVED (rate limit).

## Deep-verified top leads
1. **deserialisation / PHP object injection (207 raw class count; 60 stored) — HARDENED AT HEAD, Verify kill + Gate D duplicate-class.** Trace of every stored lead: (a) every direct `unserialize(...)` call in shipped code carries `['allowed_classes' => false]` (Bundle/Catalog/Admin/Api ACL assert paths — the ACL `assert_data` calls included); (b) every call routed through the `core/unserializeArray` helper resolves to `Mage_Core_Helper_UnserializeArray::unserialize()`, plain-read at HEAD: `@unserialize($str, ['allowed_classes' => false])` with a false-result exception — including the one ambiguous lead, `Mage_Adminhtml_Model_System_Config_Backend_Serialized::_afterLoad()` (plain-read: routes through `core/unserializeArray`); (c) the repo's own `.vendor-patches/OM-918*.patch` files show this hardening being applied as a deliberate patch series. Object injection via unserialize is therefore closed at HEAD, and the historical class is exactly the GHSA-fg79/GHSA-jrgf advisory space. No stored lead presents an unguarded unserialize of user input.
2. **tls-verification-off (20 stored) — VERIFY KILL / Gate C by-design.** Leads are `CURLOPT_SSL_VERIFYPEER => true` (verification ON — pattern inversion) or the shipping carriers' operator config flag `getConfigFlag('verify_peer')` (DHL/UPS) — a merchant-side configuration choice, defaulting to the config value, not a code-disabled check.
3. **sql-construction (526 raw; stored sample) — VERIFY KILL at sampled level.** Stored sample is phpstan baseline noise plus Zend_Db adapter `query($query)` calls on Select-built queries (Bundle indexer) — the framework's parameterised query-builder pattern; no string-concatenated SQL from input in the sample. Sampled, not exhaustive.
4. **shell-exec (8 stored) — VERIFY KILL.** `cron.php` probing `which expr/ps/sed` via shell_exec for environment detection; no input reaches it.

## Funnel (this lane)
Stored leads 570 → deep-traced: deserialisation (all 60 stored), tls (all 20 stored), shell-exec (all 8 stored), sql (stored sample) → candidates promoted 3 (OM-B1-1..3) → Verify kills 3 → Gate D kills 1 class (OM-B1-1, duplicate-class vs GHSA-fg79/GHSA-jrgf advisory space) → Gate C kills 1 (OM-B1-2, operator-config) → **survivors 0**.
Crossfyre (P2): not run (no loopback surface established; PHP app not served). P4/P5: no survivors; dry run not performed (debt).

## Exactly where the lane stopped
Stopped after the four traced classes. xss-output-encoding (2,857 raw — template echo idiom), authz-check (435 raw), ssrf (204 raw), fs-path (133 raw) and crypto classes were NOT deep-verified; OpenMage's advisory history is XSS/upload-heavy (see the 26-ID map), so the xss and upload-adjacent classes are the honest next tranche, not a cleared surface. Open debt recorded.
