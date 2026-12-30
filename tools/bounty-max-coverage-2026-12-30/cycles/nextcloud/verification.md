# nextcloud — Batch 1 lane B deep verification, 2026-12-30

Prior state: candidates-code lane enumerated 1,522 files / 624 stored
pattern leads, promoted 0, and explicitly stopped at lead triage. This lane
deep-verified the severity-plausible leads in the cloned apps
(groupfolders, twofactor_totp, user_saml, suspicious_login; password_policy
clone empty).

**execution_blocked:** a runtime execution-risk check fired on the cloned
tree in this session. Per standing rules it was NOT worked around: no
execution, build, test, or git operation inside any clone; all verification
below is plain-text code-trace at the cloned HEAD. No live testing. No
Python pipeline machinery (jq/curl/OSV API only for data pulls).

## Funnel

624 stored leads → 106 PHP `lib/` leads after noise classes (CI secret
references, licence text, package-lock, built JS) → **8 candidates
deep-verified (NC-B1-1…8)** → killed at Verify 3 (NC-B1-1 fix present,
NC-B1-3 fixed form, NC-B1-7 sound) → Gate D DUPLICATE 3 (NC-B1-1, NC-B1-3,
NC-B1-4) → Gate C non-security kills 2 (NC-B1-5, NC-B1-6) → UNRESOLVED /
gated out 2 (NC-B1-2 combination not cloned, NC-B1-8 empty clone) →
**Survivors: 0. No draft created. Nothing submitted.**

## Per-candidate traces

- **NC-B1-1 groupfolders trash restore (CVE-2025-66545 class):**
  `TrashBackend::restoreItem()` at HEAD requires
  `userHasAccessToItem($item, PERMISSION_UPDATE)` AND folder-level
  `PERMISSION_UPDATE`; `removeItem()` requires `PERMISSION_DELETE` at both
  levels. The read-only-restore defect is fixed at HEAD. Verify kill +
  Gate D DUPLICATE (GHSA-2vrq-fhmf-c49m).
- **NC-B1-2 groupfolders delegation (CVE-2026-77169 adjacent):**
  `DelegationController` — every route carries `#[RequireGroupFolderAdmin]`;
  `getAllCircles()` uses a super-session only for full admins, a normal
  member session otherwise. No bypass traced in groupfolders alone. The
  advisory's vulnerable combination requires the Workspace app, which is
  not cloned. Gate D UNRESOLVED, gated out — not a kill, not a survivor.
- **NC-B1-3 user_saml RelayState open redirect:** disclosed H1 #2263044.
  At HEAD, `login()` validates `originalUrl` with
  `ITrustedDomainHelper::isTrustedUrl()`; `assertionConsumerService()`
  redirects to `$data['RelayState'] ?? $data['OriginalUrl']` where `$data`
  is the **encrypted `saml_data` cookie** set at login (keys:
  AuthNRequestID, OriginalUrl, Idp, flow — no RelayState key is ever
  written), i.e. the validated OriginalUrl, not attacker POST RelayState.
  Fixed form at HEAD. Verify kill + Gate D DUPLICATE #2263044.
- **NC-B1-4 twofactor_totp bruteforce/replay:** `Totp::validateSecret()`
  verifies with window 3 anchored at the stored `lastCounter` and persists
  the matched counter (replay of a used code fails); secrets are
  `ISecureRandom`-generated and `ICrypto`-encrypted at rest. Attempt
  throttling lives in Nextcloud Server core (not cloned). The residual
  "no app-level bruteforce protection" claim is disclosed H1 #1265709.
  Gate D DUPLICATE; Gate C not confirmed in app code.
- **NC-B1-5 suspicious_login model deserialisation:** `ModelStore::load()`
  `PersistentModel::load(new Filesystem($tmpFile))` reads a model file from
  the app's own appdata `models` folder / local cache, written only by
  `persist()` from server-side training. No attacker-controlled path to the
  file contents was traced. Gate C: engineering observation / by-design,
  not CONFIRMED_SECURITY.
- **NC-B1-6 user_saml TLS-off + shell_exec:** both hits are in
  `tests/integration/features/bootstrap/FeatureContext.php` only
  (`'verify' => false` for the local test client; `shell_exec` driving the
  local `occ` in Behat setup/teardown). No production-code occurrence.
  Gate C: engineering observation (test harness), not a security issue.
- **NC-B1-7 groupfolders ACL storage wrapper:** every operation in
  `ACLStorageWrapper` (read/write/fopen/file_get_contents/rename/copy/
  delete/share) is gated by `checkPermissions()` with the operation's
  permission; no-read ⇒ 0 permissions. Sound at trace level. Verify kill.
- **NC-B1-8 password_policy:** clone directory is empty (0 entries) —
  nothing to trace. Recorded `execution_blocked`/incomplete-clone,
  UNRESOLVED. Disclosed references #1745702 / #1169335 stand as the
  duplicate set for any future cycle.

## Where this lane stopped

Deep verification complete for every severity-plausible lead the
enumeration produced in the four non-empty clones. Stopped at: 0 survivors,
2 unresolved open debts (NC-B1-2 Workspace combination, NC-B1-8 empty
password_policy clone), and the pack-wide GitHub Advisory repo-scoped REST
source still rate-limited (named failing source in the map). A
cleared-environment re-clone of password_policy + the workspace app is the
follow-on, not a workaround in this session.
