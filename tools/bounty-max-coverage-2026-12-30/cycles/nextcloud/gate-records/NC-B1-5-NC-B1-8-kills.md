# NC-B1-5 — suspicious_login ModelStore deserialisation — Gate C kill
PersistentModel::load on appdata models folder written only by server-side training persist(). Gate 3 (minimum privilege): no lower-privilege/attacker path to model file contents traced. Classification: engineering observation / by-design. Not CONFIRMED_SECURITY.
# NC-B1-6 — user_saml TLS verify-off + shell_exec — Gate C kill
Both in tests/integration FeatureContext.php only (local Behat harness). No production occurrence. Classification: engineering observation (test code).
# NC-B1-7 — groupfolders ACLStorageWrapper — Verify kill
Every storage operation gated by checkPermissions() with the operation-specific permission; no-read yields 0. Sound at trace level; no candidate.
# NC-B1-8 — password_policy — UNRESOLVED / execution_blocked
Clone directory empty (0 entries); runtime execution-risk check on clones recorded, not worked around. Nothing traced. Duplicate reference set: disclosed #1745702, #1169335. Not submittable, open debt.
suppression_allowed=false (all records)
