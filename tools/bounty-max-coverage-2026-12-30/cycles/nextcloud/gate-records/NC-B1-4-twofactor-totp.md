# NC-B1-4 — twofactor_totp bruteforce / replay
Candidate: Totp::validateSecret window/replay and attempt limiting.
Gate D: DUPLICATE (class) — HackerOne disclosed #1265709 "Lack of bruteforce protection for TOTP 2FA" (local disclosed corpus).
Gate C: NOT CONFIRMED_SECURITY in app code — verify is lastCounter-anchored (replay fails), secrets ISecureRandom + ICrypto-encrypted; attempt throttling is Server core, not cloned. Classification: engineering observation at app level.
suppression_allowed=false
