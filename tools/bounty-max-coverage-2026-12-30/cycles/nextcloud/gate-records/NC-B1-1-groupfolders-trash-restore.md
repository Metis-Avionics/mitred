# NC-B1-1 — groupfolders trash restore by read-only user
Candidate: TrashBackend restore/remove permission parity. Possibility space: enumerate.json groupfolders authz-check leads (70).
Gate D: DUPLICATE — CVE-2025-66545 / GHSA-2vrq-fhmf-c49m (fixed 20.1.2 et al.). Sources: OSV vuln record, Nextcloud security-advisories via GHSA, local disclosed corpus (616 Nextcloud records). Nearest prior: the CVE itself.
Gate C: not reached as a live class — fix present at HEAD (restoreItem requires PERMISSION_UPDATE at ACL + folder level; removeItem PERMISSION_DELETE at both). Classification: version-specific behaviour (pre-fix versions only).
suppression_allowed=false
