# Omarchy — P1 Known-Vulnerability Map (Gate D evidence)

Corpus pull: **2026-12-30**. Sources queried:
- **OSV API**: no package-ecosystem entry exists for Omarchy itself (shell/distro repo, no npm/PyPI/Maven package) — 0 records; OSV does not yet list CVE-2026-134935 per the NVD-side coverage below.
- **NVD / GitHub Advisory Database (via public coverage)**: 1 advisory (below).
- **Public disclosures / writeups**: 1 additional fixed LPE class (below).
- **Disclosed corpus** (`~/workspace/metis/finish/hackerone-disclosed-corpus-2026-12-30/`): dataset records 0 disclosed reports for this programme.

| ID | Component | Affected | Fixed | Class (CWE) |
|---|---|---|---|---|
| CVE-2026-134935 / GHSA-4p88-4hgh-4356 | `dell-xps-touchpad-haptics` package install hook — **in the `omacom/omarchy-pkgs` repo, NOT the in-scope `omacom/omarchy` repo** | < 1.0.0-4 | 1.0.0-4 (omarchy-pkgs PR 497) | Root install hook chowning paths under a user-controlled home; symlink redirect → LPE (CWE-59, CWE-732), CVSS 7.0 |
| (no CVE) Docker-group default LPE | Omarchy default install config added the primary user to the `docker` group (root-equivalent) | < 4.0.1 | 4.0.1; later releases closed further root paths (public writeup, 0xcc.io, updated Dec 2026) | Privilege-by-default-configuration (CWE-250 / CWE-269 class) |

Adjacent-variant steering applied: (a) privileged file operations (chown/chmod/symlink-following) on user-controlled paths in the in-scope repo's install/bin scripts — the CVE class, transplanted to the in-scope repo; (b) default group/sudo configuration granting root equivalence — the 4.0.1 class. Both checked at HEAD in gate record OMA-1; the pkgs-repo component itself is **out of scope** (asset is omacom/omarchy only).
