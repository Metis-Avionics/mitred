# Known-vulnerability map — Backstage (@backstage/*) — Spotify cycle 2026-12-30

Standing prerequisite (Leo, 2026-12-30, Directus playbook): pull the known-CVE/advisory corpus FIRST; a candidate matching a known CVE/GHSA is a Gate D DUPLICATE; the map steers enumeration to adjacent unpatched variants / inter-advisory gaps.

## Corpus-pull record

- Date: 2026-12-30
- Sources queried: OSV API (api.osv.dev/v1/query, npm ecosystem) — 32 core packages queried, 71 advisories returned; GitHub Security Advisories page for backstage/backstage (crawled 2026-12-30, first page 10 advisories, all published 2026-11-27, e.g. GHSA-47r7-q689-8c58, GHSA-mqjf-2jm2-cfw3, GHSA-pwpw-w423-mv45, GHSA-fp7g-2pw8-726f, GHSA-rwg7-fgfv-w6qr — several Nov-27 advisories are NOT yet in the OSV sample below, so OSV count is a floor, not a total); HackerOne disclosed (dataset: disclosed_reports=0 for spotify in candidates.json — no disclosed H1 corpus available); Backstage CHANGELOG/security notes via advisory fixed-version fields.
- Count per source: OSV 71 (32 packages); GitHub advisories page 10 visible (paginated, total >10); cve.now package pages corroborated catalog-backend 10, backend-defaults 11, kubernetes-backend 4 advisories.
- Steering used: URL-reader text-collision / encoded-traversal cluster (GHSA-vwg4, GHSA-rwg7, GHSA-47r7, GHSA-fp7g), catalog placeholder-resolution cluster, TechDocs mkdocs sanitizer cluster, scaffolder symlink/authz cluster — enumeration targeted sibling readers/plugins for the same patterns; all matches at HEAD were already-fixed instances (see gate records).

## Advisories (OSV sample, 71 entries)

| GHSA | CVE | Package | Introduced | Fixed | Summary |
|---|---|---|---|---|---|
| GHSA-29gx-h2m3-xw44 | CVE-2026-106462 | @backstage/plugin-scaffolder-backend | 0,0,0,0,0,0 | 4.1.0,0.9.13,0.11.10,0.2.25,0.3.10,0.2.25 | Backstage's scaffolder credential handling may allow unintended GitHub authentication fallback |
| GHSA-29gx-h2m3-xw44 | CVE-2026-106462 | @backstage/plugin-scaffolder-backend-module-github | 0,0,0,0,0,0 | 4.1.0,0.9.13,0.11.10,0.2.25,0.3.10,0.2.25 | Backstage's scaffolder credential handling may allow unintended GitHub authentication fallback |
| GHSA-29gx-h2m3-xw44 | CVE-2026-106462 | @backstage/plugin-scaffolder-backend-module-bitbucket-cloud | 0,0,0,0,0,0 | 4.1.0,0.9.13,0.11.10,0.2.25,0.3.10,0.2.25 | Backstage's scaffolder credential handling may allow unintended GitHub authentication fallback |
| GHSA-29gx-h2m3-xw44 | CVE-2026-106462 | @backstage/plugin-scaffolder-backend-module-bitbucket-server | 0,0,0,0,0,0 | 4.1.0,0.9.13,0.11.10,0.2.25,0.3.10,0.2.25 | Backstage's scaffolder credential handling may allow unintended GitHub authentication fallback |
| GHSA-29gx-h2m3-xw44 | CVE-2026-106462 | @backstage/plugin-scaffolder-backend-module-gitlab | 0,0,0,0,0,0 | 4.1.0,0.9.13,0.11.10,0.2.25,0.3.10,0.2.25 | Backstage's scaffolder credential handling may allow unintended GitHub authentication fallback |
| GHSA-29gx-h2m3-xw44 | CVE-2026-106462 | @backstage/plugin-scaffolder-backend-module-azure | 0,0,0,0,0,0 | 4.1.0,0.9.13,0.11.10,0.2.25,0.3.10,0.2.25 | Backstage's scaffolder credential handling may allow unintended GitHub authentication fallback |
| GHSA-2cmg-v53w-8xfp | CVE-2026-106560 | @backstage/plugin-scaffolder-backend-module-confluence-to-markdown | 0 | 0.3.25 | Backstage: Improper repository path validation in a Scaffolder backend module |
| GHSA-2fc9-xpp8-2g9h | CVE-2024-26150 | @backstage/backend-common | 0.21.0,0,0.20.0 | 0.21.1,0.19.10,0.20.2 | `@backstage/backend-common` vulnerable to path traversal through symlinks |
| GHSA-2g8g-63j4-9w3r |  | @backstage/plugin-scaffolder-backend | 0 | 0.15.14 | RCE vulnerability affecting v1beta3 templates in @backstage/plugin-scaffolder-backend |
| GHSA-38hq-7x33-php4 | CVE-2026-73563 | @backstage/plugin-auth-backend | 0 | 0.29.2 | @backstage/plugin-auth-backend: Unauthenticated OAuth account takeover via `redirect_uri` allowlist bypass |
| GHSA-39v3-f278-vj3g | CVE-2024-45816 | @backstage/plugin-techdocs-backend | 0 | 1.10.13 | @backstage/plugin-techdocs-backend storage bucket Directory Traversal vulnerability |
| GHSA-3x3f-jcp3-g22j | CVE-2024-45815 | @backstage/plugin-catalog-backend | 0 | 1.26.0 | @backstage/plugin-catalog-backend Prototype Pollution vulnerability |
| GHSA-3x3q-ghcp-whf7 | CVE-2025-55285 | @backstage/plugin-scaffolder-backend | 0 | 2.1.1 | Template Secret leakage in logs in Scaffolder when using `fetch:template` |
| GHSA-3xr5-8w6c-p5gw | CVE-2026-106495 | @backstage/backend-defaults | 0 | 0.17.8 | Backstage: Improper access control in backend action invocation |
| GHSA-4488-j8vj-vqqv | CVE-2026-106510 | @backstage/plugin-techdocs-node | 0 | 1.15.4 | Backstage: Remote code execution via crafted markdown_extensions in TechDocs mkdocs.yml |
| GHSA-472h-9c5j-prrr | CVE-2026-106456 | @backstage/plugin-proxy-backend | 0.5.0 | 0.6.18 | Backstage: Inconsistent credential enforcement for overlapping proxy routes |
| GHSA-4jqc-jvh2-pxg9 |  | @backstage/plugin-techdocs-node | 0,0 | 1.1.2,0.11.16 | Path traversal for local publishers in TechDocs backend |
| GHSA-4xvq-3m68-h444 | CVE-2026-106504 | @backstage/plugin-scaffolder-backend | 0 | 4.1.0 | Backstage has sensitive information exposure in scaffolder task logs |
| GHSA-5j94-f3mf-8685 | CVE-2024-46976 | @backstage/plugin-techdocs-backend | 0 | 1.10.13 | @backstage/plugin-techdocs-backend vulnerable to circumvention of cross site scripting protection |
| GHSA-6jr7-99pf-8vgf | CVE-2026-25153 | @backstage/plugin-techdocs-node | 1.14.0,0 | 1.14.1,1.13.11 | @backstage/plugin-techdocs-node vulnerable to arbitrary code execution via MkDocs hooks |
| GHSA-75qf-886x-5xf2 | CVE-2026-106559 | @backstage/plugin-scaffolder-backend-module-confluence-to-markdown | 0 | 0.3.25 | Backstage: Improper input validation in Confluence to Markdown scaffolder module |
| GHSA-7649-wm97-w3j3 | CVE-2026-106494 | @backstage/backend-defaults | 0 | 0.17.8 | Backstage: Improper input validation in cloud storage URL readers |
| GHSA-7hfw-grcm-cqm6 | CVE-2026-106461 | @backstage/plugin-scaffolder-backend | 0 | 4.1.0 | Backstage: Incorrect authorization in scaffolder task listing |
| GHSA-7hv8-3fr9-j2hv | CVE-2023-25571 | @backstage/plugin-catalog-backend | 0,0,0 | 0.12.4,1.2.0,1.7.2 | Cross site scripting Vulnerability in backstage Software Catalog |
| GHSA-7mfx-xg57-53c9 | CVE-2026-106490 | @backstage/plugin-techdocs-backend | 0 | 2.2.4 | Backstage: Improper input validation in TechDocs static content requests |
| GHSA-86rg-pf4c-5grg | CVE-2023-6944 | @backstage/backend-app-api | 0 | 0.5.9-next.1 | @backstage/backend-app-api leaks GitLab access tokens |
| GHSA-8qp7-fhr9-fw53 | CVE-2026-29184 | @backstage/plugin-scaffolder-backend | 0 | 3.1.4 | @backstage/plugin-scaffolder-backend Vulnerable to Potential Session Token Exfiltration via Log Redaction Bypass |
| GHSA-8w7q-29mw-gf5c | CVE-2026-106509 | @backstage/plugin-techdocs-node | 0 | 1.15.4 | Backstage: Improper validation of MkDocs theme configuration in TechDocs |
| GHSA-8wq8-6859-qx77 | CVE-2026-32237 | @backstage/plugin-scaffolder-backend | 3.1.0 | 3.1.5 | @backstage/plugin-scaffolder-backend: Possible exposure of defaultEnvironment secrets using dry-run endpoint |
| GHSA-928r-fm4v-mvrw | CVE-2026-29186 | @backstage/plugin-techdocs-node | 0 | 1.14.3 | TechDocs Mkdocs Configuration Key Enables Arbitrary Code Execution |
| GHSA-9325-vq29-gp3v | CVE-2026-106562 | @backstage/plugin-search-backend | 0,0 | 2.1.6,1.8.7 | Backstage has incorrect authorization in search engine permission filtering |
| GHSA-95p4-vv4g-jxxm | CVE-2026-106502 | @backstage/plugin-scaffolder-backend | 0 | 4.1.0 | Backstage may expose sensitive information in Scaffolder task failure events |
| GHSA-95v5-prp4-5gv5 | CVE-2026-29185 | @backstage/integration | 0 | 1.20.1 | Backstage vulnerable to potential reading of SCM URLs using built in token |
| GHSA-9ghw-48h5-v2w5 | CVE-2026-106491 | @backstage/plugin-proxy-backend | 0 | 0.6.17 | Backstage: Improper input validation in proxy-backend |
| GHSA-cm77-ch27-6w6v | CVE-2026-106508 | @backstage/plugin-techdocs-node | 0 | 1.15.4 | Backstage has potential file exposure through local TechDocs publisher |
| GHSA-cq7v-rfgc-5c7v | CVE-2026-106492 | @backstage/backend-defaults | 0 | 0.17.8 | Backstage: Improper preservation of access restrictions during service credential delegation |
| GHSA-f7v3-xhm6-w245 | CVE-2026-106557 | @backstage/plugin-techdocs-node | 0 | 1.15.4 | Backstage has improper input validation in TechDocs Markdown extension configuration |
| GHSA-f8j4-p5cr-p777 | CVE-2025-32791 | @backstage/plugin-permission-backend | 0 | 0.6.0 | Permission policy information leakage in Backstage permission system |
| GHSA-g2v8-7jhw-pp8p | CVE-2026-106501 | @backstage/plugin-scaffolder-backend | 0,3.4.0,4.0.0,4.0.4 | 3.3.1,3.4.1,4.0.3,4.1.0 | Backstage: Sensitive information exposure in Scaffolder |
| GHSA-g734-fhp4-7mfp | CVE-2026-106459 | @backstage/plugin-scaffolder-backend-module-sentry | 0.3.0 | 0.3.8 | Backstage: Improper input validation in Sentry scaffolder actions |
| GHSA-g8rx-f7m5-7794 | CVE-2026-106486 | @backstage/plugin-scaffolder-backend-module-bitbucket-cloud | 0,0 | 0.3.10,0.2.25 | Backstage has iImproper filesystem validation in Bitbucket pull-request scaffolder actions |
| GHSA-g8rx-f7m5-7794 | CVE-2026-106486 | @backstage/plugin-scaffolder-backend-module-bitbucket-server | 0,0 | 0.3.10,0.2.25 | Backstage has iImproper filesystem validation in Bitbucket pull-request scaffolder actions |
| GHSA-h53x-hjx6-25gr | CVE-2026-106487 | @backstage/plugin-kubernetes-backend | 0 | 0.21.10 | Backstage: Unsupported catalog cluster authentication mode in kubernetes backend |
| GHSA-hmp2-4m7g-22cv | CVE-2026-106503 | @backstage/plugin-scaffolder-backend | 0,3.4.0,4.0.0,4.0.4 | 3.3.1,3.4.1,4.0.3,4.1.0 | Backstage: Scaffolder action input authorization bypass |
| GHSA-mfvq-x7vr-rgqg | CVE-2026-106499 | @backstage/plugin-scaffolder-backend | 0 | 4.1.0 | Backstage: Secret-derived values may be exposed in scaffolder task logs |
| GHSA-mg3m-f475-28hv | CVE-2021-43783 | @backstage/plugin-scaffolder-backend | 0 | 0.15.14 | Path Traversal in @backstage/plugin-scaffolder-backend |
| GHSA-p75x-jh7p-ppcx | CVE-2026-106505 | @backstage/plugin-techdocs-node | 0 | 1.15.4 | Backstage: Bypass of MkDocs configuration sanitizer in TechDocs backend |
| GHSA-p795-mqf2-36mf | CVE-2026-106561 | @backstage/plugin-kubernetes-backend | 0 | 0.21.9 | Backstage has a sensitive information disclosure in Kubernetes resource queries |
| GHSA-pcmq-25r3-5w9v | CVE-2026-106496 | @backstage/plugin-catalog-backend | 0 | 3.9.1 | Backstage: Inconsistent enforcement of allowed location types during catalog processing |
| GHSA-pvv8-8fx9-h673 | CVE-2021-41151 | @backstage/plugin-scaffolder-backend | 0.9.4 | 0.15.9 | Path Traversal in @backstage/plugin-scaffolder-backend  |
| GHSA-q2x5-4xjx-c6p9 | CVE-2026-24048 | @backstage/backend-defaults | 0,0.13.0,0.14.0 | 0.12.2,0.13.2,0.14.1 | Backstage has a Possible SSRF when reading from allowed URL's in `backend.reading.allow` |
| GHSA-q38j-6vcm-2f5m | CVE-2026-106455 | @backstage/plugin-techdocs-node | 0.11.12,1.15.0 | 1.14.7,1.15.5 | Backstage: Improper validation of MkDocs plugin configuration in TechDocs |
| GHSA-qc4v-xq2m-65wc | CVE-2024-47762 | @backstage/plugin-app-backend | 0 | 0.3.75 | Unexpected visibility of environment variable configurations in @backstage/plugin-app-backend |
| GHSA-qgvj-qcf8-xq73 | CVE-2026-106498 | @backstage/plugin-catalog-backend | 0 | 3.9.1 | Backstage: Improper URL validation in catalog entity placeholder resolution |
| GHSA-qmc2-jpr5-7rg9 | CVE-2024-53983 | @backstage/plugin-scaffolder-node | 0,0.5.0,0.6.0 | 0.4.12,0.5.1,0.6.1 | Backstage Scaffolder plugin vulnerable to Server-Side Request Forgery |
| GHSA-qmw3-745m-w99g | CVE-2026-106558 | @backstage/plugin-techdocs-node | 0 | 1.15.4 | Backstage: Improper validation of TechDocs MkDocs configuration |
| GHSA-qp4c-xg64-7c6x | CVE-2026-32236 | @backstage/plugin-auth-backend | 0 | 0.27.1 | @backstage/plugin-auth-backend: SSRF in experimental CIMD metadata fetch |
| GHSA-r9ph-3637-55px | CVE-2026-106563 | @backstage/plugin-kubernetes-backend | 0 | 0.21.8 | Backstage: Improper entity validation in deprecated Kubernetes services endpoint |
| GHSA-rg9r-hr7g-5gc2 | CVE-2026-106489 | @backstage/plugin-techdocs-backend | 0 | 2.2.4 | Backstage: Improper authorization enforcement for TechDocs static content |
| GHSA-rq6q-wr2q-7pgp | CVE-2026-24046 | @backstage/backend-defaults | 0,0.13.0,0.14.0,0,3.0.0,3.1.0,0,0.12.0 | 0.12.2,0.13.2,0.14.1,2.2.2,3.0.2,3.1.1,0.11.2,0.12.3 | Backstage has a Possible Symlink Path Traversal in Scaffolder Actions |
| GHSA-rq6q-wr2q-7pgp | CVE-2026-24046 | @backstage/plugin-scaffolder-backend | 0,0.13.0,0.14.0,0,3.0.0,3.1.0,0,0.12.0 | 0.12.2,0.13.2,0.14.1,2.2.2,3.0.2,3.1.1,0.11.2,0.12.3 | Backstage has a Possible Symlink Path Traversal in Scaffolder Actions |
| GHSA-rq6q-wr2q-7pgp | CVE-2026-24046 | @backstage/plugin-scaffolder-node | 0,0.13.0,0.14.0,0,3.0.0,3.1.0,0,0.12.0 | 0.12.2,0.13.2,0.14.1,2.2.2,3.0.2,3.1.1,0.11.2,0.12.3 | Backstage has a Possible Symlink Path Traversal in Scaffolder Actions |
| GHSA-vwp5-f99x-x3rq | CVE-2026-106506 | @backstage/plugin-scaffolder-backend | 0 | 4.1.0 | Backstage has improper input validation in scaffolder task list ordering |
| GHSA-w658-mh9p-ww8f | CVE-2026-115923 | @backstage/plugin-catalog-backend | 0,4.0.0 | 3.9.2,4.0.2 | Backstage catalog rules can be bypassed for URL locations using encoded path segments |
| GHSA-w669-jj7h-88m9 | CVE-2026-25152 | @backstage/plugin-techdocs-node | 1.14.0,0 | 1.14.1,1.13.11 | @backstage/plugin-techdocs-node vulnerable to possible Path Traversal in TechDocs Local Generator |
| GHSA-w7fj-336r-vw49 | CVE-2021-43776 | @backstage/plugin-auth-backend | 0 | 0.4.9 | Cross-Site Scripting vulnerability in @backstage/plugin-auth-backend |
| GHSA-wg6p-jmpc-xjmr | CVE-2023-35926 | @backstage/plugin-scaffolder-backend | 0 | 1.15.0 | Backstage Scaffolder plugin has insecure sandbox |
| GHSA-wqvh-63mv-9w92 | CVE-2026-32235 | @backstage/plugin-auth-backend | 0 | 0.27.1 | @backstage/plugin-auth-backend: OAuth redirect URI allowlist bypass |
| GHSA-xm5q-p7w3-x6cp | CVE-2026-106460 | @backstage/plugin-auth-node | 0.3.0,0.7.0 | 0.6.15,0.7.5 | Backstage: Explicit negative email verification can be ignored during shared OAuth profile normalization |
| GHSA-xvgh-hmx8-9xxf | CVE-2026-106500 | @backstage/plugin-scaffolder-backend | 0 | 4.1.0 | Backstage: Improper task state validation in Scaffolder backend |
| GHSA-xvh9-35w9-42m4 | CVE-2026-106493 | @backstage/backend-defaults | 0,0,0 | 0.3.21,0.4.27,0.17.8 | Backstage: Cloud storage catalog locations may cross configured storage boundaries |
