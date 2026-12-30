# Hyland Software — P1 Known-Vulnerability Map (pull 2026-12-30)
Targets: Alfresco (github.com/Alfresco, Community = open subset) and Nuxeo (github.com/nuxeo), both OTHER assets, eligible_for_bounty=false, VDP.
| Source | Query | Result |
|---|---|---|
| GitHub Advisory API | Alfresco/alfresco-community-repo, nuxeo/nuxeo security-advisories | 200, 0 published repo advisories each |
| OSV API | Maven org.alfresco:alfresco-core, org.nuxeo:nuxeo-core | 0 each |
| NVD/CVE aggregates (web) | Hyland vendor | 28-48 vendor CVEs depending on aggregator; Alfresco/Nuxeo subset below |
| Local disclosed corpus (silver) | hyland | 0 hits |
Map (in-scope products only): CVE-2026-26339 Alfresco Transformation Service argument-injection RCE 9.8 (Enterprise TS; fixed 4.2.3/5.2.4 per aggregator); CVE-2026-26338 TS SSRF; CVE-2026-26337 TS path traversal; CVE-2026-26336 Alfresco unauth file disclosure via /share/page/resource/ 7.5; CVE-2025-0557 Alfresco CE/EE XSS via /share/s/ URL handler <=6.2.2; CVE-2024-40347 Alfresco reflected XSS htmlid 23.2.1; CVE-2023-49964 Alfresco CE SSTI via folder.get.html.ftl <=7.2.0 (incomplete fix of CVE-2020-12873); CVE-2021-32828 Nuxeo oauth2 reflected XSS -> automation-API RCE chain (11.5.109). OnBase/Desktop Host CVEs are NOT in scope (assets name only Alfresco and Nuxeo) and are excluded from this map.
Scope ambiguity recorded: CVE-2026-26336..26339 name Transformation Service / Enterprise components; the public-repo subset is Community. Whether the VDP accepts Community-repo findings for those classes is a programme question, not assumed.
