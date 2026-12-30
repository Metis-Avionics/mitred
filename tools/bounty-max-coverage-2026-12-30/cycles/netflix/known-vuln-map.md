# Netflix (Zuul / Atlas / Spectator) — P1 Known-Vulnerability Map (Gate D evidence)

Corpus pull: **2026-12-30**. Sources queried:
- **OSV API**: Maven `com.netflix.atlas:atlas-core` → **0**; `com.netflix.zuul:zuul-core` → **0**; `com.netflix.spectator:spectator-api` → **0**.
- **NVD/GHSA via web search**: two records in the Zuul name-space, both carefully attributed below — neither is a Netflix/zuul first-party advisory.
- **Disclosed corpus** (local): dataset records **0 disclosed reports** for handle `netflix` (disclosed_known=false) — the local corpus does not capture this programme's large real history (H1 scope page shows 1,206 resolved reports on www.netflix.com alone); Gate D for any future candidate is **UNRESOLVED by corpus** and needs a live search.

| ID | Component | Affected / Fixed | Class (CWE) | Attribution note |
|---|---|---|---|---|
| CVE-2021-22113 / GHSA-vwpg-f6gw-rjvf | **Spring Cloud** Netflix Zuul (`org.springframework.cloud:spring-cloud-netflix-zuul`) — a *different codebase* (Spring's integration), NOT `Netflix/zuul` | < 2.2.7 / 2.2.7 | Sensitive Headers bypass via crafted URLs (CWE-212 class) | Steering value only: the header-stripping class is the thing to check in Netflix/zuul's own filter code; reporting CVE-2021-22113 against Netflix/zuul would be a misattributed DUPLICATE |
| CVE-2021-21295 / GHSA-wm47-8v5p-wjpj | Netty `io.netty:netty-codec-http2` (dependency of Netflix/zuul) | < 4.1.60.Final / 4.1.60.Final; fixed in Netflix/zuul by PR #980 | HTTP/2 request smuggling via unvalidated Content-Length (CWE-444) | Dependency class; programme pays on Netflix's own code, and the fix is long merged — adjacent-variant steering: other Netty codec paths pinned in the zuul build |

Adjacent-variant steering (for a cleared re-run): sensitive-header handling in zuul-core filters, Netty version/pinning in the zuul build, Atlas expression/eval surface, Spectator registry/HTTP publishing. **Not executed this cycle**: the three clones were queued behind tron_dao in the batch clone stage, which was terminated by the runtime execution-risk stop before the Netflix clones began (see `enumerate.json`).
