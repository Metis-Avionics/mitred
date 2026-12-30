# Gate / kill records — Netflix cycle, 2026-12-30

No candidate was promoted; enumeration was blocked (`suppression_allowed: false` throughout). One Gate D pre-kill recorded from the P1 map so a re-run does not misattribute it:

| # | Class | Gate D | Reason |
|---|---|---|---|
| NFLX-K1 | Sensitive Headers bypass (CVE-2021-22113 / GHSA-vwpg-f6gw-rjvf) | **DUPLICATE / misattribution risk** | The CVE belongs to Spring Cloud Netflix Zuul, a different codebase from the in-scope `Netflix/zuul`. Only a *distinct* defect in Netflix/zuul's own header handling could be a candidate; the CVE itself cannot be reported to this programme. |
| NFLX-K2 | Netty HTTP/2 Content-Length smuggling (CVE-2021-21295) in the zuul dependency tree | **DUPLICATE** | Fixed upstream in Netty 4.1.60.Final and in Netflix/zuul by PR #980; dependency class, long merged. |
