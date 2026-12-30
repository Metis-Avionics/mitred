# C7 — FetchUrlReader does not follow 303 redirects
- Verify (code-traced): REDIRECT_STATUS_CODES=[301,302,307,308] in FetchUrlReader.ts vs [301,302,303,307,308] in HarnessUrlReader.ts. A 303 from an allowed host errors instead of following — fail-closed, availability/functionality only.
- Gate C: classification = engineering observation, not a security vulnerability. KILLED at Gate C. Feasibility: INFEASIBLE.
