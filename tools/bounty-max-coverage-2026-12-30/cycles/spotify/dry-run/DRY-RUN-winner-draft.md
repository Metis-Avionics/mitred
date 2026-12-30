# DRY RUN — NOT A SUBMISSION — GATE VERDICT UNCHANGED (UNRESOLVED)

## "Disallowed-method requests bypass proxy auth wrapper in @backstage/plugin-proxy-backend"

FACTS-FIXED: In plugins/proxy-backend/src/service/router.ts buildMiddleware(), the auth wrapper returns proxyMiddleware directly when !isMethodAllowed(req.method), skipping httpAuthService.credentials(); the inner http-proxy-middleware filter also returns isMethodAllowed(req.method). Code-traced only at HEAD 8c1415048ea17ae1857183e995456842c43643b5; no execution; downstream fall-through impact unproven; Gate C verdict UNRESOLVED/not submittable.

Impact phrasing: "Impact bounded: only disallowed methods take this branch; filter may drop them."
Structure: "trace>summary>limits>control"
Evidence order: "advisory-difference first, code-path second"
Winner: "V28" reranked_score=1.05 margin=0
