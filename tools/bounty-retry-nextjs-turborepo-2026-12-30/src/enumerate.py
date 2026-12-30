import os, re, json, hashlib, sys, collections

ROOT = sys.argv[1]; TARGET = sys.argv[2]
# Security-surface pattern leads (bronze): pattern class -> (regex, surface tag)
PATTERNS = {
 "cache_key_concat": (r"cacheKey|cache_key", "cache"),
 "header_trust_forwarded": (r"x-forwarded-(host|proto|for)|forwardedHost", "header-trust"),
 "origin_check": (r"verifyOrigin|checkOrigin|origin.*host|host.*origin", "csrf-origin"),
 "redirect_build": (r"NextResponse\.redirect|redirect\(|Location", "redirect"),
 "path_join_user": (r"path\.join\(|join\(.*req|resolve\(.*pathname", "path-handling"),
 "deserialize": (r"deserialize|fromJSON|decodeReply|decodeAction", "deserialization"),
 "internal_header": (r"x-middleware|internal.*header|INTERNAL_HEADERS|stripInternal", "internal-headers"),
 "env_access": (r"process\.env\.|env\[|std::env|env::var", "env"),
 "signature_verify": (r"createHmac|verify.*signature|signature.*verify|hmac", "signature"),
 "fetch_upstream": (r"fetch\(|reqwest|hyper::|http_client", "upstream-fetch"),
 "unsafe_eval": (r"eval\(|Function\(|vm\.|unsafe\b", "code-exec"),
 "cookie_parse": (r"cookie", "cookie"),
 "auth_check": (r"isAuthorized|authorized\(|auth\(", "authz"),
 "body_parse": (r"body.*pars|parseBody|content-length|Content-Length", "body"),
 "rewrite_proxy": (r"rewrite|proxyRequest|external.*rewrite", "rewrite-proxy"),
 "image_optimizer": (r"imageOptimizer|image-optimizer|optimizeImage", "image-optimizer"),
 "websocket_upgrade": (r"upgrade|WebSocket", "upgrade"),
 "timing_compare": (r"timingSafeEqual|constant.?time|===\s*secret|secret\s*===", "timing"),
}
compiled = {k:(re.compile(v), s) for k,(v,s) in PATTERNS.items()}
leads = []
for dirpath, dirs, files in os.walk(ROOT):
    dirs[:] = [d for d in dirs if d not in ("node_modules","target",".git","test","tests","__tests__","e2e")]
    for f in files:
        if not f.endswith((".ts",".tsx",".js",".rs")): continue
        p = os.path.join(dirpath,f)
        try: lines = open(p, encoding="utf-8", errors="ignore").read().splitlines()
        except: continue
        for i, line in enumerate(lines, 1):
            for k,(rx,surf) in compiled.items():
                if rx.search(line):
                    rel = os.path.relpath(p, ROOT)
                    h = hashlib.sha256(f"{TARGET}|{rel}|{i}|{k}".encode()).hexdigest()[:16]
                    leads.append({"id":f"{TARGET}-L-{h}","target":TARGET,"file":rel,"line":i,
                                  "pattern":k,"surface":surf,
                                  "snippet":line.strip()[:160],"tier":"bronze","kind":"pattern_lead"})
                    break
# dedupe by (file,pattern) keeping first 3 per file-pattern
seen = collections.Counter(); out=[]
for l in leads:
    key=(l["file"],l["pattern"])
    seen[key]+=1
    if seen[key]<=3: out.append(l)
print(json.dumps({"target":TARGET,"raw_leads":len(leads),"bronze_leads":len(out)}))
open(f"/tmp/{TARGET}-bronze.jsonl","w").write("\n".join(json.dumps(x) for x in out)+"\n")
# surface histogram
hist = collections.Counter(l["surface"] for l in out)
print(json.dumps(hist, indent=1))
