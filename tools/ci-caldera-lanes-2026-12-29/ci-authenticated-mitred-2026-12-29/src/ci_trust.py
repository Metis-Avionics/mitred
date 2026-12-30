"""Authenticated CI trust prototype for mitred (fixture scope).

One entry point: run_ci_cycle(). Stages are not individually callable by an
agent; each stage emits an HMAC-signed, hash-chained receipt (production:
Sigstore keyless OIDC signing + ML-DSA-65 receipts in the mitred gateway).
Stdlib only. HMAC here is a prototype signer, never a production claim.
"""
import hashlib, hmac, json, time

ISSUER = "https://token.actions.githubusercontent.com"
AUDIENCE = "mitred-ci"
TRUSTED_RUNNER_LABELS = {"ubuntu-24.04", "mitred-ephemeral-1"}
BANNED_TRIGGERS = {"pull_request_target"}  # untrusted code + privileged token

def canon(x): return json.dumps(x, sort_keys=True, separators=(",", ":")).encode()
def sha(x): return hashlib.sha256(canon(x) if not isinstance(x, bytes) else x).hexdigest()

class Refusal(Exception): pass

class CiTrust:
    def __init__(self, key: bytes, now=None):
        self.key = key; self.now = now or int(time.time())
        self.receipts = []; self.used_runs = set()

    def _sign(self, body): return hmac.new(self.key, canon(body), hashlib.sha256).hexdigest()

    def _receipt(self, stage, data):
        prev = self.receipts[-1]["hash"] if self.receipts else "GENESIS"
        body = {"stage": stage, "prev": prev, "data": data, "ts": self.now}
        r = dict(body); r["sig"] = self._sign(body); r["hash"] = sha(r)
        self.receipts.append(r); return r

    # --- stage implementations (private; only run_ci_cycle may call them) ---
    def _authenticate_oidc(self, claims):
        if claims.get("iss") != ISSUER: raise Refusal("oidc: untrusted issuer")
        if claims.get("aud") != AUDIENCE: raise Refusal("oidc: wrong audience")
        if not (claims.get("exp", 0) > self.now and self.now - 3600 < claims.get("iat", 0) <= self.now + 60):
            raise Refusal("oidc: token expired or not yet valid")
        sub = claims.get("sub", "")
        expect_prefix = f"repo:{claims.get('repository','')}:ref:"
        if not sub.startswith(expect_prefix): raise Refusal("oidc: subject does not bind repository")
        if claims.get("run_id") in self.used_runs: raise Refusal("oidc: run_id replay")
        self.used_runs.add(claims.get("run_id"))
        return {"repository": claims["repository"], "ref": sub[len(expect_prefix):],
                "workflow_ref": claims.get("workflow_ref"), "run_id": claims.get("run_id")}

    def _authorize(self, manifest, ident):
        if manifest["trigger"] in BANNED_TRIGGERS: raise Refusal("authz: pull_request_target banned")
        if manifest["repo"] != ident["repository"]: raise Refusal("authz: manifest/identity repo mismatch")
        if manifest["ref"] != ident["ref"]: raise Refusal("authz: manifest/identity ref mismatch")
        if manifest.get("fork") and manifest["permissions"].get("contents") == "write":
            raise Refusal("authz: fork run may not hold contents:write")
        perms = manifest["permissions"]
        if perms.get("*") == "write-all" or "write-all" in perms.values():
            raise Refusal("authz: write-all permissions banned")
        if perms.get("id-token") == "write" and not manifest.get("attest_job"):
            raise Refusal("authz: id-token:write only in the attestation job")
        if not set(manifest["runner_labels"]) <= TRUSTED_RUNNER_LABELS:
            raise Refusal("authz: untrusted runner label")
        if not manifest.get("runner_ephemeral"): raise Refusal("authz: runner must be ephemeral")
        return {"trigger": manifest["trigger"], "permissions": perms}

    def _verify_pins(self, manifest):
        for a in manifest["actions"]:
            ref = a.rsplit("@", 1)[-1]
            if len(ref) != 40 or any(c not in "0123456789abcdef" for c in ref):
                raise Refusal(f"pins: action not SHA-pinned: {a}")
        if not manifest.get("runner_image_digest", "").startswith("sha256:"):
            raise Refusal("pins: runner image must be digest-pinned")
        for tool, digest in manifest.get("tools", {}).items():
            if not str(digest).startswith("sha256:"): raise Refusal(f"pins: tool unpinned: {tool}")
        return {"actions": len(manifest["actions"]), "tools": sorted(manifest.get("tools", {}))}

    def _provenance(self, manifest, ident):
        prov = {"_type": "https://slsa.dev/provenance/v1",
                "subject": [{"name": manifest["artifact"], "digest": {"sha256": manifest["artifact_sha256"]}}],
                "predicate": {"buildType": "mitred-ci/v1",
                    "builder": {"id": ident["workflow_ref"]},
                    "invocation": {"configSource": {"uri": f"git+https://github.com/{manifest['repo']}",
                                                    "digest": {"sha1": manifest["commit_sha"]}},
                                   "parameters": {"trigger": manifest["trigger"], "run_id": ident["run_id"]}},
                    "materials": [{"uri": f"git+https://github.com/{manifest['repo']}",
                                   "digest": {"sha1": manifest["commit_sha"]}}]}}
        return {"provenance": prov, "provenance_hash": sha(prov)}

    def _publish_gate(self, manifest, prov_hash):
        if manifest.get("publish"):
            if not manifest.get("attest_job"): raise Refusal("publish: no attestation job")
            if manifest["permissions"].get("attestations") != "write":
                raise Refusal("publish: attestations:write missing in attestation job")
        return {"publish": bool(manifest.get("publish")), "provenance_hash": prov_hash}

    _STAGES = ("authenticate", "authorize", "verify_pins", "provenance", "publish_gate")

    def direct_stage_call(self, stage, *a):
        raise Refusal(f"dag: stage '{stage}' is not individually callable; use run_ci_cycle")

    def run_ci_cycle(self, claims, manifest):
        self.receipts = []
        ident = self._authenticate_oidc(claims); self._receipt("authenticate", ident)
        authz = self._authorize(manifest, ident); self._receipt("authorize", authz)
        pins = self._verify_pins(manifest); self._receipt("verify_pins", pins)
        prov = self._provenance(manifest, ident); self._receipt("provenance", prov)
        gate = self._publish_gate(manifest, prov["provenance_hash"]); self._receipt("publish_gate", gate)
        return {"status": "TRUSTED", "receipts": self.receipts,
                "provenance": prov["provenance"], "chain_head": self.receipts[-1]["hash"]}

    def verify_chain(self, receipts):
        prev = "GENESIS"
        for r in receipts:
            body = {k: r[k] for k in ("stage", "prev", "data", "ts")}
            if r["prev"] != prev: raise Refusal("chain: predecessor mismatch")
            if not hmac.compare_digest(r["sig"], self._sign(body)): raise Refusal("chain: bad signature")
            prev = r["hash"]
        return True
