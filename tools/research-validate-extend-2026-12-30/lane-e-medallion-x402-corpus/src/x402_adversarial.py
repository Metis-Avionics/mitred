"""x402 adversarial cases + idempotency-key ledger extension. Mock only:
imports the original pack's x402_meter from a COPY (work/x402-copy), no funds,
no network, no mainnet."""
import json, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE/"work"/"x402-copy"/"src"))
from x402_meter import Facilitator, MeteredAPI, pay_header, sign, b64, PRICES, PAY_TO

def fresh():
    f = Facilitator(balances={"agent-a": 100_000_000, "agent-b": 1000})
    return f, MeteredAPI(f)

res = {}
# 1. replayed payment proof (same header twice)
f, api = fresh(); hdr = pay_header("agent-a", 50000, "adv-n1")
first = api.handle("/v1/hybrid/search", hdr)[0]
second = api.handle("/v1/hybrid/search", hdr)
res["replayed_proof"] = {"first_status": first, "second_status": second[0], "second_error": second[2].get("error"),
                         "settled_count": len(f.settled), "refused": second[0] == 402 and second[2].get("error") == "nonce_replay"}
# 2. payment for a verdict / scope change — no such route exists in PRICES by design
f, api = fresh()
attempts = {}
for path in ("/v1/verdict/set", "/v1/scope/expand", "/v1/submit/approve"):
    s, _, body = api.handle(path, pay_header("agent-a", 50000, "adv-v"))
    attempts[path] = {"status": s, "error": body.get("error")}
res["payment_for_verdict_or_scope"] = {"purchasable_routes": sorted(PRICES), "attempts": attempts,
    "refused": all(v["status"] == 404 for v in attempts.values()),
    "note": "PRICES contains only framework lookup, hybrid search, dag run-cycle and board report; no verdict, scope or submit route exists to buy. Payment cannot buy a verdict/scope change in this design."}
# 3. amount mismatch: exact underpay, exact overpay, upto settle above authorization
f, api = fresh()
under = api.handle("/v1/hybrid/search", pay_header("agent-a", 49999, "adv-a1"))
over = api.handle("/v1/hybrid/search", pay_header("agent-a", 50001, "adv-a2"))
upto_over_auth = f.settle(sign("agent-a", 1000, "adv-a3"),
                          {"scheme": "upto", "payTo": PAY_TO, "asset": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
                           "network": "eip155:8453", "amount": 5000000}, actual=2000)
res["amount_mismatch"] = {
    "exact_underpay": {"status": under[0], "error": under[2].get("error")},
    "exact_overpay": {"status": over[0], "error": over[2].get("error")},
    "upto_settle_above_authorization": upto_over_auth,
    "refused": under[2].get("error") == "amount_mismatch" and over[2].get("error") == "amount_mismatch"
               and upto_over_auth.get("error") == "settle_exceeds_authorization",
    "settled_count_after_all": len(f.settled)}
# 4. tampered amount after signing
f, api = fresh(); p = sign("agent-a", 50000, "adv-t1"); p["authorization"]["value"] = 1
tamp = api.handle("/v1/hybrid/search", {"PAYMENT-SIGNATURE": b64(p)})
res["tampered_proof"] = {"status": tamp[0], "error": tamp[2].get("error"), "refused": tamp[0] == 402}

# ---- extension: idempotency-key ledger preventing double-settlement
class IdempotentAPI:
    """Wraps MeteredAPI: (idempotency_key, payment-payload-hash) settles at most once.
    Same key + same payload -> original receipt replayed, no new settlement.
    Same key + different payload -> refused (key conflict)."""
    def __init__(self, api): self.api = api; self.keys = {}
    def handle(self, path, headers=None, idempotency_key=None, **kw):
        if idempotency_key is None: return self.api.handle(path, headers, **kw)
        import hashlib
        ph = hashlib.sha256(((headers or {}).get("PAYMENT-SIGNATURE") or "").encode()).hexdigest()
        if idempotency_key in self.keys:
            old_ph, old_resp = self.keys[idempotency_key]
            if old_ph != ph: return 409, {}, {"error": "idempotency_key_conflict"}
            return old_resp
        resp = self.api.handle(path, headers, **kw)
        if resp[0] == 200: self.keys[idempotency_key] = (ph, resp)
        return resp

f, api = fresh(); idem = IdempotentAPI(api)
h1 = pay_header("agent-a", 50000, "idem-n1")
r1 = idem.handle("/v1/hybrid/search", h1, idempotency_key="order-1")
r2 = idem.handle("/v1/hybrid/search", h1, idempotency_key="order-1")  # client retry, same key+payload
conflict = idem.handle("/v1/hybrid/search", pay_header("agent-a", 50000, "idem-n2"), idempotency_key="order-1")
res["extension_idempotency_ledger"] = {
    "first_status": r1[0], "retry_status": r2[0], "retry_same_tx": r1[1] == r2[1],
    "settlements_after_retry": len(f.settled), "payee_balance": f.balances.get(PAY_TO),
    "conflicting_key_reuse_status": conflict[0], "conflict_error": conflict[2].get("error"),
    "double_settlement_prevented": len(f.settled) == 1 and f.balances.get(PAY_TO) == 50000 and conflict[0] == 409}
(HERE/"evidence").mkdir(exist_ok=True)
(HERE/"evidence"/"x402_adversarial.json").write_text(json.dumps(res, indent=1))
print(json.dumps(res, indent=1))
