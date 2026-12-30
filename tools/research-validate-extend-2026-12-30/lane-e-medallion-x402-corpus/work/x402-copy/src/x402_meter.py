"""Mock x402 v2 metered API for mitred DAG/report. No real funds/keys/network.
HMAC stands in for EIP-712/EIP-3009 signature; facilitator is in-process mock.
"""
import base64, hashlib, hmac, json, time
from dataclasses import dataclass, field

def b64(obj): return base64.b64encode(json.dumps(obj,sort_keys=True).encode()).decode()
def unb64(s): return json.loads(base64.b64decode(s.encode()))
def canon(obj): return json.dumps(obj,sort_keys=True,separators=(',',':')).encode()

PRICES={ # atomic USDC 6dp, hypothesis not Leo-set
 '/v1/framework/lookup':('exact',10000),        # $0.01
 '/v1/hybrid/search':('exact',50000),           # $0.05
 '/v1/dag/run-cycle':('upto',5000000),          # ceiling $5, settle metered
 '/v1/report/board':('exact',25000000),         # $25 annex/report artefact
}
PAY_TO='0x000000000000000000000000000000000000dEaD' # placeholder, never production
ASSET='0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913' # USDC Base mainnet contract (docs)
NETWORK='eip155:8453'

@dataclass
class Facilitator:
    balances:dict=field(default_factory=dict); seen:set=field(default_factory=set)
    settled:list=field(default_factory=list); screened:set=field(default_factory=set)
    def verify(self,payload,req):
        a=payload['authorization']
        if a['from'] in self.screened: return False,'kyt_risk_detected'
        if a['to']!=req['payTo'] or a['asset']!=req['asset'] or payload['network']!=req['network']: return False,'requirements_mismatch'
        if req['scheme']=='exact' and a['value']!=req['amount']: return False,'amount_mismatch'
        if req['scheme']=='upto' and a['value']>req['amount']: return False,'ceiling_exceeded'
        now=int(time.time())
        if not (a['validAfter']<=now<a['validBefore']): return False,'authorization_expired'
        if a['nonce'] in self.seen: return False,'nonce_replay'
        # mock signature: HMAC keyed by payer id (production: EIP-712 recover == from)
        expect=hmac.new(a['from'].encode(),canon({k:a[k] for k in a if k!='signature'}),hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expect,a['signature']): return False,'bad_signature'
        if self.balances.get(a['from'],0)<a['value']: return False,'insufficient_balance'
        return True,'ok'
    def settle(self,payload,req,actual=None):
        ok,why=self.verify(payload,req)
        if not ok: return {'success':False,'error':why}
        a=payload['authorization']; amt=actual if actual is not None else a['value']
        if amt<0 or amt>a['value']: return {'success':False,'error':'settle_exceeds_authorization'}
        self.seen.add(a['nonce']); self.balances[a['from']]-=amt
        self.balances[req['payTo']]=self.balances.get(req['payTo'],0)+amt
        tx='0x'+hashlib.sha256(canon([a['nonce'],amt])).hexdigest()
        rec={'success':True,'transaction':tx,'network':NETWORK,'payer':a['from'],'amount':amt}
        self.settled.append(rec); return rec

class MeteredAPI:
    def __init__(self,fac): self.fac=fac; self.ledger=[]
    def requirements(self,path):
        scheme,amount=PRICES[path]
        return {'x402Version':2,'accepts':[{'scheme':scheme,'network':NETWORK,'amount':amount,
          'asset':ASSET,'payTo':PAY_TO,'maxTimeoutSeconds':300,'extra':{'name':'USD Coin','version':'2'}}],
          'resource':{'url':path,'description':'mitred metered API (mock)'}}
    def handle(self,path,headers=None,usage_atomic=None,handler_ok=True):
        if path not in PRICES: return 404,{}, {'error':'unknown_route'}
        req=self.requirements(path); accept=req['accepts'][0]
        sig=(headers or {}).get('PAYMENT-SIGNATURE')
        if not sig: return 402,{'PAYMENT-REQUIRED':b64(req)},{'error':'payment_required'}
        try: payload=unb64(sig)
        except Exception: return 402,{'PAYMENT-REQUIRED':b64(req)},{'error':'malformed_payment'}
        ok,why=self.fac.verify(payload,accept)
        if not ok: return 402,{'PAYMENT-REQUIRED':b64(req)},{'error':why}  # fail closed, no work done
        if not handler_ok: return 500,{},{'error':'handler_failed_no_settlement'} # verify-then-settle: no charge
        actual=usage_atomic if accept['scheme']=='upto' else None
        if accept['scheme']=='upto' and actual is None: return 500,{},{'error':'missing_meter_no_settlement'}
        rec=self.fac.settle(payload,accept,actual)
        if not rec['success']: return 402,{'PAYMENT-REQUIRED':b64(req)},{'error':rec['error']}
        self.ledger.append({'path':path,'amount':rec['amount'],'tx':rec['transaction'],'payer':rec['payer']})
        return 200,{'PAYMENT-RESPONSE':b64(rec)},{'result':'ok','path':path,'charged_atomic':rec['amount']}

def sign(payer,amount,nonce,valid_secs=300):
    now=int(time.time()); a={'from':payer,'to':PAY_TO,'value':amount,'asset':ASSET,
      'validAfter':now-5,'validBefore':now+valid_secs,'nonce':nonce}
    a['signature']=hmac.new(payer.encode(),canon(a),hashlib.sha256).hexdigest()
    return {'x402Version':2,'network':NETWORK,'authorization':a}
def pay_header(payer,amount,nonce): return {'PAYMENT-SIGNATURE':b64(sign(payer,amount,nonce))}
