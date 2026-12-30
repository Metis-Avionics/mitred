import sys, time, json
sys.path.insert(0,'src')
from x402_meter import *
def fresh():
    f=Facilitator(balances={'agent-a':100_000_000,'agent-b':1000}); return f,MeteredAPI(f)
def test_402_challenge():
    f,api=fresh(); s,h,b=api.handle('/v1/hybrid/search'); assert s==402
    req=unb64(h['PAYMENT-REQUIRED']); assert req['x402Version']==2 and req['accepts'][0]['amount']==50000
def test_exact_pays_and_receipt():
    f,api=fresh(); s,h,b=api.handle('/v1/hybrid/search',pay_header('agent-a',50000,'n1'))
    assert s==200 and b['charged_atomic']==50000 and unb64(h['PAYMENT-RESPONSE'])['success']
    assert f.balances[PAY_TO]==50000
def test_replay_refused():
    f,api=fresh(); hdr=pay_header('agent-a',50000,'n1')
    assert api.handle('/v1/hybrid/search',hdr)[0]==200
    s,_,b=api.handle('/v1/hybrid/search',hdr); assert s==402 and b['error']=='nonce_replay'
def test_wrong_amount_and_tamper_refused():
    f,api=fresh(); assert api.handle('/v1/hybrid/search',pay_header('agent-a',1,'n2'))[2]['error']=='amount_mismatch'
    p=sign('agent-a',50000,'n3'); p['authorization']['value']=50001
    assert api.handle('/v1/hybrid/search',{'PAYMENT-SIGNATURE':b64(p)})[0]==402
def test_insufficient_and_screened_refused():
    f,api=fresh(); assert api.handle('/v1/hybrid/search',pay_header('agent-b',50000,'n4'))[2]['error']=='insufficient_balance'
    f.screened.add('agent-a'); assert api.handle('/v1/hybrid/search',pay_header('agent-a',50000,'n5'))[2]['error']=='kyt_risk_detected'
def test_upto_settles_metered_below_ceiling():
    f,api=fresh(); s,h,b=api.handle('/v1/dag/run-cycle',pay_header('agent-a',5000000,'n6'),usage_atomic=1234567)
    assert s==200 and b['charged_atomic']==1234567 and f.balances['agent-a']==100_000_000-1234567
def test_handler_failure_no_charge():
    f,api=fresh(); s,_,b=api.handle('/v1/report/board',pay_header('agent-a',25000000,'n7'),handler_ok=False)
    assert s==500 and f.balances.get(PAY_TO,0)==0 and not f.settled
def test_expired_refused():
    f,api=fresh(); p=sign('agent-a',50000,'n8',valid_secs=-10)
    assert api.handle('/v1/hybrid/search',{'PAYMENT-SIGNATURE':b64(p)})[2]['error']=='authorization_expired'
if __name__=='__main__':
    tests=[v for k,v in sorted(globals().items()) if k.startswith('test_')]
    for t in tests: t(); print('PASS',t.__name__)
    # benchmark: mock verify+settle throughput + unit economics
    f,api=fresh(); f.balances['agent-a']=10**12; N=2000; t0=time.time()
    for i in range(N): api.handle('/v1/hybrid/search',pay_header('agent-a',50000,f'b{i}'))
    dt=time.time()-t0
    ev={'tests':len(tests),'benchmark_calls':N,'seconds':round(dt,3),'calls_per_sec':round(N/dt),
        'gross_usd':N*0.05,'facilitator_fee_usd_after_free_tier':round(max(0,N-1000)*0.001,3),
        'note':'mock in-process; excludes chain/facilitator latency and gas'}
    print(json.dumps(ev)); open('evidence/run.json','w').write(json.dumps(ev,indent=2))
