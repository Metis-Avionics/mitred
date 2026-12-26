"""Hypercomplex canonical-context comparison, fixture scope, stdlib only.

Four encodings of the same gold-context record (7 facet scores + identity):
plain canonical (schema tuple), quaternion (Leo's previous untested shape),
Clifford Cl(3,0) grade blades, octonion with associator probe.
Measured on merge determinism, collisions and a labelled hybrid fixture.
"""
from __future__ import annotations
import hashlib, itertools, json, math, random
from dataclasses import dataclass

FACETS = ("graph","vector","relational","temporal","provenance","quality","authority")

@dataclass(frozen=True)
class Record:
    entity: str
    tenant: str
    facets: tuple  # 7 floats in FACETS order
    tokens: tuple = ()

def _norm(v): return math.sqrt(sum(x*x for x in v)) or 1.0
def _unit(v):
    n=_norm(v); return tuple(x/n for x in v)
def cosine(a,b):
    return sum(x*y for x,y in zip(a,b))/(_norm(a)*_norm(b))

# --- algebras ---
def qmul(a,b):
    w1,x1,y1,z1=a; w2,x2,y2,z2=b
    return (w1*w2-x1*x2-y1*y2-z1*z2, w1*x2+x1*w2+y1*z2-z1*y2,
            w1*y2-x1*z2+y1*w2+z1*x2, w1*z2+x1*y2-y1*x2+z1*w2)
def qconj(a): return (a[0],-a[1],-a[2],-a[3])

def omul(a,b):
    # Cayley-Dickson: (p,q)(r,s) = (pr - conj(s)q, sp + q conj(r))
    p,q,r,s = a[:4],a[4:],b[:4],b[4:]
    def qadd(x,y): return tuple(i+j for i,j in zip(x,y))
    def qsub(x,y): return tuple(i-j for i,j in zip(x,y))
    return qsub(qmul(p,r), qmul(qconj(s),q)) + qadd(qmul(s,p), qmul(q,qconj(r)))

def _blade_sign(a,b):
    # Cl(3,0): reorder basis vectors of a past b; e_i^2=+1
    swaps=0; bits=[i for i in range(3) if a>>i & 1]
    for i in bits:
        swaps += bin(b & ((1<<i)-1)).count("1")
    return -1.0 if swaps%2 else 1.0

def cmul(a,b):
    out=[0.0]*8
    for i,ai in enumerate(a):
        if ai==0: continue
        for j,bj in enumerate(b):
            if bj==0: continue
            out[i^j] += _blade_sign(i,j)*ai*bj
    return tuple(out)

# --- encodings: record -> vector; merge: two encodings -> encoding ---
def enc_plain(r: Record):
    return tuple(r.facets)                      # schema slots, identity kept outside
def enc_quat(r: Record):
    g,v,rel,_,_,_,auth = r.facets
    return (auth,g,v,rel)                       # 3 facets dropped: the old shape
def enc_clifford(r: Record):
    g,v,rel,t,p,q,auth = r.facets
    # grade0 authority, grade1 g/v/rel, grade2 pairwise, grade3 triad; t/p/q folded in
    return (auth, g, v, rel, g*v, g*rel, v*rel, g*v*rel + 0.1*(t+p+q))
def enc_octonion(r: Record):
    return (r.facets[6],) + tuple(r.facets[:6]) + (0.0,)
    # Re=authority, Im=six facets, e7 unused: 7 facets cannot fill 8 slots

def associator_norm(a,b,c):
    left=omul(omul(a,b),c); right=omul(a,omul(b,c))
    return _norm(tuple(x-y for x,y in zip(left,right)))

ENCODINGS = {
    "plain":    (enc_plain,    lambda a,b: tuple(max(x,y) for x,y in zip(a,b))),
    "quaternion":(enc_quat,    qmul),
    "clifford": (enc_clifford, lambda a,b: tuple(x+y for x,y in zip(a,b))),
    "clifford_product": (enc_clifford, cmul),
    "octonion": (enc_octonion, omul),
}

def merge_spread(name, records):
    """Max coordinate spread of merging 3 records over all orders/groupings."""
    enc, merge = ENCODINGS[name]
    vals=[enc(r) for r in records]; results=[]
    for perm in itertools.permutations(vals):
        results.append(merge(merge(perm[0],perm[1]),perm[2]))
        results.append(merge(perm[0],merge(perm[1],perm[2])))
    return max(max(r[i] for r in results)-min(r[i] for r in results)
               for i in range(len(results[0])))

def collisions(name, records, ndigits=6):
    enc,_=ENCODINGS[name]
    seen={}
    for r in records:
        key=tuple(round(x,ndigits) for x in enc(r))
        seen.setdefault(key,[]).append(r.entity)
    return sum(len(v)-1 for v in seen.values() if len(v)>1)

def identity_key(r: Record):
    return hashlib.sha256(f"{r.tenant}|{r.entity}".encode()).hexdigest()[:16]

# --- labelled hybrid fixture ---
TOPICS = {
 "auth": ("token session login policy", (0.9,0.2,0.8,0.3,0.7,0.8,0.95)),
 "graph": ("hypergraph coupling traversal edge", (0.95,0.6,0.4,0.2,0.6,0.7,0.5)),
 "vector": ("embedding semantic recall index", (0.4,0.95,0.2,0.3,0.5,0.8,0.4)),
 "schema": ("relational table migration column", (0.3,0.2,0.95,0.6,0.8,0.9,0.6)),
 "temporal": ("freshness replay rewind history", (0.5,0.3,0.4,0.95,0.9,0.6,0.5)),
 "quality": ("provenance lineage quarantine gate", (0.4,0.4,0.5,0.5,0.95,0.95,0.7)),
}
def fixture(seed=20261226, per_topic=10):
    rng=random.Random(seed); docs=[]; queries=[]
    for topic,(words,profile) in TOPICS.items():
        toks=tuple(words.split())
        for i in range(per_topic):
            facets=tuple(min(1.0,max(0.0,p+rng.gauss(0,0.16))) for p in profile)
            docs.append(Record(f"{topic}-{i}","metis-lab",facets,toks+("context",)))
        target=docs[-per_topic]  # first doc of topic: specific relevant item
        qp=tuple(min(1.0,max(0.0,p+rng.gauss(0,0.12))) for p in target.facets)
        queries.append((target.entity, ("context",), qp))
    # triad-coupling queries: relevance = graph*vector*relational interaction
    for i in range(6):
        queries.append((f"triad-{i}", ("context",), (0.9,0.9,0.9,0.2,0.2,0.2,0.2)))
    return docs, queries

def benchmark():
    docs,queries=fixture(); out={}
    for name,(enc,_) in ENCODINGS.items():
        rr=[]; hits5=0
        for topic,qtoks,profile in queries:
            probe=Record("query","metis-lab",profile,qtoks)
            qv=enc(probe); scored=[]
            for d in docs:
                lex=len(set(qtoks)&set(d.tokens))/max(1,len(set(qtoks)))
                scored.append((0.5*lex+0.5*cosine(qv,enc(d)), d.entity))
            scored.sort(key=lambda s:(-s[0],s[1]))
            ranked=[e for _,e in scored]
            if topic.startswith("triad"):
                rel={d.entity for d in sorted(docs,key=lambda d:-(d.facets[0]*d.facets[1]*d.facets[2]))[:5]}
                rank=min(ranked.index(e)+1 for e in rel)
            else:
                rank=ranked.index(topic)+1  # topic field carries target entity
            rr.append(1.0/rank); hits5 += rank<=5
        out[name]={"mrr":round(sum(rr)/len(rr),4),"recall5":round(hits5/len(rr),4),
                   "queries":len(rr),"docs":len(docs)}
    return out

def main():
    docs,_=fixture()
    trio=[docs[0],docs[15],docs[35]]
    # collision probe: records differing only in dropped facets
    probe=[Record(f"host-{c}","t",(0.5,0.5,0.5,t,p,q,0.5))
           for c,(t,p,q) in enumerate([(0.1,0.2,0.3),(0.9,0.8,0.7),(0.4,0.4,0.4)])]
    report={
      "merge_spread_3_records":{n:round(merge_spread(n,trio),6) for n in ENCODINGS},
      "collisions_probe_3_records":{n:collisions(n,probe) for n in ENCODINGS},
      "collisions_fixture_60":{n:collisions(n,docs) for n in ENCODINGS},
      "octonion_associator_norm_trio":round(associator_norm(*[enc_octonion(r) for r in trio]),6),
      "benchmark":benchmark(),
      "identity_example":identity_key(docs[0]),
    }
    print(json.dumps(report,indent=2,sort_keys=True))
    return report

if __name__=="__main__":
    main()
