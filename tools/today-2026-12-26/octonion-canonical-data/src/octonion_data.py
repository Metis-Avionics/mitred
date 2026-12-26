"""Octonion canonicalisation probe for a unified graph/vector/relational layer.

Stdlib only. Implements octonions via Cayley-Dickson doubling of quaternions,
a facet encoding of a medallion-gold-shaped record into 8 coordinates, and
the merge/canonical-form experiments the README reports. Also a tiny
Clifford Cl(3,0) multivector for the associative alternative comparison.
"""
from __future__ import annotations
import math
from dataclasses import dataclass

Vec = tuple  # tuple[float, ...]

# --- quaternions (a,b,c,d) = a + b i + c j + d k ---
def qmul(p, q):
    a,b,c,d = p; e,f,g,h = q
    return (a*e-b*f-c*g-d*h, a*f+b*e+c*h-d*g, a*g-b*h+c*e+d*f, a*h+b*g-c*f+d*e)
def qconj(p): return (p[0],-p[1],-p[2],-p[3])
def qadd(p,q): return tuple(x+y for x,y in zip(p,q))
def qsub(p,q): return tuple(x-y for x,y in zip(p,q))
def qneg(p): return tuple(-x for x in p)

# --- octonions as pairs of quaternions (p, q), Cayley-Dickson ---
@dataclass(frozen=True)
class Oct:
    c: tuple  # 8 floats, e0..e7
    def __post_init__(self):
        assert len(self.c) == 8
    @staticmethod
    def basis(i):
        return Oct(tuple(1.0 if k == i else 0.0 for k in range(8)))
    @staticmethod
    def of(*xs): return Oct(tuple(float(x) for x in xs))
    def _pq(self): return self.c[:4], self.c[4:]
    def __add__(self, o): return Oct(tuple(x+y for x,y in zip(self.c,o.c)))
    def __sub__(self, o): return Oct(tuple(x-y for x,y in zip(self.c,o.c)))
    def __neg__(self): return Oct(tuple(-x for x in self.c))
    def __mul__(self, o):
        # (p,q)(r,s) = (pr - conj(s)q, s p + q conj(r))
        p,q = self._pq(); r,s = o._pq()
        return Oct(qsub(qmul(p,r), qmul(qconj(s),q)) + qadd(qmul(s,p), qmul(q,qconj(r))))
    def conj(self): return Oct((self.c[0],) + tuple(-x for x in self.c[1:]))
    def norm2(self): return sum(x*x for x in self.c)
    def norm(self): return math.sqrt(self.norm2())
    def inv(self):
        n = self.norm2()
        if n == 0: raise ZeroDivisionError("zero octonion has no inverse")
        return Oct(tuple(x/n for x in self.conj().c))
    def close(self, o, tol=1e-9):
        return all(abs(x-y) <= tol for x,y in zip(self.c,o.c))
    def real(self): return self.c[0]
    def imag_norm(self): return math.sqrt(sum(x*x for x in self.c[1:]))
    def g2_canonical(self):
        """Canonical form under automorphism group G2: (Re, |Im|) only.

        G2 acts transitively on unit imaginary octonions (S^6), so every
        octonion is automorphism-equivalent to Re + |Im| e1. That is a
        genuine canonical form -- and it destroys 6 of 8 coordinates.
        """
        return Oct.of(self.real(), self.imag_norm(), 0,0,0,0,0,0)

def associator(a,b,c):
    return (a*b)*c - a*(b*c)

# Fano-plane lines for imaginary units e1..e7 under this convention are
# derived, not asserted: triples (i,j,k) with ei*ej = +/- ek, i<j<k.
def fano_lines():
    lines = []
    for i in range(1,8):
        for j in range(i+1,8):
            p = Oct.basis(i)*Oct.basis(j)
            k = max(range(8), key=lambda t: abs(p.c[t]))
            if k > j and abs(abs(p.c[k])-1) < 1e-12:
                lines.append((i,j,k, 1 if p.c[k] > 0 else -1))
    return lines

# --- facet encoding of a gold-shaped record (the proposal under test) ---
FACETS = ("authority","graph","vector","relational","temporal","provenance","quality")
# e0 = scalar identity/authority weight; e1..e7 = the seven facets above.
def encode_record(rec: dict) -> Oct:
    """Project a record's facet scores into O. Deliberately the strongest
    charitable version: fixed facet order, fixed basis, scores in [0,1]."""
    return Oct.of(rec.get("authority",0.0), *[rec.get(f,0.0) for f in FACETS])

def merge(a: Oct, b: Oct) -> Oct:
    """Candidate context-merge: octonion product (interaction, not sum)."""
    return a*b

# --- Clifford Cl(3,0): associative graded alternative, 8 blades ---
# basis blades indexed by bitmask of {e1,e2,e3}; ei^2=+1, ei ej = -ej ei.
@dataclass(frozen=True)
class Cl3:
    c: tuple  # 8 coeffs by blade mask 0..7
    def __mul__(self, o):
        out = [0.0]*8
        for i,a in enumerate(self.c):
            if a == 0: continue
            for j,b in enumerate(o.c):
                if b == 0: continue
                # sign from reordering: count swaps of distinct generators
                swaps = sum(1 for x in range(3) if i>>x & 1
                            for y in range(x) if j>>y & 1)
                out[i ^ j] += (-1.0 if swaps % 2 else 1.0) * a * b
        return Cl3(tuple(out))
    def __add__(self,o): return Cl3(tuple(x+y for x,y in zip(self.c,o.c)))
    def close(self,o,tol=1e-9): return all(abs(x-y)<=tol for x,y in zip(self.c,o.c))
    @staticmethod
    def blade(mask, v=1.0):
        return Cl3(tuple(v if k==mask else 0.0 for k in range(8)))
    def grades(self):
        return {g: tuple(self.c[m] for m in range(8) if bin(m).count("1")==g)
                for g in range(4)}
