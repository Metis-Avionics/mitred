import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent/"src"))
from hypercomplex_context import *

class Algebras(unittest.TestCase):
    def test_quaternion_associative_noncommutative(self):
        a,b,c=(0.5,0.8,0.1,0.2),(0.3,-0.4,0.9,0.1),(0.7,0.2,-0.3,0.6)
        for x,y in zip(qmul(qmul(a,b),c), qmul(a,qmul(b,c))): self.assertAlmostEqual(x,y)
        self.assertNotEqual(qmul(a,b), qmul(b,a))
    def test_clifford_product_associative(self):
        docs,_=fixture(); a,b,c=[enc_clifford(d) for d in (docs[0],docs[15],docs[35])]
        for x,y in zip(cmul(cmul(a,b),c), cmul(a,cmul(b,c))): self.assertAlmostEqual(x,y,places=9)
    def test_octonion_nonassociative(self):
        e=lambda i: tuple(1.0 if j==i else 0.0 for j in range(8))
        self.assertGreater(associator_norm(e(1),e(2),e(4)), 0.5)
    def test_plain_and_clifford_add_merge_order_invariant(self):
        docs,_=fixture(); trio=[docs[0],docs[15],docs[35]]
        self.assertEqual(merge_spread("plain",trio),0.0)
        self.assertAlmostEqual(merge_spread("clifford",trio),0.0,places=12)
    def test_product_merges_order_sensitive(self):
        docs,_=fixture(); trio=[docs[0],docs[15],docs[35]]
        self.assertGreater(merge_spread("quaternion",trio),0.01)
        self.assertGreater(merge_spread("octonion",trio),0.01)
    def test_quaternion_collides_where_plain_does_not(self):
        probe=[Record(f"host-{c}","t",(0.5,0.5,0.5,t,p,q,0.5))
               for c,(t,p,q) in enumerate([(0.1,0.2,0.3),(0.9,0.8,0.7)])]
        self.assertEqual(collisions("quaternion",probe),1)
        self.assertEqual(collisions("plain",probe),0)
    def test_benchmark_deterministic_and_complete(self):
        b1,b2=benchmark(),benchmark()
        self.assertEqual(b1,b2)
        self.assertEqual(set(b1),set(ENCODINGS))
        for v in b1.values(): self.assertEqual(v["queries"],12)
    def test_identity_separate_from_encoding(self):
        a=Record("host-a","t",(0.5,)*7); b=Record("host-b","t",(0.5,)*7)
        self.assertNotEqual(identity_key(a),identity_key(b))
        self.assertEqual(enc_plain(a),enc_plain(b))  # facets never carry identity

if __name__=="__main__":
    unittest.main()
