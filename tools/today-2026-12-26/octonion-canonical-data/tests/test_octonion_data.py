import sys, math, random, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from octonion_data import Oct, Cl3, associator, encode_record, merge, fano_lines

rng = random.Random(20261226)
def rand_oct(): return Oct(tuple(rng.uniform(-2,2) for _ in range(8)))

class AlgebraFacts(unittest.TestCase):
    def test_norm_multiplicative_and_inverse(self):
        for _ in range(200):
            a,b = rand_oct(), rand_oct()
            self.assertAlmostEqual((a*b).norm(), a.norm()*b.norm(), places=8)
            if a.norm() > 0.1:
                self.assertTrue((a*a.inv()).close(Oct.basis(0)))
    def test_alternative_but_not_associative(self):
        for _ in range(100):
            a,b = rand_oct(), rand_oct()
            self.assertTrue(((a*a)*b).close(a*(a*b)))   # left alternative
            self.assertTrue(((b*a)*a).close(b*(a*a)))   # right alternative
        e1,e2,e4 = Oct.basis(1),Oct.basis(2),Oct.basis(4)
        self.assertFalse(associator(e1,e2,e4).close(Oct.of(0,0,0,0,0,0,0,0)))
    def test_noncommutative(self):
        self.assertFalse((Oct.basis(1)*Oct.basis(2)).close(Oct.basis(2)*Oct.basis(1)))
    def test_fano_lines_seven_triads(self):
        lines = fano_lines()
        self.assertEqual(len(lines), 7)
        # each imaginary unit lies on exactly 3 lines
        for i in range(1,8):
            self.assertEqual(sum(1 for l in lines if i in l[:3]), 3)
    def test_quaternion_subalgebra_is_associative(self):
        # e0..e3 embed H: associativity holds inside, fails only across e4..
        for _ in range(50):
            a,b,c = [Oct(tuple(rng.uniform(-1,1) for _ in range(4))+(0,0,0,0))
                     for _ in range(3)]
            self.assertTrue(associator(a,b,c).close(Oct.of(*[0]*8)))

class CanonicalisationProbe(unittest.TestCase):
    def test_g2_canonical_form_destroys_information(self):
        a = Oct.of(0.5, 1,0,0,0,0,0,0)
        b = Oct.of(0.5, 0,0,0,0,0,0,1)   # entirely different facet profile
        self.assertTrue(a.g2_canonical().close(b.g2_canonical()))
        self.assertFalse(a.close(b))
    def test_merge_is_order_and_parenthesisation_dependent(self):
        recs = [encode_record({"authority":.9,"graph":.8,"vector":.2}),
                encode_record({"authority":.7,"relational":.9,"temporal":.4}),
                encode_record({"authority":.8,"provenance":.6,"quality":.9})]
        left  = merge(merge(recs[0],recs[1]),recs[2])
        right = merge(recs[0],merge(recs[1],recs[2]))
        self.assertFalse(left.close(right))          # replay order changes result
        self.assertFalse(merge(recs[0],recs[1]).close(merge(recs[1],recs[0])))
    def test_encoding_collides_distinct_records(self):
        # identity/provenance strings, graph topology, tuple values and the
        # embedding itself are not in the 8 scores: distinct records collide.
        r1 = {"authority":.9,"graph":.5,"vector":.5,"entity":"host-a"}
        r2 = {"authority":.9,"graph":.5,"vector":.5,"entity":"host-b"}
        self.assertTrue(encode_record(r1).close(encode_record(r2)))
    def test_sum_merge_is_the_only_canonical_one_and_it_is_just_R8(self):
        a,b,c = rand_oct(),rand_oct(),rand_oct()
        self.assertTrue(((a+b)+c).close(a+(b+c)))
        self.assertTrue((a+b).close(b+a))  # addition: vector space, no octonions needed

class CliffordAlternative(unittest.TestCase):
    def test_cl3_associative_graded(self):
        rng2 = random.Random(7)
        for _ in range(100):
            a,b,c = [Cl3(tuple(rng2.uniform(-1,1) for _ in range(8))) for _ in range(3)]
            self.assertTrue(((a*b)*c).close(a*(b*c)))   # merge parenthesisation-free
        g = Cl3.blade(0b001,2).grades()
        self.assertEqual(g[1], (2.0,0.0,0.0))           # grade = canonical slot type

if __name__ == "__main__":
    unittest.main()
