import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from octonion_data import Oct, associator, encode_record, merge, fano_lines

e1, e2, e4 = Oct.basis(1), Oct.basis(2), Oct.basis(4)
print("fano lines (i,j,k,sign):", fano_lines())
print("(e1 e2) e4 =", (e1*e2)*e4)
print("e1 (e2 e4) =", e1*(e2*e4))
print("associator norm:", associator(e1, e2, e4).norm())

recs = [encode_record({"authority": .9, "graph": .8, "vector": .2}),
        encode_record({"authority": .7, "relational": .9, "temporal": .4}),
        encode_record({"authority": .8, "provenance": .6, "quality": .9})]
left, right = merge(merge(recs[0], recs[1]), recs[2]), merge(recs[0], merge(recs[1], recs[2]))
print("merge (a*b)*c vs a*(b*c) max coord diff:",
      max(abs(x-y) for x, y in zip(left.c, right.c)))
print("g2 canonical of graph-heavy vs quality-heavy record:",
      Oct.of(.5,1,0,0,0,0,0,0).g2_canonical().c,
      Oct.of(.5,0,0,0,0,0,0,1).g2_canonical().c)
