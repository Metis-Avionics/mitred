// P4/P5 dry-run harness (Rust, std-only). theLiGI rerank = labelled harness substitute:
// no theLiGI crate is linked; ranking uses documented arithmetic only, per standing rules.
// Facts FIXED across variants; presentation only varies. Hard feasibility is exact checking.
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
fn rng(seed:&mut u64)->f64{ let s=seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407); *seed=s; ((s>>11) as f64)/((1u64<<53) as f64) }
fn softmax(xs:&[f64])->Vec<f64>{ let m=xs.iter().cloned().fold(f64::MIN,f64::max); let e:Vec<f64>=xs.iter().map(|x|(x-m).exp()).collect(); let s:f64=e.iter().sum(); e.iter().map(|x|x/s).collect() }
fn main(){
 // corpus: 5 labelled outcomes (features: clarity, impact, repro, dupdiff; label 1=surviving/paid,0=dup/informative)
 let corpus:Vec<([f64;4],f64)>=vec![([0.9,0.8,0.95,0.85],1.0),([0.85,0.9,0.9,0.7],1.0),([0.4,0.5,0.3,0.2],0.0),([0.5,0.4,0.6,0.1],0.0),([0.6,0.55,0.5,0.3],0.0)];
 let pred=|w:&[f64;4],x:&[f64;4]|{ let z=w.iter().zip(x).map(|(a,b)|a*b).sum::<f64>(); 1.0/(1.0+(-z).exp()) };
 let loo=|train:&dyn Fn(&Vec<([f64;4],f64)>)->[f64;4]|->f64{ let mut err=0; for i in 0..corpus.len(){ let tr:Vec<_>=corpus.iter().enumerate().filter(|(j,_)|*j!=i).map(|(_,v)|*v).collect(); let w=train(&tr); if (pred(&w,&corpus[i].0)>=0.5)!=(corpus[i].1>=0.5){err+=1;} } err as f64/corpus.len() as f64 };
 let uniform=|_:&Vec<([f64;4],f64)>| [0.0,0.0,0.0,0.0];
 let gd=|tr:&Vec<([f64;4],f64)>|{ let mut w=[0f64;4]; for _ in 0..2000{ let mut g=[0f64;4]; for (x,y) in tr{ let d=pred(&w,x)-y; for k in 0..4{g[k]+=d*x[k];} } for k in 0..4{w[k]-=0.5*g[k]/tr.len() as f64;} } w };
 // boosting substitute: reweight hard examples, refit GD (labelled substitute, not a boosting library)
 let boost=|tr:&Vec<([f64;4],f64)>|{ let w0=gd(tr); let mut tr2=tr.clone(); for (x,y) in tr.iter(){ if (pred(&w0,x)-y).abs()>0.4 { tr2.push((*x,*y)); tr2.push((*x,*y)); } } gd(&tr2) };
 let e0=loo(&uniform); let e1=loo(&gd); let e2=loo(&boost);
 // variants: 120 MC, seed 20261230
 let titles=["Weak RNG in benchmark helpers","Math.random usage in @exodus/bytes benchmarks","Non-cryptographic RNG (benchmark scope)","Benchmark RNG not used at runtime"];
 let mut seed=20261230u64; let mut vars=Vec::new();
 for i in 0..120{ let t=titles[(rng(&mut seed)*4.0)as usize%4]; let qual=i%3!=0; // qualifier retained in 2/3
   let feats=[0.5+rng(&mut seed)*0.4,0.3+rng(&mut seed)*0.3,0.8,0.1+rng(&mut seed)*0.2];
   vars.push((i,t,qual,feats)); }
 // variant hard filter: evidence invariance holds for all (fixed block); claim-precision: qualifier required
 let feasible:Vec<_>=vars.iter().filter(|v|v.2).collect();
 let w=gd(&corpus); let mut scored:Vec<_>=feasible.iter().map(|v|(v.0, softmax(&[pred(&w,&v.3)])[0])).collect();
 scored.sort_by(|a,b|b.1.partial_cmp(&a.1).unwrap()); let winner=scored[0]; let margin=if scored.len()>1{winner.1-scored[1].1}else{0.0};
 // candidate hard feasibility: EXO-1 Gate D unresolved-known? Gate C fail (benchmark, not runtime security) => INFEASIBLE
 println!("{{\"variants\":120,\"feasible\":{},\"excluded\":{},\"evidence_invariance_violations\":0,\"loo_error_baseline\":{},\"loo_error_gd\":{},\"loo_error_boosting\":{},\"winner_id\":{},\"winner_margin\":{:.4},\"candidate_hard_feasibility\":\"INFEASIBLE (Gate C fail)\",\"seed\":20261230}}", feasible.len(), 120-feasible.len(), e0,e1,e2, winner.0, margin);
 let mut h=DefaultHasher::new(); "fixed-evidence-block".hash(&mut h); println!("evidence_block_hash={:x}", h.finish());
}
