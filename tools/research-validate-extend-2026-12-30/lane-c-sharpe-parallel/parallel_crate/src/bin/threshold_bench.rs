//! Lane C extension measurement: serial vs Rayon timing across n for the
//! two pure-map stages (EKF, MC) and softmax, median of reps, to locate the
//! crossover where Rayon pays on THIS host (4 vCPU shared, contention-
//! labelled). Asserts bit-identity on every row.
use matchgorithm_parallel_benchmark::*;
use std::time::Instant;

fn med(mut v: Vec<f64>) -> f64 { v.sort_by(|a, b| a.partial_cmp(b).unwrap()); v[v.len() / 2] }

fn main() {
    println!("threads={}", rayon::current_num_threads());
    for &n in &[100usize, 250, 500, 1000, 2000, 4000, 8000, 16000, 50000, 200000] {
        let cs = gen_candidates(n, 42);
        let reps = if n <= 2000 { 15 } else if n <= 16000 { 9 } else { 5 };
        let (mut ts, mut tp) = (Vec::new(), Vec::new());
        for _ in 0..reps {
            let t = Instant::now(); let a = ekf_serial(&cs); ts.push(t.elapsed().as_secs_f64());
            let t = Instant::now(); let b = ekf_rayon(&cs); tp.push(t.elapsed().as_secs_f64());
            assert_eq!(a, b);
        }
        let (ms, mp) = (med(ts), med(tp));
        println!("ekf n={n:7} serial {:9.1} us rayon {:9.1} us speedup {:.2}x", ms * 1e6, mp * 1e6, ms / mp);
    }
    let util: Vec<f64> = (0..280).map(|i| (i % 17) as f64 / 17.0).collect();
    for &paths in &[8192usize, 16384, 32768, 65536, 131072, 524288, 2097152] {
        let reps = 7;
        let (mut ts, mut tp) = (Vec::new(), Vec::new());
        for _ in 0..reps {
            let t = Instant::now(); let a = mc_mean(&util, paths, false); ts.push(t.elapsed().as_secs_f64());
            let t = Instant::now(); let b = mc_mean(&util, paths, true); tp.push(t.elapsed().as_secs_f64());
            assert_eq!(a, b);
        }
        let (ms, mp) = (med(ts), med(tp));
        println!("mc paths={paths:8} serial {:9.1} us rayon {:9.1} us speedup {:.2}x", ms * 1e6, mp * 1e6, ms / mp);
    }
    for &n in &[1000usize, 4000, 8000, 16000, 50000, 200000] {
        let cs = gen_candidates(n, 7);
        let x = ekf_serial(&cs);
        let labels: Vec<u8> = cs.iter().map(|c| c.label).collect();
        let (mut ts, mut tp) = (Vec::new(), Vec::new());
        for _ in 0..5 {
            let t = Instant::now(); let a = softmax_train(&x, &labels, 10, false); ts.push(t.elapsed().as_secs_f64());
            let t = Instant::now(); let b = softmax_train(&x, &labels, 10, true); tp.push(t.elapsed().as_secs_f64());
            assert_eq!(a, b);
        }
        let (ms, mp) = (med(ts), med(tp));
        println!("softmax10ep n={n:7} serial {:9.1} us rayon {:9.1} us speedup {:.2}x", ms * 1e6, mp * 1e6, ms / mp);
    }
}
