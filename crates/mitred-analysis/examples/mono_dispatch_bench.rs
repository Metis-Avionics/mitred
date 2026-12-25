//! Round-five lane B bounded monomorphisation experiment:
//! dyn Trait vs generic (monomorphised) vs enum dispatch, for
//! (a) a trivial op — upper bound on dispatch benefit, and
//! (b) a heavy op (~200 hash rounds) standing in for per-request
//! service-boundary work (flows FlowOperation, ext-host
//! BridgeExecutor, store DataAccess are Arc<dyn _> boundaries).
//! Runtime seed + dependent accumulator defeat const-evaluation
//! (first attempt measured 0.00 ns/call for generic: invalid,
//! discarded). Usage: mono_dispatch_bench [seed]
use std::hint::black_box;
use std::sync::Arc;
use std::time::Instant;

trait Op: Send + Sync {
    fn apply(&self, x: u64) -> u64;
    fn apply_heavy(&self, x: u64) -> u64 {
        let mut h = x ^ self.apply(x);
        for i in 0..200u64 {
            h ^= h << 13;
            h ^= h >> 7;
            h = h.wrapping_mul(0x9e37_79b9_7f4a_7c15 ^ i);
        }
        h
    }
}

macro_rules! ops {
    ($($name:ident => $k:expr),*) => {$(
        struct $name(u64);
        impl Op for $name {
            fn apply(&self, x: u64) -> u64 {
                x.wrapping_mul($k).rotate_left(7) ^ $k ^ self.0
            }
        }
    )*};
}
ops!(O0=>3, O1=>5, O2=>7, O3=>11, O4=>13, O5=>17, O6=>19, O7=>23,
     O8=>29, O9=>31, O10=>37, O11=>41, O12=>43, O13=>47, O14=>53, O15=>59);

enum AnyOp {
    O0(O0),
    O1(O1),
    O2(O2),
    O3(O3),
    O4(O4),
    O5(O5),
    O6(O6),
    O7(O7),
    O8(O8),
    O9(O9),
    O10(O10),
    O11(O11),
    O12(O12),
    O13(O13),
    O14(O14),
    O15(O15),
}
impl Op for AnyOp {
    fn apply(&self, x: u64) -> u64 {
        match self {
            AnyOp::O0(o) => o.apply(x),
            AnyOp::O1(o) => o.apply(x),
            AnyOp::O2(o) => o.apply(x),
            AnyOp::O3(o) => o.apply(x),
            AnyOp::O4(o) => o.apply(x),
            AnyOp::O5(o) => o.apply(x),
            AnyOp::O6(o) => o.apply(x),
            AnyOp::O7(o) => o.apply(x),
            AnyOp::O8(o) => o.apply(x),
            AnyOp::O9(o) => o.apply(x),
            AnyOp::O10(o) => o.apply(x),
            AnyOp::O11(o) => o.apply(x),
            AnyOp::O12(o) => o.apply(x),
            AnyOp::O13(o) => o.apply(x),
            AnyOp::O14(o) => o.apply(x),
            AnyOp::O15(o) => o.apply(x),
        }
    }
}

#[inline(never)]
fn run_generic<T: Op>(op: &T, n: u64, heavy: bool) -> u64 {
    let mut acc = black_box(0x1234_5678_9abc_def0u64);
    for i in 0..n {
        acc = if heavy {
            op.apply_heavy(acc ^ i)
        } else {
            op.apply(acc ^ i)
        };
    }
    acc
}
#[inline(never)]
fn run_dyn(op: &dyn Op, n: u64, heavy: bool) -> u64 {
    let mut acc = black_box(0x1234_5678_9abc_def0u64);
    for i in 0..n {
        acc = if heavy {
            op.apply_heavy(acc ^ i)
        } else {
            op.apply(acc ^ i)
        };
    }
    acc
}
#[inline(never)]
fn run_registry_dyn(ops: &[Arc<dyn Op>], n: u64, heavy: bool) -> u64 {
    let mut acc = black_box(0x1234_5678_9abc_def0u64);
    for i in 0..n {
        let op = &ops[(i as usize) & 15];
        acc = if heavy {
            op.apply_heavy(acc ^ i)
        } else {
            op.apply(acc ^ i)
        };
    }
    acc
}
#[inline(never)]
fn run_registry_enum(ops: &[AnyOp], n: u64, heavy: bool) -> u64 {
    let mut acc = black_box(0x1234_5678_9abc_def0u64);
    for i in 0..n {
        let op = &ops[(i as usize) & 15];
        acc = if heavy {
            op.apply_heavy(acc ^ i)
        } else {
            op.apply(acc ^ i)
        };
    }
    acc
}

fn bench(label: &str, n: u64, mut f: impl FnMut() -> u64) {
    let mut best = f64::MAX;
    let mut out = 0;
    for _ in 0..5 {
        let t = Instant::now();
        out = black_box(f());
        best = best.min(t.elapsed().as_secs_f64());
    }
    println!(
        "{label:<28} {:>9.2} ns/call  out={out:016x}",
        best * 1e9 / n as f64
    );
}

fn main() {
    let seed: u64 = std::env::args()
        .nth(1)
        .and_then(|a| a.parse().ok())
        .unwrap_or(42);
    let n = black_box(20_000_000u64);
    let heavy_n = black_box(500_000u64);
    let arc: Arc<dyn Op> = Arc::new(O3(seed));
    let registry: Vec<Arc<dyn Op>> = vec![
        Arc::new(O0(seed)),
        Arc::new(O1(seed)),
        Arc::new(O2(seed)),
        Arc::new(O3(seed)),
        Arc::new(O4(seed)),
        Arc::new(O5(seed)),
        Arc::new(O6(seed)),
        Arc::new(O7(seed)),
        Arc::new(O8(seed)),
        Arc::new(O9(seed)),
        Arc::new(O10(seed)),
        Arc::new(O11(seed)),
        Arc::new(O12(seed)),
        Arc::new(O13(seed)),
        Arc::new(O14(seed)),
        Arc::new(O15(seed)),
    ];
    let enums = vec![
        AnyOp::O0(O0(seed)),
        AnyOp::O1(O1(seed)),
        AnyOp::O2(O2(seed)),
        AnyOp::O3(O3(seed)),
        AnyOp::O4(O4(seed)),
        AnyOp::O5(O5(seed)),
        AnyOp::O6(O6(seed)),
        AnyOp::O7(O7(seed)),
        AnyOp::O8(O8(seed)),
        AnyOp::O9(O9(seed)),
        AnyOp::O10(O10(seed)),
        AnyOp::O11(O11(seed)),
        AnyOp::O12(O12(seed)),
        AnyOp::O13(O13(seed)),
        AnyOp::O14(O14(seed)),
        AnyOp::O15(O15(seed)),
    ];
    println!("-- trivial op (dispatch upper bound) --");
    bench("generic monomorphised", n, || {
        run_generic(&O3(seed), n, false)
    });
    bench("dyn &dyn Op", n, || run_dyn(&O3(seed), n, false));
    bench("Arc<dyn Op>", n, || run_dyn(&*arc, n, false));
    bench("registry Arc<dyn> x16", n, || {
        run_registry_dyn(&registry, n, false)
    });
    bench("registry enum x16", n, || {
        run_registry_enum(&enums, n, false)
    });
    println!("-- heavy op ~200 hash rounds (service-boundary stand-in) --");
    bench("generic monomorphised", heavy_n, || {
        run_generic(&O3(seed), heavy_n, true)
    });
    bench("Arc<dyn Op>", heavy_n, || run_dyn(&*arc, heavy_n, true));
    bench("registry Arc<dyn> x16", heavy_n, || {
        run_registry_dyn(&registry, heavy_n, true)
    });
    bench("registry enum x16", heavy_n, || {
        run_registry_enum(&enums, heavy_n, true)
    });
}
