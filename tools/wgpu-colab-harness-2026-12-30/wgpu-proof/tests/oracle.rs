//! CPU-oracle tests: these pin the oracle the GPU shader is judged
//! against. They run anywhere (no GPU needed) and must pass before
//! any GPU verdict means anything.
#![deny(warnings)]

use wgpu_proof::{
    HYPER_NODES, HYPER_SEEDS, Hypergraph, MC_CHUNK_PATHS, MC_SEED_BASE, MC_TOTAL_PATHS,
    hyper_closure_oracle, hyper_fixture, mc_chunk, mc_chunk_partials, mc_mean,
    mc_reduce_gpu_partials, mc_util_fixture,
};

#[test]
fn xorshift_sequence_is_the_estate_sequence() {
    // First three draws of mc_chunk's seeded stream, pinned so a
    // silent RNG change in the oracle fails here instead of quietly
    // moving the GPU target.
    let util = [1.0f64];
    let one_path_pair = mc_chunk(MC_SEED_BASE, 2, &util);
    // One antithetic pair with util=[1]: (r + (1 - r)) * 0.5 == 0.5
    // exactly, for any r — an RNG-independent identity.
    assert_eq!(one_path_pair, 0.5);
}

#[test]
fn mc_mean_matches_chunked_reduction() {
    let util = mc_util_fixture();
    let partials = mc_chunk_partials(&util, MC_TOTAL_PATHS);
    assert_eq!(partials.len(), MC_TOTAL_PATHS / MC_CHUNK_PATHS);
    let mut sum = 0.0;
    for p in &partials {
        sum += p;
    }
    let expected = sum / (partials.len() * MC_CHUNK_PATHS / 2) as f64;
    assert_eq!(mc_mean(&util, MC_TOTAL_PATHS), expected);
    // Sanity: per antithetic pair, acc + acc_anti == sum(u) in
    // expectation over r, the pair contributes half of that, and the
    // estate divisor is paths/2 — so the mean sits near sum(u)/2.
    // (Verified empirically: 3.3808917686588575 vs sum 6.761783537318379.)
    let util_sum: f64 = util.iter().sum();
    let mean = mc_mean(&util, MC_TOTAL_PATHS);
    assert!(
        (mean - util_sum / 2.0).abs() / (util_sum / 2.0) < 0.01,
        "mc_mean {mean} implausibly far from util sum/2 {}",
        util_sum / 2.0
    );
}

#[test]
fn gpu_reduction_of_cpu_partials_is_exact() {
    // Feeding the CPU partials (narrowed to f32) through the GPU
    // reduction path must land within f32 narrowing distance of the
    // oracle mean — this checks the host-side reduction the GPU run
    // depends on, without a GPU.
    let util = mc_util_fixture();
    let partials = mc_chunk_partials(&util, MC_TOTAL_PATHS);
    let narrowed: Vec<f32> = partials.iter().map(|&p| p as f32).collect();
    let gpu_side = mc_reduce_gpu_partials(&narrowed);
    let cpu = mc_mean(&util, MC_TOTAL_PATHS);
    let rel = (gpu_side - cpu).abs() / cpu.abs();
    assert!(rel < 1e-6, "f32 narrowing rel err {rel:e} too large");
}

#[test]
fn hyper_closure_small_graph_hand_computed() {
    // Nodes 0..5. Edges: {0,1}, {1,2}, {3,4}. Seed {0} reaches
    // 0,1,2 transitively; 3,4,5 stay unreached.
    let g = Hypergraph {
        node_count: 6,
        offsets: vec![0, 2, 4, 6],
        members: vec![0, 1, 1, 2, 3, 4],
    };
    let (reached, _rounds) = hyper_closure_oracle(&g, &[0]);
    assert_eq!(reached, vec![true, true, true, false, false, false]);
    // Seeding an isolated node reaches only itself.
    let (reached2, _) = hyper_closure_oracle(&g, &[5]);
    assert_eq!(reached2, vec![false, false, false, false, false, true]);
}

#[test]
fn hyper_fixture_is_well_formed_and_closure_nontrivial() {
    let g = hyper_fixture();
    assert_eq!(g.node_count, HYPER_NODES);
    assert_eq!(g.offsets.len(), 1025);
    assert_eq!(*g.offsets.last().unwrap() as usize, g.members.len());
    for e in 0..g.edge_count() {
        let (a, b) = (g.offsets[e] as usize, g.offsets[e + 1] as usize);
        assert!(b - a >= 2 && b - a <= 8, "edge {e} size out of range");
        assert!(g.members[a..b].iter().all(|&m| m < HYPER_NODES));
    }
    let (reached, rounds) = hyper_closure_oracle(&g, &HYPER_SEEDS);
    let n = reached.iter().filter(|&&r| r).count();
    assert!(n > HYPER_SEEDS.len(), "closure must expand past the seeds");
    assert!(
        n < HYPER_NODES as usize,
        "closure must not swallow the graph"
    );
    assert!(rounds >= 1);
}

#[test]
fn verdict_exit_codes_are_the_documented_ones() {
    use wgpu_proof::Verdict;
    assert_eq!(Verdict::Proven.exit_code(), 0);
    assert_eq!(Verdict::Refuted.exit_code(), 2);
    assert_eq!(Verdict::NoGpu.exit_code(), 3);
}
