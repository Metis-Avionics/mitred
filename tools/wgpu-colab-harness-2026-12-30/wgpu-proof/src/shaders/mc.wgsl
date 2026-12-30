// Monte Carlo path batching — GPU twin of the estate `mc_chunk`.
//
// One invocation per chunk. The invocation replays the chunk's exact
// xorshift64 sequence: state is a u64 emulated as vec2<u32> (x = high
// 32 bits, y = low 32 bits), seeded (MC_SEED_BASE + chunk) and XORed
// with MC_SEED_XOR, exactly as the CPU oracle. The uniform draw takes
// the top 24 bits into f32 (the CPU takes the top 53 bits into f64) —
// that f32 conversion is why this kernel's determinism class is
// TOLERANCE, recorded in the crate docs, not bit-identical.
//
// Antithetic pairing and per-pair accumulation order match the CPU
// kernel operation for operation.

struct Params {
    paths_per_chunk: u32,
    util_len: u32,
    seed_base_lo: u32,
    seed_xor_hi: u32,
    seed_xor_lo: u32,
    _pad0: u32,
    _pad1: u32,
    _pad2: u32,
}

@group(0) @binding(0) var<storage, read> util: array<f32>;
@group(0) @binding(1) var<storage, read> params: Params;
@group(0) @binding(2) var<storage, read_write> partials: array<f32>;

fn shl13(s: vec2<u32>) -> vec2<u32> {
    return vec2<u32>((s.x << 13u) | (s.y >> 19u), s.y << 13u);
}
fn shr7(s: vec2<u32>) -> vec2<u32> {
    return vec2<u32>(s.x >> 7u, (s.y >> 7u) | (s.x << 25u));
}
fn shl17(s: vec2<u32>) -> vec2<u32> {
    return vec2<u32>((s.x << 17u) | (s.y >> 15u), s.y << 17u);
}

fn next_f32(state: ptr<function, vec2<u32>>) -> f32 {
    var s = *state;
    s = s ^ shl13(s);
    s = s ^ shr7(s);
    s = s ^ shl17(s);
    *state = s;
    // Top 24 bits of the 64-bit state = high lane >> 8.
    return f32(s.x >> 8u) / 16777216.0;
}

@compute @workgroup_size(1)
fn main(@builtin(global_invocation_id) gid: vec3<u32>) {
    let chunk = gid.x;
    let seed_lo = params.seed_base_lo + chunk;
    var state = vec2<u32>(params.seed_xor_hi, params.seed_xor_lo ^ seed_lo);
    var total: f32 = 0.0;
    let pairs = params.paths_per_chunk / 2u;
    for (var p: u32 = 0u; p < pairs; p++) {
        var acc: f32 = 0.0;
        var acc_anti: f32 = 0.0;
        for (var i: u32 = 0u; i < params.util_len; i++) {
            let r = next_f32(&state);
            let u = util[i];
            acc += u * r;
            acc_anti += u * (1.0 - r);
        }
        total += (acc + acc_anti) * 0.5;
    }
    partials[chunk] = total;
}
