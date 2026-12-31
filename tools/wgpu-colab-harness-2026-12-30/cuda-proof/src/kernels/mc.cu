// Monte Carlo path batching — CUDA twin of the WGSL shader
// (wgpu-proof/src/shaders/mc.wgsl), itself the GPU twin of the
// estate `mc_chunk`.
//
// One thread per chunk (grid = n_chunks blocks of 1 thread — the
// exact analogue of the WGSL @workgroup_size(1) dispatch). The
// thread replays the chunk's exact xorshift64 sequence: seeded
// (MC_SEED_BASE + chunk) and XORed with MC_SEED_XOR, exactly as the
// CPU oracle. CUDA C has native 64-bit integers, so where the WGSL
// kernel emulates a u64 as two u32 lanes, this kernel uses
// `unsigned long long` directly — the sequence of states is the
// same. The uniform draw takes the top 24 bits into f32 (the CPU
// takes the top 53 bits into f64) — that f32 conversion is why this
// kernel's determinism class is TOLERANCE, recorded in the crate
// docs, not bit-identical.
//
// Antithetic pairing and per-pair accumulation order match the CPU
// kernel operation for operation.
//
// Compiled at runtime by NVRTC (see src/cuda.rs) — no nvcc build
// dependency.

struct McParams {
    unsigned int paths_per_chunk;
    unsigned int util_len;
    unsigned int seed_base_lo;
    unsigned int seed_xor_hi;
    unsigned int seed_xor_lo;
    unsigned int chunks;
    unsigned int _pad0;
    unsigned int _pad1;
};

__device__ unsigned long long xs_next(unsigned long long *state) {
    unsigned long long s = *state;
    s ^= s << 13;
    s ^= s >> 7;
    s ^= s << 17;
    *state = s;
    return s;
}

__device__ float next_f32(unsigned long long *state) {
    unsigned long long s = xs_next(state);
    // Top 24 bits of the 64-bit state = state >> 40 (the WGSL kernel
    // takes its high lane >> 8; same bits).
    return (float)(s >> 40) / 16777216.0f;
}

extern "C" __global__ void mc_chunk_kernel(const float *util,
                                           const McParams *params,
                                           float *partials) {
    unsigned int chunk = blockIdx.x * blockDim.x + threadIdx.x;
    if (chunk >= params->chunks) {
        return;
    }
    unsigned long long seed_lo =
        (unsigned long long)(params->seed_xor_lo ^
                             (params->seed_base_lo + chunk));
    unsigned long long state =
        ((unsigned long long)params->seed_xor_hi << 32) | seed_lo;
    float total = 0.0f;
    unsigned int pairs = params->paths_per_chunk / 2u;
    for (unsigned int p = 0; p < pairs; p++) {
        float acc = 0.0f;
        float acc_anti = 0.0f;
        for (unsigned int i = 0; i < params->util_len; i++) {
            float r = next_f32(&state);
            float u = util[i];
            acc += u * r;
            acc_anti += u * (1.0f - r);
        }
        total += (acc + acc_anti) * 0.5f;
    }
    partials[chunk] = total;
}
