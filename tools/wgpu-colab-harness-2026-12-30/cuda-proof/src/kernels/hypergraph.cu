// Hypergraph traversal closure — CUDA twin of the WGSL shader
// (wgpu-proof/src/shaders/hypergraph.wgsl), itself the GPU twin of
// the CPU oracle.
//
// Reachability over hyperedges: a node is reached when it is a seed
// or shares a hyperedge with a reached node. The host drives rounds
// of two kernel launches until the reached count stops changing
// (the same fixed-point semantics as the oracle):
//
//   propagate_nodes: reached_out[i] = reached_in[i]        (carry-over)
//   propagate_edges: for each hyperedge, if any member is reached in
//                    reached_in, mark every member in reached_out.
//
// All writes are the value 1, so concurrent writes to the same node
// are benign and the result is deterministic. Integer kernel: the
// final reached set must equal the oracle's EXACTLY.
//
// Block size 64, mirroring the WGSL @workgroup_size(64).
// Compiled at runtime by NVRTC (see src/cuda.rs) — no nvcc build
// dependency.

extern "C" __global__ void propagate_nodes(const unsigned int *reached_in,
                                           unsigned int *reached_out,
                                           unsigned int node_count) {
    unsigned int i = blockIdx.x * blockDim.x + threadIdx.x;
    if (i < node_count) {
        reached_out[i] = reached_in[i];
    }
}

extern "C" __global__ void propagate_edges(const unsigned int *offsets,
                                           const unsigned int *members,
                                           const unsigned int *reached_in,
                                           unsigned int *reached_out,
                                           unsigned int edge_count) {
    unsigned int e = blockIdx.x * blockDim.x + threadIdx.x;
    if (e >= edge_count) {
        return;
    }
    unsigned int start = offsets[e];
    unsigned int end = offsets[e + 1];
    bool any = false;
    for (unsigned int i = start; i < end; i++) {
        if (reached_in[members[i]] == 1u) {
            any = true;
            break;
        }
    }
    if (any) {
        for (unsigned int i = start; i < end; i++) {
            reached_out[members[i]] = 1u;
        }
    }
}
