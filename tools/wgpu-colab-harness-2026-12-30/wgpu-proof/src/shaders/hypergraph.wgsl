// Hypergraph traversal closure — GPU twin of the CPU oracle.
//
// Reachability over hyperedges: a node is reached when it is a seed
// or shares a hyperedge with a reached node. The host drives rounds
// of two dispatches until the reached count stops changing (the same
// fixed-point semantics as the oracle):
//
//   propagate_nodes: reached_out[i] = reached_in[i]        (carry-over)
//   propagate_edges: for each hyperedge, if any member is reached in
//                    reached_in, mark every member in reached_out.
//
// All writes are the value 1, so concurrent writes to the same node
// are benign and the result is deterministic. Integer kernel: the
// final reached set must equal the oracle's EXACTLY.

@group(0) @binding(0) var<storage, read> offsets: array<u32>;
@group(0) @binding(1) var<storage, read> members: array<u32>;
@group(0) @binding(2) var<storage, read> reached_in: array<u32>;
@group(0) @binding(3) var<storage, read_write> reached_out: array<u32>;

@compute @workgroup_size(64)
fn propagate_nodes(@builtin(global_invocation_id) gid: vec3<u32>) {
    let i = gid.x;
    if (i < arrayLength(&reached_in)) {
        reached_out[i] = reached_in[i];
    }
}

@compute @workgroup_size(64)
fn propagate_edges(@builtin(global_invocation_id) gid: vec3<u32>) {
    let e = gid.x;
    let edge_count = arrayLength(&offsets) - 1u;
    if (e >= edge_count) {
        return;
    }
    let start = offsets[e];
    let end = offsets[e + 1u];
    var any = false;
    for (var i = start; i < end; i++) {
        if (reached_in[members[i]] == 1u) {
            any = true;
            break;
        }
    }
    if (any) {
        for (var i = start; i < end; i++) {
            reached_out[members[i]] = 1u;
        }
    }
}
