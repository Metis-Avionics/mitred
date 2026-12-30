//! wgpu runner for the two proof kernels.
//!
//! Honesty rules enforced here:
//! - No adapter at all -> `GpuAttempt::NoGpu` with the reason named.
//! - A CPU/software adapter (llvmpipe, SwiftShader) -> `NoGpu`. A CPU
//!   rasteriser running the shader is not GPU evidence.
//! - There is NO silent CPU fallback path in this module: the CPU
//!   oracle lives in the crate root and is only ever a comparison
//!   target, never a substitute result.

use std::time::Instant;

use wgpu::util::DeviceExt;

use crate::{AdapterDiag, Hypergraph, MC_CHUNK_PATHS, MC_SEED_BASE, MC_SEED_XOR, MC_TOTAL_PATHS};

const MC_SHADER: &str = include_str!("shaders/mc.wgsl");
const HYPER_SHADER: &str = include_str!("shaders/hypergraph.wgsl");

pub struct GpuResults {
    /// Every adapter wgpu enumerated, selected or not.
    pub adapters: Vec<AdapterDiag>,
    pub adapter_name: String,
    pub adapter_backend: String,
    pub adapter_device_type: String,
    pub mc_partials: Vec<f32>,
    pub mc_ms: f64,
    pub hyper_reached: Vec<bool>,
    pub hyper_rounds: usize,
    pub hyper_ms: f64,
}

pub enum GpuAttempt {
    Ran(Box<GpuResults>),
    NoGpu {
        reason: String,
        /// Every adapter wgpu enumerated before giving up — the
        /// verdict file carries this so a NO_GPU is self-explaining.
        adapters: Vec<AdapterDiag>,
    },
}

/// Byte encoding for buffer uploads, built with safe `to_le_bytes`
/// calls (the crate is `#![forbid(unsafe_code)]`, so no transmutes).
fn bytes_of_u32(data: &[u32]) -> Vec<u8> {
    let mut v = Vec::with_capacity(data.len() * 4);
    for x in data {
        v.extend_from_slice(&x.to_le_bytes());
    }
    v
}

fn bytes_of_f32(data: &[f32]) -> Vec<u8> {
    let mut v = Vec::with_capacity(data.len() * 4);
    for x in data {
        v.extend_from_slice(&x.to_le_bytes());
    }
    v
}

fn make_buffer(
    device: &wgpu::Device,
    label: &str,
    contents: &[u8],
    usage: wgpu::BufferUsages,
) -> wgpu::Buffer {
    device.create_buffer_init(&wgpu::util::BufferInitDescriptor {
        label: Some(label),
        contents,
        usage,
    })
}

fn readback_f32(
    device: &wgpu::Device,
    queue: &wgpu::Queue,
    src: &wgpu::Buffer,
    count: usize,
) -> Vec<f32> {
    let size = (count * 4) as u64;
    let staging = device.create_buffer(&wgpu::BufferDescriptor {
        label: Some("readback-f32"),
        size,
        usage: wgpu::BufferUsages::MAP_READ | wgpu::BufferUsages::COPY_DST,
        mapped_at_creation: false,
    });
    let mut encoder = device.create_command_encoder(&wgpu::CommandEncoderDescriptor {
        label: Some("readback-encoder"),
    });
    encoder.copy_buffer_to_buffer(src, 0, &staging, 0, size);
    queue.submit(Some(encoder.finish()));
    let slice = staging.slice(..);
    let (tx, rx) = std::sync::mpsc::channel();
    slice.map_async(wgpu::MapMode::Read, move |r| {
        let _ = tx.send(r);
    });
    device.poll(wgpu::Maintain::Wait);
    rx.recv()
        .expect("map_async callback channel closed")
        .expect("buffer map failed");
    let data = slice.get_mapped_range();
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        out.push(f32::from_le_bytes([
            data[i * 4],
            data[i * 4 + 1],
            data[i * 4 + 2],
            data[i * 4 + 3],
        ]));
    }
    drop(data);
    staging.unmap();
    out
}

fn readback_u32(
    device: &wgpu::Device,
    queue: &wgpu::Queue,
    src: &wgpu::Buffer,
    count: usize,
) -> Vec<u32> {
    let size = (count * 4) as u64;
    let staging = device.create_buffer(&wgpu::BufferDescriptor {
        label: Some("readback-u32"),
        size,
        usage: wgpu::BufferUsages::MAP_READ | wgpu::BufferUsages::COPY_DST,
        mapped_at_creation: false,
    });
    let mut encoder = device.create_command_encoder(&wgpu::CommandEncoderDescriptor {
        label: Some("readback-encoder"),
    });
    encoder.copy_buffer_to_buffer(src, 0, &staging, 0, size);
    queue.submit(Some(encoder.finish()));
    let slice = staging.slice(..);
    let (tx, rx) = std::sync::mpsc::channel();
    slice.map_async(wgpu::MapMode::Read, move |r| {
        let _ = tx.send(r);
    });
    device.poll(wgpu::Maintain::Wait);
    rx.recv()
        .expect("map_async callback channel closed")
        .expect("buffer map failed");
    let data = slice.get_mapped_range();
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        out.push(u32::from_le_bytes([
            data[i * 4],
            data[i * 4 + 1],
            data[i * 4 + 2],
            data[i * 4 + 3],
        ]));
    }
    drop(data);
    staging.unmap();
    out
}

/// Attempt the GPU run. Never panics on adapter absence; every
/// failure to obtain a real GPU is a named `NoGpu` outcome.
pub fn run_gpu(util: &[f64], graph: &Hypergraph, seeds: &[u32]) -> GpuAttempt {
    pollster::block_on(run_gpu_async(util, graph, seeds))
}

async fn run_gpu_async(util: &[f64], graph: &Hypergraph, seeds: &[u32]) -> GpuAttempt {
    let instance = wgpu::Instance::new(&wgpu::InstanceDescriptor {
        backends: wgpu::Backends::all(),
        ..Default::default()
    });
    // Enumerate ALL adapters and pick a real GPU if one exists: on
    // Colab a T4 can coexist with llvmpipe, and a naive request could
    // land on the software adapter. Every enumerated adapter is
    // considered; CPU/software adapters are only ever a NO_GPU
    // reason, never a selection.
    let all = instance.enumerate_adapters(wgpu::Backends::all());
    // Adapter enumeration diagnostics: print and record EVERY
    // adapter wgpu sees (name, backend, device type) so the proof
    // log and the verdict file explain themselves — in particular a
    // NO_GPU verdict shows whether a real GPU was invisible to wgpu
    // (e.g. Vulkan ICD missing) or simply absent.
    let adapters: Vec<AdapterDiag> = all
        .iter()
        .map(|a| {
            let i = a.get_info();
            AdapterDiag {
                name: i.name.clone(),
                backend: format!("{:?}", i.backend),
                device_type: format!("{:?}", i.device_type),
            }
        })
        .collect();
    println!("wgpu enumerated {} adapter(s):", adapters.len());
    for (idx, a) in adapters.iter().enumerate() {
        println!(
            "  adapter[{idx}]: {} (backend {}, device_type {})",
            a.name, a.backend, a.device_type
        );
    }
    let adapter = match all
        .iter()
        .find(|a| a.get_info().device_type != wgpu::DeviceType::Cpu)
    {
        Some(a) => (*a).clone(),
        None => {
            let names: Vec<String> = adapters
                .iter()
                .map(|a| format!("{} ({}, {})", a.name, a.backend, a.device_type))
                .collect();
            return GpuAttempt::NoGpu {
                reason: format!(
                    "no real GPU adapter among {} enumerated adapter(s): [{}]; \
                     CPU/software adapters are not GPU evidence",
                    all.len(),
                    names.join("; ")
                ),
                adapters,
            };
        }
    };
    let info = adapter.get_info();
    let adapter_name = info.name.clone();
    let adapter_backend = format!("{:?}", info.backend);
    let adapter_device_type = format!("{:?}", info.device_type);
    if info.device_type == wgpu::DeviceType::Cpu {
        return GpuAttempt::NoGpu {
            reason: format!(
                "only adapter is a CPU/software adapter ({adapter_name}, {adapter_backend}); \
                 a software rasteriser is not GPU evidence"
            ),
            adapters,
        };
    }
    let (device, queue) = match adapter
        .request_device(
            &wgpu::DeviceDescriptor {
                label: Some("wgpu-proof device"),
                required_features: wgpu::Features::empty(),
                required_limits: wgpu::Limits::downlevel_defaults(),
                memory_hints: wgpu::MemoryHints::Performance,
            },
            None,
        )
        .await
    {
        Ok(pair) => pair,
        Err(e) => {
            return GpuAttempt::NoGpu {
                reason: format!("adapter {adapter_name} present but request_device failed: {e}"),
                adapters,
            };
        }
    };

    // ---------------- Kernel 1: Monte Carlo ----------------
    let util_f32: Vec<f32> = util.iter().map(|&u| u as f32).collect();
    let n_chunks = MC_TOTAL_PATHS.div_ceil(MC_CHUNK_PATHS);
    let params: [u32; 8] = [
        MC_CHUNK_PATHS as u32,
        util.len() as u32,
        MC_SEED_BASE as u32,
        (MC_SEED_XOR >> 32) as u32,
        (MC_SEED_XOR & 0xFFFF_FFFF) as u32,
        0,
        0,
        0,
    ];
    let mc_module = device.create_shader_module(wgpu::ShaderModuleDescriptor {
        label: Some("mc shader"),
        source: wgpu::ShaderSource::Wgsl(MC_SHADER.into()),
    });
    let mc_pipeline = device.create_compute_pipeline(&wgpu::ComputePipelineDescriptor {
        label: Some("mc pipeline"),
        layout: None,
        module: &mc_module,
        entry_point: Some("main"),
        compilation_options: wgpu::PipelineCompilationOptions::default(),
        cache: None,
    });
    let mc_util_buf = make_buffer(
        &device,
        "mc util",
        &bytes_of_f32(&util_f32),
        wgpu::BufferUsages::STORAGE,
    );
    let mc_params_buf = make_buffer(
        &device,
        "mc params",
        &bytes_of_u32(&params),
        wgpu::BufferUsages::STORAGE,
    );
    let mc_out_buf = device.create_buffer(&wgpu::BufferDescriptor {
        label: Some("mc partials"),
        size: (n_chunks * 4) as u64,
        usage: wgpu::BufferUsages::STORAGE | wgpu::BufferUsages::COPY_SRC,
        mapped_at_creation: false,
    });
    let mc_bind = device.create_bind_group(&wgpu::BindGroupDescriptor {
        label: Some("mc bind group"),
        layout: &mc_pipeline.get_bind_group_layout(0),
        entries: &[
            wgpu::BindGroupEntry {
                binding: 0,
                resource: mc_util_buf.as_entire_binding(),
            },
            wgpu::BindGroupEntry {
                binding: 1,
                resource: mc_params_buf.as_entire_binding(),
            },
            wgpu::BindGroupEntry {
                binding: 2,
                resource: mc_out_buf.as_entire_binding(),
            },
        ],
    });
    let t0 = Instant::now();
    {
        let mut encoder = device.create_command_encoder(&wgpu::CommandEncoderDescriptor {
            label: Some("mc encoder"),
        });
        {
            let mut pass = encoder.begin_compute_pass(&wgpu::ComputePassDescriptor {
                label: Some("mc pass"),
                timestamp_writes: None,
            });
            pass.set_pipeline(&mc_pipeline);
            pass.set_bind_group(0, &mc_bind, &[]);
            pass.dispatch_workgroups(n_chunks as u32, 1, 1);
        }
        queue.submit(Some(encoder.finish()));
        device.poll(wgpu::Maintain::Wait);
    }
    let mc_ms = t0.elapsed().as_secs_f64() * 1e3;
    let mc_partials = readback_f32(&device, &queue, &mc_out_buf, n_chunks);

    // ---------------- Kernel 2: hypergraph closure ----------------
    let hyper_module = device.create_shader_module(wgpu::ShaderModuleDescriptor {
        label: Some("hypergraph shader"),
        source: wgpu::ShaderSource::Wgsl(HYPER_SHADER.into()),
    });
    let nodes_pipeline = device.create_compute_pipeline(&wgpu::ComputePipelineDescriptor {
        label: Some("hyper nodes pipeline"),
        layout: None,
        module: &hyper_module,
        entry_point: Some("propagate_nodes"),
        compilation_options: wgpu::PipelineCompilationOptions::default(),
        cache: None,
    });
    let edges_pipeline = device.create_compute_pipeline(&wgpu::ComputePipelineDescriptor {
        label: Some("hyper edges pipeline"),
        layout: None,
        module: &hyper_module,
        entry_point: Some("propagate_edges"),
        compilation_options: wgpu::PipelineCompilationOptions::default(),
        cache: None,
    });
    let offsets_buf = make_buffer(
        &device,
        "hyper offsets",
        &bytes_of_u32(&graph.offsets),
        wgpu::BufferUsages::STORAGE,
    );
    let members_buf = make_buffer(
        &device,
        "hyper members",
        &bytes_of_u32(&graph.members),
        wgpu::BufferUsages::STORAGE,
    );
    let mut seed_flags = vec![0u32; graph.node_count as usize];
    for &s in seeds {
        seed_flags[s as usize] = 1;
    }
    let buf_a = make_buffer(
        &device,
        "hyper reached A",
        &bytes_of_u32(&seed_flags),
        wgpu::BufferUsages::STORAGE | wgpu::BufferUsages::COPY_SRC | wgpu::BufferUsages::COPY_DST,
    );
    let buf_b = device.create_buffer(&wgpu::BufferDescriptor {
        label: Some("hyper reached B"),
        size: (graph.node_count as u64) * 4,
        usage: wgpu::BufferUsages::STORAGE
            | wgpu::BufferUsages::COPY_SRC
            | wgpu::BufferUsages::COPY_DST,
        mapped_at_creation: false,
    });
    // Both pipelines share one bind-group layout shape (same module
    // bindings); build one bind group per (in, out) direction against
    // each pipeline layout as required by wgpu validation.
    let make_bind =
        |layout: &wgpu::BindGroupLayout, input: &wgpu::Buffer, output: &wgpu::Buffer| {
            device.create_bind_group(&wgpu::BindGroupDescriptor {
                label: Some("hyper bind group"),
                layout,
                entries: &[
                    wgpu::BindGroupEntry {
                        binding: 0,
                        resource: offsets_buf.as_entire_binding(),
                    },
                    wgpu::BindGroupEntry {
                        binding: 1,
                        resource: members_buf.as_entire_binding(),
                    },
                    wgpu::BindGroupEntry {
                        binding: 2,
                        resource: input.as_entire_binding(),
                    },
                    wgpu::BindGroupEntry {
                        binding: 3,
                        resource: output.as_entire_binding(),
                    },
                ],
            })
        };
    let nodes_layout = nodes_pipeline.get_bind_group_layout(0);
    let edges_layout = edges_pipeline.get_bind_group_layout(0);
    let node_workgroups = graph.node_count.div_ceil(64);
    let edge_workgroups = (graph.edge_count() as u32).div_ceil(64);
    let t1 = Instant::now();
    let mut prev_count: usize = seed_flags.iter().filter(|&&f| f == 1).count();
    let mut rounds = 0usize;
    // Fixed-point loop with the oracle's round semantics: one round =
    // one full propagation from the previous round's reached set.
    let final_flags: Vec<u32> = loop {
        {
            let mut encoder = device.create_command_encoder(&wgpu::CommandEncoderDescriptor {
                label: Some("hyper encoder"),
            });
            {
                let mut pass = encoder.begin_compute_pass(&wgpu::ComputePassDescriptor {
                    label: Some("hyper pass"),
                    timestamp_writes: None,
                });
                let bind_nodes = make_bind(&nodes_layout, &buf_a, &buf_b);
                pass.set_pipeline(&nodes_pipeline);
                pass.set_bind_group(0, &bind_nodes, &[]);
                pass.dispatch_workgroups(node_workgroups, 1, 1);
                let bind_edges = make_bind(&edges_layout, &buf_a, &buf_b);
                pass.set_pipeline(&edges_pipeline);
                pass.set_bind_group(0, &bind_edges, &[]);
                pass.dispatch_workgroups(edge_workgroups, 1, 1);
            }
            encoder.copy_buffer_to_buffer(&buf_b, 0, &buf_a, 0, (graph.node_count as u64) * 4);
            queue.submit(Some(encoder.finish()));
            device.poll(wgpu::Maintain::Wait);
        }
        let flags = readback_u32(&device, &queue, &buf_a, graph.node_count as usize);
        let count = flags.iter().filter(|&&f| f == 1).count();
        if count == prev_count {
            break flags;
        }
        prev_count = count;
        rounds += 1;
        if rounds > graph.node_count as usize {
            // Cannot happen for a monotone closure on a finite graph;
            // break defensively — the exact-match check will judge.
            break flags;
        }
    };
    let hyper_ms = t1.elapsed().as_secs_f64() * 1e3;
    let hyper_reached: Vec<bool> = final_flags.iter().map(|&f| f == 1).collect();

    GpuAttempt::Ran(Box::new(GpuResults {
        adapters,
        adapter_name,
        adapter_backend,
        adapter_device_type,
        mc_partials,
        mc_ms,
        hyper_reached,
        hyper_rounds: rounds,
        hyper_ms,
    }))
}
