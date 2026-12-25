//! Fixture speedup: 32 silent loopback listeners, 200ms banner wait.
//! Serial (concurrency 1) vs Rayon (4 threads), identical shape check.
use mitred_native::connect_scan::{scan, scan_rayon};
use std::net::{SocketAddr, TcpListener};
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};
fn main() {
    let mut addrs: Vec<SocketAddr> = Vec::new();
    let mut keep = Vec::new();
    for _ in 0..32 {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        addrs.push(l.local_addr().unwrap());
        keep.push(l);
    }
    let cancel = AtomicBool::new(false);
    let t = Instant::now();
    let serial = scan(&addrs, Duration::from_millis(200), 1, &cancel).unwrap();
    let serial_ms = t.elapsed().as_millis();
    let t = Instant::now();
    let parallel = scan_rayon(&addrs, Duration::from_millis(200), 4, &cancel).unwrap();
    let parallel_ms = t.elapsed().as_millis();
    let shape = |r: &mitred_native::connect_scan::ConnectScan| {
        r.probes
            .iter()
            .map(|p| (p.addr.clone(), format!("{:?}", p.status)))
            .collect::<Vec<_>>()
    };
    assert_eq!(shape(&serial), shape(&parallel));
    println!(
        "serial_ms={serial_ms} rayon4_ms={parallel_ms} speedup={:.2}x probes={} shape_identical=true",
        serial_ms as f64 / parallel_ms.max(1) as f64,
        parallel.probes.len()
    );
}
