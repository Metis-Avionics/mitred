//! Native TCP connect-scan lane — the comparator that wins standalone
//! against Crossfyre Doorward (proof 2026-12-25, see
//! `crossfyre-remaining-proof-2026-12-25/lanes/doorward.md`).
//!
//! Std-only, loopback IP literals only, fail-closed scope, bounded
//! probes/concurrency, deterministic sorted output, per-port
//! open/closed/filtered/error preserved (closed is never suppressed),
//! banner-derived service hint (never a port-number table), and
//! cooperative cancellation between probes with each connect bounded
//! by `connect_timeout`. No daemon, no database, no container: this
//! runs inside the standalone mitred binary.

use crate::NativeError;
use serde::{Deserialize, Serialize};
use std::io::Read;
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// Hard cap on probes per scan (targets x ports), checked before egress.
pub const MAX_PROBES: usize = 4096;
/// Hard cap on concurrent probes.
pub const MAX_CONCURRENCY: usize = 64;

/// Per-port outcome. Distinct states stay distinct: a refusal is
/// `Closed`, a timeout is `Filtered`, anything else is `Error` with
/// its reason — never conflated (the Doorward DNS->filtered and
/// error->closed conflations are the counterexample).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PortStatus {
    Open,
    Closed,
    Filtered,
    Error(String),
}

/// One probed port, evidence-complete.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortProbe {
    pub addr: String,
    pub status: PortStatus,
    /// Passive banner (<=512 bytes read, trimmed, <=200 chars), if any.
    pub banner: Option<String>,
    /// Service hint derived from the banner only; `unknown` when the
    /// banner says nothing. Port number is never evidence of service.
    pub service_hint: String,
    pub latency_ms: u64,
}

/// Banner-prefix service hints. Deliberately tiny: real fingerprinting
/// is the Toolmark lane's job; this only refuses to misname by port.
#[must_use]
pub fn service_hint(banner: Option<&str>) -> &'static str {
    let Some(b) = banner else { return "unknown" };
    let b = b.trim();
    if b.starts_with("SSH-") {
        "ssh"
    } else if b.starts_with("HTTP/") {
        "http"
    } else if b.starts_with("220") && b.to_ascii_lowercase().contains("smtp") {
        "smtp"
    } else if b.starts_with("220") {
        "ftp-or-smtp"
    } else if b.starts_with("+OK") {
        "pop3"
    } else if b.starts_with("* OK") {
        "imap"
    } else {
        "unknown"
    }
}

fn authorise(addrs: &[SocketAddr]) -> Result<(), NativeError> {
    if addrs.is_empty() {
        return Err(NativeError::Malformed("connect-scan: no targets".into()));
    }
    if addrs.len() > MAX_PROBES {
        return Err(NativeError::Malformed(format!(
            "connect-scan: {} probes exceeds cap {MAX_PROBES}; refused before egress",
            addrs.len()
        )));
    }
    for addr in addrs {
        if !addr.ip().is_loopback() {
            return Err(NativeError::NonLoopbackHost(addr.ip().to_string()));
        }
        if addr.port() == 0 {
            return Err(NativeError::Malformed(format!(
                "connect-scan: port 0 in {addr} refused"
            )));
        }
    }
    Ok(())
}

/// Probe one loopback address: connect, passive banner read (half the
/// timeout), honest status. Caller scope is checked by [`scan`];
/// direct callers get the same loopback refusal here.
pub fn probe(addr: SocketAddr, timeout: Duration) -> Result<PortProbe, NativeError> {
    authorise(&[addr])?;
    let start = Instant::now();
    let latency = || u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    match TcpStream::connect_timeout(&addr, timeout) {
        Ok(mut stream) => {
            let mut banner = None;
            let _ = stream.set_read_timeout(Some(timeout / 2));
            let mut buf = [0u8; 512];
            if let Ok(n) = stream.read(&mut buf)
                && n > 0
            {
                let text: String = String::from_utf8_lossy(&buf[..n])
                    .trim()
                    .chars()
                    .take(200)
                    .collect();
                if !text.is_empty() {
                    banner = Some(text);
                }
            }
            Ok(PortProbe {
                addr: addr.to_string(),
                status: PortStatus::Open,
                service_hint: service_hint(banner.as_deref()).to_string(),
                banner,
                latency_ms: latency(),
            })
        }
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => Ok(PortProbe {
            addr: addr.to_string(),
            status: PortStatus::Closed,
            banner: None,
            service_hint: "unknown".into(),
            latency_ms: latency(),
        }),
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
            ) =>
        {
            Ok(PortProbe {
                addr: addr.to_string(),
                status: PortStatus::Filtered,
                banner: None,
                service_hint: "unknown".into(),
                latency_ms: latency(),
            })
        }
        Err(e) => Ok(PortProbe {
            addr: addr.to_string(),
            status: PortStatus::Error(e.to_string()),
            banner: None,
            service_hint: "unknown".into(),
            latency_ms: latency(),
        }),
    }
}

/// Scan result: every probed port, sorted by address, plus whether
/// cancellation cut the scan short (partial coverage is recorded,
/// never presented as complete).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectScan {
    pub probes: Vec<PortProbe>,
    pub requested: usize,
    pub cancelled: bool,
}

/// Bounded-concurrency connect scan with cooperative cancellation.
/// Scope (loopback, caps) is authorised before any socket exists.
pub fn scan(
    addrs: &[SocketAddr],
    timeout: Duration,
    concurrency: usize,
    cancel: &AtomicBool,
) -> Result<ConnectScan, NativeError> {
    authorise(addrs)?;
    if timeout.is_zero() || timeout > Duration::from_secs(10) {
        return Err(NativeError::Malformed(format!(
            "connect-scan: timeout {timeout:?} outside 1ms..=10s; refused"
        )));
    }
    let concurrency = concurrency.clamp(1, MAX_CONCURRENCY);
    let mut sorted: Vec<SocketAddr> = addrs.to_vec();
    sorted.sort();
    sorted.dedup();
    let requested = sorted.len();
    let mut probes: Vec<PortProbe> = Vec::new();
    for chunk in sorted.chunks(concurrency) {
        if cancel.load(Ordering::SeqCst) {
            break;
        }
        let chunk_probes: Vec<PortProbe> = std::thread::scope(|scope| {
            let handles: Vec<_> = chunk
                .iter()
                .map(|addr| scope.spawn(move || probe(*addr, timeout)))
                .collect();
            handles
                .into_iter()
                .filter_map(|h| h.join().ok().and_then(Result::ok))
                .collect()
        });
        probes.extend(chunk_probes);
    }
    probes.sort_by(|a, b| a.addr.cmp(&b.addr));
    Ok(ConnectScan {
        cancelled: probes.len() < requested,
        probes,
        requested,
    })
}

/// Rayon fan-out variant for daemonless Apalis jobs: CPU/IO fan-out
/// inside `spawn_blocking`, never on Tokio workers. Ordered collect
/// over the sorted target list, so verdicts are identical to the
/// serial/thread-scope [`scan`] shape (latency excepted). Cancellation
/// is checked per probe; cancelled probes are omitted and recorded
/// via `cancelled`, never presented as complete coverage.
pub fn scan_rayon(
    addrs: &[SocketAddr],
    timeout: Duration,
    threads: usize,
    cancel: &AtomicBool,
) -> Result<ConnectScan, NativeError> {
    use rayon::prelude::*;
    authorise(addrs)?;
    if timeout.is_zero() || timeout > Duration::from_secs(10) {
        return Err(NativeError::Malformed(format!(
            "connect-scan: timeout {timeout:?} outside 1ms..=10s; refused"
        )));
    }
    let mut sorted: Vec<SocketAddr> = addrs.to_vec();
    sorted.sort();
    sorted.dedup();
    let requested = sorted.len();
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(threads.clamp(1, MAX_CONCURRENCY))
        .build()
        .map_err(|e| NativeError::Malformed(format!("connect-scan: rayon pool: {e}")))?;
    let probes: Vec<PortProbe> = pool.install(|| {
        sorted
            .par_iter()
            .filter_map(|addr| {
                if cancel.load(Ordering::SeqCst) {
                    None
                } else {
                    probe(*addr, timeout).ok()
                }
            })
            .collect()
    });
    Ok(ConnectScan {
        cancelled: probes.len() < requested,
        probes,
        requested,
    })
}

/// Convenience: expand loopback hosts x ports into addresses.
/// Hostnames are refused by construction (pinned IPs only — DNS
/// rebinding/TOCTOU cannot decide what is probed).
pub fn expand(hosts: &[IpAddr], ports: &[u16]) -> Result<Vec<SocketAddr>, NativeError> {
    let mut addrs = Vec::new();
    for host in hosts {
        if !host.is_loopback() {
            return Err(NativeError::NonLoopbackHost(host.to_string()));
        }
        for port in ports {
            addrs.push(SocketAddr::new(*host, *port));
        }
    }
    authorise(&addrs)?;
    Ok(addrs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::net::TcpListener;

    fn listener(banner: Option<&'static [u8]>) -> SocketAddr {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        std::thread::spawn(move || {
            for conn in l.incoming() {
                if let Ok(mut c) = conn
                    && let Some(b) = banner
                {
                    let _ = c.write_all(b);
                }
            }
        });
        addr
    }

    fn closed_addr() -> SocketAddr {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        drop(l);
        addr
    }

    #[test]
    fn native_open_banner_service_hint_beats_port_table() {
        // SSH banner on an ephemeral port: hint is ssh, not "unknown"
        // (Doorward's port table) and never a misname.
        let addr = listener(Some(b"SSH-2.0-FixtureSSH_9.9\r\n"));
        let p = probe(addr, Duration::from_millis(600)).unwrap();
        assert_eq!(p.status, PortStatus::Open);
        assert_eq!(p.service_hint, "ssh");
        assert_eq!(p.banner.as_deref(), Some("SSH-2.0-FixtureSSH_9.9"));
    }

    #[test]
    fn native_silent_open_and_closed_preserved_per_port() {
        let open = listener(None);
        let closed = closed_addr();
        let cancel = AtomicBool::new(false);
        let r = scan(&[closed, open], Duration::from_millis(400), 2, &cancel).unwrap();
        assert_eq!(r.probes.len(), 2, "closed port is evidence, not suppressed");
        assert!(!r.cancelled);
        assert!(r.probes.iter().any(|p| p.status == PortStatus::Closed));
        let silent = r
            .probes
            .iter()
            .find(|p| p.status == PortStatus::Open)
            .unwrap();
        assert_eq!(silent.banner, None);
        assert_eq!(silent.service_hint, "unknown");
    }

    #[test]
    fn native_non_loopback_and_caps_refused_before_egress() {
        let public: SocketAddr = "192.0.2.1:80".parse().unwrap();
        assert!(probe(public, Duration::from_millis(100)).is_err());
        let many: Vec<SocketAddr> = (1..=MAX_PROBES as u16)
            .map(|p| SocketAddr::from(([127, 0, 0, 1], p)))
            .chain([SocketAddr::from(([127, 0, 0, 1], 65000))])
            .collect();
        assert!(scan(&many, Duration::from_millis(10), 1, &AtomicBool::new(false)).is_err());
        assert!(expand(&["10.0.0.1".parse().unwrap()], &[80]).is_err());
    }

    #[test]
    fn native_cancellation_is_cooperative_and_recorded() {
        let addrs: Vec<SocketAddr> = (0..4).map(|_| closed_addr()).collect();
        let cancel = AtomicBool::new(true);
        let r = scan(&addrs, Duration::from_millis(100), 1, &cancel).unwrap();
        assert!(r.cancelled);
        assert!(r.probes.is_empty());
        assert_eq!(r.requested, addrs.len());
    }

    #[test]
    fn rayon_shape_identical_to_serial() {
        let a = listener(Some(b"SSH-2.0-FixtureSSH_9.9\r\n"));
        let b = closed_addr();
        let c = listener(None);
        let cancel = AtomicBool::new(false);
        let serial = scan(&[b, a, c], Duration::from_millis(400), 1, &cancel).unwrap();
        let parallel = scan_rayon(&[c, b, a], Duration::from_millis(400), 4, &cancel).unwrap();
        let shape = |r: &ConnectScan| {
            r.probes
                .iter()
                .map(|p| {
                    (
                        p.addr.clone(),
                        format!("{:?}", p.status),
                        p.banner.clone(),
                        p.service_hint.clone(),
                    )
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(shape(&serial), shape(&parallel));
        assert_eq!(serial.requested, parallel.requested);
        assert!(!parallel.cancelled);
    }

    #[test]
    fn native_output_sorted_deterministic() {
        let a = listener(Some(b"HELLO\r\n"));
        let b = closed_addr();
        let cancel = AtomicBool::new(false);
        let r1 = scan(&[b, a], Duration::from_millis(400), 2, &cancel).unwrap();
        let r2 = scan(&[a, b], Duration::from_millis(400), 2, &cancel).unwrap();
        let shape = |r: &ConnectScan| {
            r.probes
                .iter()
                .map(|p| (p.addr.clone(), format!("{:?}", p.status), p.banner.clone()))
                .collect::<Vec<_>>()
        };
        assert_eq!(shape(&r1), shape(&r2));
    }
}
