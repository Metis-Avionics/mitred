//! Service-specific protocol probes for enumerated ports.
//!
//! Banner capture + identification only: connect to a loopback port,
//! read a bounded banner, identify the protocol from signatures,
//! record anonymous-access *shape* where the banner itself proves it
//! (e.g. FTP greeting). No exploitation, no credential use, no
//! protocol fuzzing here — identification feeds the ontology and the
//! hypergraph as attack-surface nodes.

use crate::{LoopbackAddr, OscpError};
use std::io::Read;
use std::net::TcpStream;
use std::time::Duration;

/// Maximum banner bytes read. Bounded, always.
pub const MAX_BANNER: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceKind {
    Ssh,
    Http,
    Ftp,
    Smtp,
    Redis,
    Postgres,
    Mysql,
    Unknown,
}

impl ServiceKind {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ssh => "ssh",
            Self::Http => "http",
            Self::Ftp => "ftp",
            Self::Smtp => "smtp",
            Self::Redis => "redis",
            Self::Postgres => "postgres",
            Self::Mysql => "mysql",
            Self::Unknown => "unknown",
        }
    }

    /// MITRE ATT&CK technique this surface maps to for discovery.
    #[must_use]
    pub fn attack_technique(self) -> &'static str {
        // T1046 Network Service Discovery for all; service-specific
        // exploitation techniques are logged per finding, not here.
        "T1046"
    }
}

/// Identify a service from banner bytes. Pure, total: arbitrary
/// hostile bytes yield `Unknown`, never a panic.
#[must_use]
pub fn identify(banner: &[u8]) -> ServiceKind {
    let text = String::from_utf8_lossy(&banner[..banner.len().min(MAX_BANNER)]);
    let lower = text.to_ascii_lowercase();
    if text.starts_with("SSH-") {
        ServiceKind::Ssh
    } else if text.starts_with("HTTP/") {
        ServiceKind::Http
    } else if text.starts_with("220") && lower.contains("ftp") {
        ServiceKind::Ftp
    } else if text.starts_with("220") && (lower.contains("smtp") || lower.contains("mail")) {
        ServiceKind::Smtp
    } else if text.starts_with("-ERR") || text.starts_with("+PONG") || lower.contains("redis") {
        ServiceKind::Redis
    } else if lower.contains("postgres") {
        ServiceKind::Postgres
    } else if lower.contains("mysql") || lower.contains("mariadb") {
        ServiceKind::Mysql
    } else {
        ServiceKind::Unknown
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceObservation {
    pub target: LoopbackAddr,
    pub kind: ServiceKind,
    /// Banner excerpt, lossy-UTF8, bounded. Evidence, not a dump.
    pub banner_excerpt: String,
}

/// Probe one loopback port: connect with timeout, read bounded
/// banner, identify. Refuses non-loopback by type construction.
pub fn probe(target: LoopbackAddr, timeout: Duration) -> Result<ServiceObservation, OscpError> {
    let mut stream = TcpStream::connect_timeout(&target.socket(), timeout)
        .map_err(|e| OscpError::Transport(format!("connect {}: {e}", target.socket())))?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|e| OscpError::Transport(e.to_string()))?;
    let mut buf = vec![0u8; MAX_BANNER];
    // A read error/timeout is not an empty banner: propagate
    // typed instead of reporting Unknown from no evidence.
    let n = stream
        .read(&mut buf)
        .map_err(|e| OscpError::Transport(format!("read {}: {e}", target.socket())))?;
    buf.truncate(n);
    Ok(ServiceObservation {
        target,
        kind: identify(&buf),
        banner_excerpt: String::from_utf8_lossy(&buf).trim().to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::io::Write;
    use std::net::TcpListener;

    #[test]
    fn signatures_identified() {
        assert_eq!(identify(b"SSH-2.0-OpenSSH_9.6"), ServiceKind::Ssh);
        assert_eq!(identify(b"HTTP/1.1 200 OK"), ServiceKind::Http);
        assert_eq!(identify(b"220 FTP server ready"), ServiceKind::Ftp);
        assert_eq!(identify(b"220 mail.example SMTP"), ServiceKind::Smtp);
        assert_eq!(identify(b"-ERR unknown command"), ServiceKind::Redis);
        assert_eq!(identify(b"\x00\x01\x02"), ServiceKind::Unknown);
        assert_eq!(identify(b""), ServiceKind::Unknown);
    }

    proptest! {
        /// Hostile banner bytes never panic identification.
        #[test]
        fn identify_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..2048)) {
            let _ = identify(&bytes);
        }
    }

    #[test]
    fn probe_loopback_fixture_banner() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            if let Ok((mut s, _)) = listener.accept() {
                let _ = s.write_all(b"SSH-2.0-fixture\r\n");
            }
        });
        let target = LoopbackAddr::parse(&format!("127.0.0.1:{port}")).unwrap();
        let obs = probe(target, Duration::from_secs(2)).unwrap();
        assert_eq!(obs.kind, ServiceKind::Ssh);
        handle.join().unwrap();
    }

    #[test]
    fn probe_closed_port_is_transport_error_not_finding() {
        // Bind then drop to get a (very likely) closed port.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let target = LoopbackAddr::parse(&format!("127.0.0.1:{port}")).unwrap();
        assert!(probe(target, Duration::from_millis(500)).is_err());
    }
}
