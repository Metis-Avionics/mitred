//! Ports/networking attack-surface lane (Leo 2026-12-19).
//!
//! Adopt-vs-build: RustScan is GPL-3.0 — subprocess-only if ever
//! scoped, never embedded in MIT-licensed mitred. This lane is the
//! clean-room native TCP-connect subset: connect, banner grab,
//! service guess, rate-bounded, loopback/authorised scope
//! fail-closed. UDP: sandbox send is EPERM-blocked; recorded
//! closure, Kali/CI proof.
//!
//! Services map into the ontology as attack-surface nodes.
//! MITRE: T1046 Network Service Discovery (Discovery);
//! defence: close unused ports, bind loopback, firewall, banner
//! minimisation.

use serde::{Deserialize, Serialize};
use std::io::Read;
use std::net::{IpAddr, TcpStream};
use std::time::Duration;

/// One discovered listening service.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceNode {
    pub host: String,
    pub port: u16,
    pub open: bool,
    pub banner: Option<String>,
    pub service_guess: Option<String>,
    /// MITRE ATT&CK mapping for the discovery itself.
    pub mitre_technique: String,
    pub defence: String,
}

fn service_guess(port: u16, banner: &str) -> Option<String> {
    let b = banner.to_lowercase();
    if b.contains("http") || banner.starts_with("HTTP") {
        return Some("http".into());
    }
    if b.contains("ssh") {
        return Some("ssh".into());
    }
    if b.contains("postgres") {
        return Some("postgres".into());
    }
    match port {
        22 => Some("ssh".into()),
        80 | 443 | 8055 | 8057 | 8080 | 8857 => Some("http".into()),
        5432 => Some("postgres".into()),
        3306 => Some("mysql".into()),
        6379 => Some("redis".into()),
        _ => None,
    }
}

/// Scope guard, fail-closed: only loopback targets are ever
/// probed by this lane. Anything else is refused typed, before
/// any socket opens.
pub fn check_scope(host: &str) -> Result<IpAddr, String> {
    let ip: IpAddr = host
        .parse()
        .map_err(|_| format!("refused: {host} is not an IP literal (no DNS in this lane)"))?;
    if !ip.is_loopback() {
        return Err(format!(
            "refused: {host} is not loopback; ports lane is loopback/authorised-fixture only"
        ));
    }
    Ok(ip)
}

/// TCP-connect scan of `ports` on a loopback host, rate-bounded
/// by `per_port_timeout` and sequential probing. Banner grab is
/// passive-first (read what the service sends; HTTP HEAD only as
/// a second step on likely-HTTP ports).
pub fn scan_tcp(
    host: &str,
    ports: &[u16],
    per_port_timeout: Duration,
) -> Result<Vec<ServiceNode>, String> {
    let ip = check_scope(host)?;
    let mut out = Vec::new();
    for &port in ports {
        let addr = std::net::SocketAddr::new(ip, port);
        let (open, banner) = match TcpStream::connect_timeout(&addr, per_port_timeout) {
            Ok(mut stream) => {
                let _ = stream.set_read_timeout(Some(Duration::from_millis(300)));
                let mut buf = [0u8; 256];
                let banner = match stream.read(&mut buf) {
                    Ok(n) if n > 0 => Some(String::from_utf8_lossy(&buf[..n]).trim().to_string()),
                    _ => {
                        // Likely-HTTP: one bounded HEAD probe.
                        use std::io::Write;
                        let _ = stream.write_all(b"HEAD / HTTP/1.0\r\n\r\n");
                        match stream.read(&mut buf) {
                            Ok(n) if n > 0 => {
                                Some(String::from_utf8_lossy(&buf[..n]).trim().to_string())
                            }
                            _ => None,
                        }
                    }
                };
                (true, banner)
            }
            Err(_) => (false, None),
        };
        out.push(ServiceNode {
            host: host.to_string(),
            port,
            open,
            service_guess: banner
                .as_deref()
                .and_then(|b| service_guess(port, b))
                .or_else(|| if open { service_guess(port, "") } else { None }),
            banner,
            mitre_technique: "T1046".to_string(),
            defence: "close unused ports; bind loopback; firewall; minimise banners".to_string(),
        });
    }
    Ok(out)
}

/// Emit service nodes as N-Quads for the ontology (named graph
/// per source), alongside hypergraph quads.
pub fn services_to_nquads(services: &[ServiceNode], source: &str) -> String {
    let mut out = String::new();
    for s in services.iter().filter(|s| s.open) {
        let node = format!("<urn:mitred:service:{}:{}>", s.host, s.port);
        let g = format!("<urn:mitred:hypergraph:{source}>");
        out.push_str(&format!(
            "{node} <urn:mitred:hg#type> <urn:mitred:hg#Service> {g} .\n"
        ));
        out.push_str(&format!(
            "{node} <urn:mitred:hg#port> \"{}\"^^<http://www.w3.org/2001/XMLSchema#integer> {g} .\n",
            s.port
        ));
        if let Some(svc) = &s.service_guess {
            out.push_str(&format!("{node} <urn:mitred:hg#service> \"{svc}\" {g} .\n"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn scope_guard_refuses_non_loopback() {
        assert!(check_scope("127.0.0.1").is_ok());
        assert!(check_scope("8.8.8.8").is_err());
        assert!(check_scope("example.com").is_err());
        assert!(scan_tcp("10.0.0.1", &[80], Duration::from_millis(50)).is_err());
    }

    #[test]
    fn finds_listening_loopback_service() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                use std::io::Write;
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\n\r\n");
            }
        });
        let closed = port.wrapping_add(1).max(1025);
        let services =
            scan_tcp("127.0.0.1", &[port, closed], Duration::from_millis(500)).expect("scan");
        assert!(services[0].open);
        assert_eq!(services[0].service_guess.as_deref(), Some("http"));
        assert_eq!(services[0].mitre_technique, "T1046");
        let nq = services_to_nquads(&services, "fixture");
        assert!(nq.contains("hg#Service"));
    }
}
