//! Std-only loopback HTTP client — the mitred-verify pattern.
//!
//! Fail-closed boundary: targets must be `http://` origins whose host is
//! a loopback **IP literal** (`127.0.0.0/8` or `::1`). Hostnames —
//! including `localhost`, whose resolution is resolver-dependent — are
//! refused with [`NativeError::NonLoopbackHost`]. No TLS (recorded
//! closure), no redirect following (a redirect is evidence, e.g. for
//! the open-redirect probe — never chased), response size cap,
//! connect/read/write timeouts, `Connection: close`.

use crate::NativeError;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::time::Duration;

/// Response body cap: scanner evidence, not downloads.
pub const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
/// Default per-request timeout.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);

/// A validated loopback target. Constructible only through
/// [`LoopbackTarget::parse`], which enforces the loopback boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoopbackTarget {
    addr: SocketAddr,
    origin: String,
}

impl LoopbackTarget {
    /// Parse `http://127.0.0.1:<port>` or `http://[::1]:<port>`.
    /// Anything else — https, hostnames, non-loopback IPs, paths,
    /// credentials — is refused with a typed error.
    pub fn parse(url: &str) -> Result<Self, NativeError> {
        let Some(rest) = url.strip_prefix("http://") else {
            let scheme = url.split("://").next().unwrap_or(url);
            return Err(NativeError::UnsupportedScheme(scheme.to_owned()));
        };
        if rest.contains('/') || rest.contains('@') || rest.contains('?') || rest.contains('#') {
            return Err(NativeError::Malformed(format!(
                "{url:?}: origin only, no path/credentials/query"
            )));
        }
        let addr: SocketAddr = rest.parse().map_err(|_| match rest.rsplit_once(':') {
            Some((host, _port)) if host.parse::<IpAddr>().is_err() => {
                NativeError::NonLoopbackHost(host.to_owned())
            }
            _ => NativeError::Malformed(format!("{url:?} is not host:port")),
        })?;
        if !addr.ip().is_loopback() {
            return Err(NativeError::NonLoopbackHost(addr.ip().to_string()));
        }
        Ok(Self {
            addr,
            origin: url.to_owned(),
        })
    }

    #[must_use]
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    #[must_use]
    pub fn origin(&self) -> &str {
        &self.origin
    }
}

/// One captured HTTP response: status, ordered headers (names as sent),
/// body as lossy UTF-8 (evidence text; binary bodies are not claimed
/// byte-exact — recorded closure for matcher purposes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapturedResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: String,
    /// Scheme of the capture (`http`/`https`) — passive checks that only
    /// make sense over TLS (HSTS, cookie `Secure`) key off this, so a
    /// loopback-HTTP fixture is not graded for TLS posture it cannot
    /// exhibit.
    pub scheme: String,
    /// Caller-asserted: this response carries sensitive data (drives
    /// the cache-control check). Never inferred from body content.
    pub sensitive: bool,
}

impl CapturedResponse {
    /// All values of a header, case-insensitive name match.
    #[must_use]
    pub fn header_values(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
            .collect()
    }

    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.header_values(name).into_iter().next()
    }

    /// Headers rendered as `name: value` lines (Nuclei `part: header`).
    #[must_use]
    pub fn header_block(&self) -> String {
        self.headers
            .iter()
            .map(|(n, v)| format!("{n}: {v}"))
            .collect::<Vec<_>>()
            .join("\n")
    }
}

/// One HTTP request to send. Header names/values and the request line
/// are validated against whitespace/control injection before sending.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub method: String,
    /// Path + optional query, origin-form (`/item?id=1`).
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<String>,
}

impl Request {
    #[must_use]
    pub fn get(path: impl Into<String>) -> Self {
        Self {
            method: "GET".into(),
            path: path.into(),
            headers: Vec::new(),
            body: None,
        }
    }

    fn validate(&self) -> Result<(), NativeError> {
        if self.method.is_empty()
            || !self
                .method
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b == b'-')
        {
            return Err(NativeError::Malformed(format!(
                "method {:?} is not an uppercase token",
                self.method
            )));
        }
        if !self.path.starts_with('/')
            || self
                .path
                .chars()
                .any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(NativeError::Malformed(format!(
                "path {:?} must be origin-form without whitespace/control",
                self.path
            )));
        }
        for (name, value) in &self.headers {
            if name.is_empty()
                || name
                    .chars()
                    .any(|c| c.is_whitespace() || c.is_control() || c == ':')
                || value.chars().any(|c| c.is_control())
            {
                return Err(NativeError::Malformed(format!(
                    "header {name:?} contains injection characters"
                )));
            }
            // Host/Content-Length/Connection are owned by the client;
            // a template must not override the loopback authority.
            if name.eq_ignore_ascii_case("host")
                || name.eq_ignore_ascii_case("content-length")
                || name.eq_ignore_ascii_case("connection")
            {
                return Err(NativeError::Malformed(format!(
                    "header {name:?} is client-owned and cannot be set by a probe/template"
                )));
            }
        }
        Ok(())
    }
}

/// Send one request to a loopback target; never follows redirects.
pub fn send(
    target: &LoopbackTarget,
    request: &Request,
    timeout: Duration,
) -> Result<CapturedResponse, NativeError> {
    // Defence in depth: the type enforces loopback; re-check anyway.
    if !target.addr.ip().is_loopback() {
        return Err(NativeError::NonLoopbackHost(target.addr.ip().to_string()));
    }
    request.validate()?;
    if timeout.is_zero() {
        // set_read_timeout(Some(0)) panics in std; refuse typed instead.
        return Err(NativeError::Malformed("timeout must be non-zero".into()));
    }
    let body = request.body.clone().unwrap_or_default();

    let mut stream = TcpStream::connect_timeout(&target.addr, timeout)
        .map_err(|e| NativeError::Transport(format!("connect {}: {e}", target.origin)))?;
    stream
        .set_read_timeout(Some(timeout))
        .and_then(|()| stream.set_write_timeout(Some(timeout)))
        .map_err(|e| NativeError::Transport(format!("set timeout: {e}")))?;

    let mut wire = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nAccept: */*\r\nUser-Agent: mitred-native/0.1.0\r\n",
        request.method, request.path, target.addr
    );
    for (name, value) in &request.headers {
        wire.push_str(&format!("{name}: {value}\r\n"));
    }
    wire.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
    wire.push_str(&body);
    stream
        .write_all(wire.as_bytes())
        .map_err(|e| NativeError::Transport(format!("write: {e}")))?;

    let mut raw = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = stream
            .read(&mut buf)
            .map_err(|e| NativeError::Transport(format!("read: {e}")))?;
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&buf[..n]);
        if raw.len() > MAX_RESPONSE_BYTES + 65536 {
            return Err(NativeError::MalformedResponse(format!(
                "response exceeds {MAX_RESPONSE_BYTES} byte cap"
            )));
        }
    }
    parse_response(&raw)
}

fn parse_response(raw: &[u8]) -> Result<CapturedResponse, NativeError> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| NativeError::MalformedResponse("no header terminator".into()))?;
    let head = std::str::from_utf8(&raw[..split])
        .map_err(|_| NativeError::MalformedResponse("headers are not UTF-8".into()))?;
    let mut lines = head.lines();
    let status_line = lines
        .next()
        .ok_or_else(|| NativeError::MalformedResponse("empty response".into()))?;
    let mut parts = status_line.split_whitespace();
    let version = parts.next().unwrap_or_default();
    if !version.starts_with("HTTP/1.") {
        return Err(NativeError::MalformedResponse(format!(
            "status line {status_line:?} is not HTTP/1.x"
        )));
    }
    let status: u16 = parts
        .next()
        .and_then(|s| s.parse().ok())
        .filter(|s| (100..=599).contains(s))
        .ok_or_else(|| NativeError::MalformedResponse(format!("no status in {status_line:?}")))?;
    let mut headers = Vec::new();
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            return Err(NativeError::MalformedResponse(format!(
                "header line {line:?} has no colon"
            )));
        };
        let (name, value) = (name.trim().to_owned(), value.trim().to_owned());
        match name.to_ascii_lowercase().as_str() {
            "content-length" => {
                // Malformed or duplicate Content-Length is response-
                // smuggling bait: refuse, never default/overwrite.
                let parsed: usize = value.parse().map_err(|_| {
                    NativeError::MalformedResponse(format!("malformed content-length {value:?}"))
                })?;
                if content_length.is_some_and(|prev| prev != parsed) {
                    return Err(NativeError::MalformedResponse(
                        "conflicting duplicate content-length headers".into(),
                    ));
                }
                content_length = Some(parsed);
            }
            "transfer-encoding" => chunked = value.to_ascii_lowercase().contains("chunked"),
            _ => {}
        }
        headers.push((name, value));
    }
    let body_bytes = &raw[split + 4..];
    let body = if chunked {
        decode_chunked(body_bytes)?
    } else if let Some(len) = content_length {
        if body_bytes.len() < len {
            return Err(NativeError::MalformedResponse(format!(
                "body truncated: {len} promised, {} received",
                body_bytes.len()
            )));
        }
        body_bytes[..len].to_vec()
    } else {
        body_bytes.to_vec()
    };
    if body.len() > MAX_RESPONSE_BYTES {
        return Err(NativeError::MalformedResponse(format!(
            "body exceeds {MAX_RESPONSE_BYTES} byte cap"
        )));
    }
    Ok(CapturedResponse {
        status,
        headers,
        body: String::from_utf8_lossy(&body).into_owned(),
        scheme: "http".into(),
        sensitive: false,
    })
}

fn decode_chunked(bytes: &[u8]) -> Result<Vec<u8>, NativeError> {
    let mut out = Vec::new();
    let mut rest = bytes;
    loop {
        let line_end = rest
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| NativeError::MalformedResponse("chunk size line missing".into()))?;
        let size_str = std::str::from_utf8(&rest[..line_end])
            .map_err(|_| NativeError::MalformedResponse("chunk size not UTF-8".into()))?;
        let size = usize::from_str_radix(size_str.trim().split(';').next().unwrap_or(""), 16)
            .map_err(|_| NativeError::MalformedResponse(format!("bad chunk size {size_str:?}")))?;
        rest = &rest[line_end + 2..];
        if size == 0 {
            return Ok(out);
        }
        if rest.len() < size + 2 {
            return Err(NativeError::MalformedResponse("chunk truncated".into()));
        }
        out.extend_from_slice(&rest[..size]);
        if &rest[size..size + 2] != b"\r\n" {
            return Err(NativeError::MalformedResponse(
                "chunk not CRLF-terminated".into(),
            ));
        }
        rest = &rest[size + 2..];
        if out.len() > MAX_RESPONSE_BYTES {
            return Err(NativeError::MalformedResponse(format!(
                "body exceeds {MAX_RESPONSE_BYTES} byte cap"
            )));
        }
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    //! In-test loopback fixture server: one handler closure, ephemeral
    //! port, thread per connection, bounded accepts via handler count.
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::Arc;

    /// Spawn a fixture; returns its origin. The handler receives the raw
    /// request text and returns the raw response text.
    pub fn spawn<F>(handler: F) -> String
    where
        F: Fn(&str) -> String + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handler = Arc::new(handler);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let handler = Arc::clone(&handler);
                std::thread::spawn(move || {
                    let mut raw = Vec::new();
                    let mut buf = [0u8; 4096];
                    // Read headers, then any Content-Length body already sent.
                    loop {
                        match stream.read(&mut buf) {
                            Ok(0) => break,
                            Ok(n) => {
                                raw.extend_from_slice(&buf[..n]);
                                let text = String::from_utf8_lossy(&raw);
                                if let Some(split) = text.find("\r\n\r\n") {
                                    let want: usize = text[..split]
                                        .lines()
                                        .find_map(|l| {
                                            l.to_ascii_lowercase()
                                                .strip_prefix("content-length:")
                                                .and_then(|v| v.trim().parse().ok())
                                        })
                                        .unwrap_or(0);
                                    if text.len() - (split + 4) >= want {
                                        break;
                                    }
                                }
                            }
                            Err(_) => break,
                        }
                    }
                    let response = handler(&String::from_utf8_lossy(&raw));
                    let _ = stream.write_all(response.as_bytes());
                });
            }
        });
        format!("http://{addr}")
    }

    /// A minimal HTTP/1.1 response with Content-Length.
    pub fn response(status: u16, headers: &[(&str, &str)], body: &str) -> String {
        let mut out = format!("HTTP/1.1 {status} X\r\n");
        for (n, v) in headers {
            out.push_str(&format!("{n}: {v}\r\n"));
        }
        out.push_str(&format!(
            "Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ));
        out
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::{response, spawn};
    use super::*;

    #[test]
    fn loopback_ip_literals_accepted_hostnames_and_public_refused() {
        assert!(LoopbackTarget::parse("http://127.0.0.1:8857").is_ok());
        assert!(LoopbackTarget::parse("http://[::1]:8857").is_ok());
        assert!(matches!(
            LoopbackTarget::parse("http://localhost:8857"),
            Err(NativeError::NonLoopbackHost(_))
        ));
        assert!(matches!(
            LoopbackTarget::parse("http://192.168.1.1:80"),
            Err(NativeError::NonLoopbackHost(_))
        ));
        assert!(matches!(
            LoopbackTarget::parse("https://127.0.0.1:8443"),
            Err(NativeError::UnsupportedScheme(_))
        ));
        assert!(matches!(
            LoopbackTarget::parse("http://127.0.0.1:8857/healthz"),
            Err(NativeError::Malformed(_))
        ));
    }

    #[test]
    fn send_captures_status_headers_body_and_never_follows_redirect() {
        let origin =
            spawn(|_req| response(302, &[("Location", "https://example.invalid/")], "redir"));
        let target = LoopbackTarget::parse(&origin).unwrap();
        let resp = send(&target, &Request::get("/x"), DEFAULT_TIMEOUT).unwrap();
        assert_eq!(resp.status, 302);
        assert_eq!(resp.header("location"), Some("https://example.invalid/"));
        assert_eq!(resp.body, "redir");
    }

    #[test]
    fn header_injection_and_client_owned_headers_refused() {
        let target = LoopbackTarget::parse("http://127.0.0.1:9").unwrap();
        let mut req = Request::get("/x");
        req.headers
            .push(("X-Test".into(), "a\r\nInjected: 1".into()));
        assert!(matches!(
            send(&target, &req, DEFAULT_TIMEOUT),
            Err(NativeError::Malformed(_))
        ));
        let mut req = Request::get("/x");
        req.headers.push(("Host".into(), "evil.invalid".into()));
        assert!(matches!(
            send(&target, &req, DEFAULT_TIMEOUT),
            Err(NativeError::Malformed(_))
        ));
    }
}
