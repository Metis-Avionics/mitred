//! Loopback-only HTTP differential checker, std::net only.
//!
//! No external HTTP dependency: a minimal HTTP/1.1 client with
//! `Connection: close`, byte-exact bodies, Content-Length and chunked
//! decoding, connect/read/write timeouts, and a response size cap.
//!
//! Fail-closed boundary: targets must be `http://` URLs whose host is a
//! loopback **IP literal** (`127.0.0.0/8` or `::1`). Hostnames — including
//! `localhost`, whose resolution is resolver-dependent — are refused with
//! [`VerifyError::NonLoopbackHost`], as is any non-loopback address. This
//! layer talks to Leo's local oracle/port fixtures (e.g. the fork on
//! `127.0.0.1:8074`) and to nothing else, ever.

use crate::{
    CandidateFinding, Capture, DifferentialCheck, InconclusiveKind, Outcome, ProbeSpec, Side,
    Verdict, VerifyError, judge,
};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::time::Duration;

/// Response size cap: evidence bodies are envelopes, not downloads.
pub const MAX_RESPONSE_BYTES: usize = 1024 * 1024;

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
    /// credentials in the URL — is refused with a typed error.
    pub fn parse(url: &str) -> Result<Self, VerifyError> {
        let Some(rest) = url.strip_prefix("http://") else {
            let scheme = url.split("://").next().unwrap_or(url);
            return Err(VerifyError::UnsupportedScheme(scheme.to_owned()));
        };
        if rest.contains('/') || rest.contains('@') || rest.contains('?') || rest.contains('#') {
            return Err(VerifyError::MalformedTarget(format!(
                "{url:?}: origin only, no path/credentials/query"
            )));
        }
        let addr: SocketAddr = rest.parse().map_err(|_| {
            // Distinguish "hostname / non-literal" (refused boundary) from
            // plain garbage: if it looks like host:port with a non-IP host,
            // that is the non-loopback refusal.
            match rest.rsplit_once(':') {
                Some((host, _port)) if host.parse::<IpAddr>().is_err() => {
                    VerifyError::NonLoopbackHost(host.to_owned())
                }
                _ => VerifyError::MalformedTarget(format!("{url:?} is not host:port")),
            }
        })?;
        if !addr.ip().is_loopback() {
            return Err(VerifyError::NonLoopbackHost(addr.ip().to_string()));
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

/// Differential checker against two live loopback instances: oracle and
/// port. Credentials and body-template values are supplied by the caller
/// (fixture tokens, per-boot policy ids); `recorded_at` is caller-supplied
/// so this crate reads no clock. Transport failure on either side judges
/// Inconclusive(Unreachable) with whatever evidence was captured — never
/// a coerced verdict.
#[derive(Debug, Clone)]
pub struct LoopbackHttpCheck {
    pub oracle: LoopbackTarget,
    pub port: LoopbackTarget,
    /// Persona → bearer token. Anonymous personas simply have no entry.
    pub credentials: BTreeMap<String, String>,
    /// Body-template placeholder values, e.g. `policy` → fixture UUID.
    pub body_values: BTreeMap<String, String>,
    pub timeout: Duration,
    pub recorded_at: String,
}

impl LoopbackHttpCheck {
    /// Probe one side. Typed errors for refusal/transport/malformed —
    /// the caller decides; [`DifferentialCheck::check`] maps them to
    /// Inconclusive.
    pub fn probe_side(
        &self,
        candidate: &CandidateFinding,
        side: Side,
    ) -> Result<Capture, VerifyError> {
        let target = match side {
            Side::Oracle => &self.oracle,
            Side::Port => &self.port,
        };
        let (status, body) = http_probe(
            target,
            &candidate.probe,
            self.credentials.get(&candidate.probe.persona),
            &self.body_values,
            self.timeout,
        )?;
        Ok(Capture::from_body(
            &candidate.id,
            side,
            &candidate.probe,
            status,
            &body,
            &self.recorded_at,
            &format!(
                "live loopback probe of {} ({})",
                target.origin(),
                side.as_str()
            ),
        ))
    }
}

impl DifferentialCheck for LoopbackHttpCheck {
    fn check(&self, candidate: &CandidateFinding) -> Verdict {
        if let Err(e) = candidate.validate() {
            return Verdict::new(
                &candidate.id,
                Outcome::Inconclusive {
                    reason: InconclusiveKind::InvalidCandidate {
                        detail: e.to_string(),
                    },
                },
                format!("candidate failed validation: {e}"),
                Vec::new(),
            );
        }
        let mut captures = Vec::new();
        for side in [Side::Oracle, Side::Port] {
            match self.probe_side(candidate, side) {
                Ok(capture) => captures.push(capture),
                Err(e) => {
                    return Verdict::new(
                        &candidate.id,
                        Outcome::Inconclusive {
                            reason: InconclusiveKind::Unreachable {
                                side,
                                detail: e.to_string(),
                            },
                        },
                        format!(
                            "{} side unreachable/refused: {e}; nothing is settled",
                            side.as_str()
                        ),
                        captures,
                    );
                }
            }
        }
        judge(candidate, &captures)
    }
}

/// One HTTP/1.1 request/response over a fresh TCP connection.
fn http_probe(
    target: &LoopbackTarget,
    probe: &ProbeSpec,
    bearer: Option<&String>,
    body_values: &BTreeMap<String, String>,
    timeout: Duration,
) -> Result<(u16, Vec<u8>), VerifyError> {
    // Defence in depth: the target type already enforces loopback, and
    // the probe was validated; re-check the request-line parts here so a
    // hand-built ProbeSpec cannot inject headers.
    if !target.addr.ip().is_loopback() {
        return Err(VerifyError::NonLoopbackHost(target.addr.ip().to_string()));
    }
    for part in [&probe.method, &probe.path] {
        if part.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(VerifyError::MalformedProbe(format!(
                "request-line part {part:?} contains whitespace/control"
            )));
        }
    }
    if let Some(token) = bearer
        && token.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(VerifyError::MalformedProbe(
            "credential contains whitespace/control".into(),
        ));
    }
    let body = probe.render_body(body_values)?.unwrap_or_default();

    let mut stream = TcpStream::connect_timeout(&target.addr, timeout)
        .map_err(|e| VerifyError::Transport(format!("connect {}: {e}", target.origin)))?;
    stream
        .set_read_timeout(Some(timeout))
        .and_then(|()| stream.set_write_timeout(Some(timeout)))
        .map_err(|e| VerifyError::Transport(format!("set timeout: {e}")))?;

    let mut request = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nAccept: application/json\r\n",
        probe.method, probe.path, target.addr
    );
    if let Some(token) = bearer {
        request.push_str(&format!("Authorization: Bearer {token}\r\n"));
    }
    if probe.body_template.is_some() {
        request.push_str("Content-Type: application/json\r\n");
    }
    request.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
    request.push_str(&body);
    stream
        .write_all(request.as_bytes())
        .map_err(|e| VerifyError::Transport(format!("write: {e}")))?;

    let mut raw = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = stream
            .read(&mut buf)
            .map_err(|e| VerifyError::Transport(format!("read: {e}")))?;
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&buf[..n]);
        if raw.len() > MAX_RESPONSE_BYTES + 65536 {
            return Err(VerifyError::MalformedResponse(format!(
                "response exceeds {} byte cap",
                MAX_RESPONSE_BYTES
            )));
        }
    }
    parse_response(&raw)
}

/// Parse a raw HTTP/1.1 response: status line, headers, then body via
/// Content-Length, chunked transfer-encoding, or close-delimited.
fn parse_response(raw: &[u8]) -> Result<(u16, Vec<u8>), VerifyError> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| VerifyError::MalformedResponse("no header terminator".into()))?;
    let head = std::str::from_utf8(&raw[..split])
        .map_err(|_| VerifyError::MalformedResponse("headers are not UTF-8".into()))?;
    let mut lines = head.lines();
    let status_line = lines
        .next()
        .ok_or_else(|| VerifyError::MalformedResponse("empty response".into()))?;
    let mut parts = status_line.split_whitespace();
    let version = parts.next().unwrap_or_default();
    if !version.starts_with("HTTP/1.") {
        return Err(VerifyError::MalformedResponse(format!(
            "status line {status_line:?} is not HTTP/1.x"
        )));
    }
    let status: u16 = parts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| VerifyError::MalformedResponse(format!("no status in {status_line:?}")))?;
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            let value = value.trim();
            match name.trim().to_ascii_lowercase().as_str() {
                "content-length" => {
                    content_length = value.parse().ok();
                }
                "transfer-encoding" => {
                    chunked = value.to_ascii_lowercase().contains("chunked");
                }
                _ => {}
            }
        }
    }
    let body_bytes = &raw[split + 4..];
    let body = if chunked {
        decode_chunked(body_bytes)?
    } else if let Some(len) = content_length {
        if body_bytes.len() < len {
            return Err(VerifyError::MalformedResponse(format!(
                "body truncated: {len} promised, {} received",
                body_bytes.len()
            )));
        }
        body_bytes[..len].to_vec()
    } else {
        body_bytes.to_vec()
    };
    if body.len() > MAX_RESPONSE_BYTES {
        return Err(VerifyError::MalformedResponse(format!(
            "body exceeds {} byte cap",
            MAX_RESPONSE_BYTES
        )));
    }
    Ok((status, body))
}

fn decode_chunked(bytes: &[u8]) -> Result<Vec<u8>, VerifyError> {
    let mut out = Vec::new();
    let mut rest = bytes;
    loop {
        let line_end = rest
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| VerifyError::MalformedResponse("chunk size line missing".into()))?;
        let size_str = std::str::from_utf8(&rest[..line_end])
            .map_err(|_| VerifyError::MalformedResponse("chunk size not UTF-8".into()))?;
        let size = usize::from_str_radix(size_str.trim().split(';').next().unwrap_or(""), 16)
            .map_err(|_| VerifyError::MalformedResponse(format!("bad chunk size {size_str:?}")))?;
        rest = &rest[line_end + 2..];
        if size == 0 {
            return Ok(out);
        }
        if rest.len() < size + 2 {
            return Err(VerifyError::MalformedResponse("chunk truncated".into()));
        }
        out.extend_from_slice(&rest[..size]);
        if &rest[size..size + 2] != b"\r\n" {
            return Err(VerifyError::MalformedResponse(
                "chunk not CRLF-terminated".into(),
            ));
        }
        rest = &rest[size + 2..];
        if out.len() > MAX_RESPONSE_BYTES {
            return Err(VerifyError::MalformedResponse(format!(
                "body exceeds {} byte cap",
                MAX_RESPONSE_BYTES
            )));
        }
    }
}
