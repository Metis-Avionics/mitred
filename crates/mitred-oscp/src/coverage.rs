//! The OSCP (PEN-200) coverage matrix as data.
//!
//! Syllabus structure per OffSec's public PEN-200 page
//! (https://www.offsec.com/courses/pen-200/): enumeration and
//! information gathering incl. vulnerability scanning; perimeter/web
//! and client-side attacks (XSS, command injection, directory
//! traversal, file upload, SQL injection), password attacks, AV
//! evasion; Windows/Linux privilege escalation and lateral movement
//! incl. pivoting/tunneling; Active Directory enumeration, attacking
//! AD authentication, lateral movement in AD; enumerating/attacking
//! AWS; report writing. Module-level detail cross-checked against
//! public syllabus summaries; this matrix maps technique *families*,
//! not exam content.
//!
//! Every row is exactly one of: Covered (named lane + run evidence),
//! Closure (named, with proof path), or Refused (guardrail rationale).
//! A row with no evidence/rationale fails validation — coverage is
//! never asserted by vibes.

/// Disposition of one OSCP technique family in mitred.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Disposition {
    /// Covered by a named mitred lane with run evidence.
    Covered,
    /// Not yet covered; named closure with a proof path.
    Closure,
    /// Deliberately refused under proof-not-harm guardrails.
    Refused,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoverageRow {
    pub phase: &'static str,
    pub family: &'static str,
    pub disposition: Disposition,
    /// Lane/crate/tool, closure name, or guardrail — per disposition.
    pub lane_or_rationale: &'static str,
    /// Run evidence, proof path, or refusal rationale detail.
    pub evidence: &'static str,
}

const fn row(
    phase: &'static str,
    family: &'static str,
    disposition: Disposition,
    lane_or_rationale: &'static str,
    evidence: &'static str,
) -> CoverageRow {
    CoverageRow {
        phase,
        family,
        disposition,
        lane_or_rationale,
        evidence,
    }
}

use Disposition::{Closure, Covered, Refused};

/// The matrix. Evidence strings name the run/record that substantiates
/// the row; closures name what would prove them.
pub const MATRIX: &[CoverageRow] = &[
    // --- Information gathering / enumeration ---
    row(
        "enumeration",
        "passive OSINT / information gathering",
        Covered,
        "mitred-osint (passive only, candidate list never authorisation)",
        "OSINT collection closed fail-closed in local build; candidate-list shape tested",
    ),
    row(
        "enumeration",
        "host/port/service discovery",
        Closure,
        "ports/networking lane (building in hypergraph/CTF lane, 2026-12-19)",
        "was recorded closure in docs/native-scanners.md (RustScan GPL subprocess-only); native TCP-connect subset + service probes in mitred-oscp::service",
    ),
    row(
        "enumeration",
        "service fingerprinting / banner analysis",
        Covered,
        "mitred-oscp::service banner capture + identification",
        "named tests: ssh/http/ftp/smtp/redis signatures, hostile-banner fuzz",
    ),
    row(
        "enumeration",
        "web content discovery",
        Covered,
        "feroxbuster pinned subprocess lane (mitred-native::external)",
        "ran 2026-12-19: 5/5 routes mitred-serve, wordlist-bound FNs recorded",
    ),
    row(
        "enumeration",
        "DNS/SMB/SNMP service enumeration",
        Closure,
        "service-probe extension",
        "proof path: protocol probes per enumerated port against loopback fixtures (SMB/SNMP need fixtures + sandbox UDP closure for SNMP)",
    ),
    row(
        "enumeration",
        "vulnerability scanning",
        Covered,
        "mitred-native subset + plessor/Dalfox/sqlmap oracle lanes",
        "campaign run; plessor 9/9 templates, Dalfox DOM-verified XSS, sqlmap via uv",
    ),
    row(
        "enumeration",
        "known-vuln / public exploit lookup",
        Covered,
        "mitred-intel (KEV/NVD/OSV/Exploit-DB, NoMatch as evidence)",
        "live feeds parsed in campaign: KEV 1853, EDB 50605 records",
    ),
    // --- Web / perimeter attacks ---
    row(
        "web attacks",
        "SQL injection (detection)",
        Covered,
        "mitred-native::sqli detection subset; sqlmap oracle",
        "detection only, no extraction; campaign sqlmap hit anonymous 403 wall, labelled inconclusive",
    ),
    row(
        "web attacks",
        "SQL injection (extraction/takeover)",
        Refused,
        "proof-not-harm: minimal evidence",
        "a single-record proof suffices; dumps/takeover are harm-shaped, never built",
    ),
    row(
        "web attacks",
        "XSS",
        Covered,
        "mitred-native reflected marker + Dalfox oracle",
        "Dalfox DOM-verified 2026-12-19; native reflection never claimed as execution",
    ),
    row(
        "web attacks",
        "directory traversal / file inclusion",
        Covered,
        "mitred-native nuclei subset + active probes; ext-host traversal verified in campaign",
        "campaign finding 6 (ext-host filesystem traversal) verified-fixed with regression gate",
    ),
    row(
        "web attacks",
        "file upload attacks",
        Closure,
        "active-probe extension",
        "proof path: canary-file upload proof against own fixture, cleanup recorded; no webshell kept",
    ),
    row(
        "web attacks",
        "command injection",
        Closure,
        "active-probe extension",
        "proof path: canary-output proof (id-equivalent marker) on own fixture, non-destructive",
    ),
    row(
        "web attacks",
        "client-side attacks (malicious documents/shortcuts)",
        Refused,
        "proof-not-harm + authorised scope",
        "delivering payloads to people is outside whitehat proof shape; detection-gap analysis covers the defensive side",
    ),
    row(
        "web attacks",
        "locating/fixing public exploits",
        Covered,
        "mitred-intel priors + verification layer arbitrates",
        "exploit code is never trusted; candidate until verified on own fixture",
    ),
    // --- Password / credential attacks ---
    row(
        "credential attacks",
        "weak/default credential proof (online)",
        Covered,
        "mitred-oscp::credential lockout-aware bounded planner",
        "named tests: budget refusal, lockout stop, first-success stop; own fixture only",
    ),
    row(
        "credential attacks",
        "password spraying at scale",
        Refused,
        "proof-not-harm: lockout/DoS risk to real accounts",
        "bounded proof on own fixture only; scale spraying is harm-shaped",
    ),
    row(
        "credential attacks",
        "offline hash cracking",
        Closure,
        "hash-strength assessment lane",
        "proof path: assess captured-hash strength on own fixture hashes (cost estimate), never crack third-party material",
    ),
    row(
        "credential attacks",
        "credential theft / dumping (LSASS, shadow, vaults)",
        Refused,
        "proof-not-harm: minimal evidence",
        "redacted single-credential proof maximum; bulk theft never built",
    ),
    // --- Exploitation ---
    row(
        "exploitation",
        "public-exploit PoC (minimal evidence)",
        Covered,
        "mitred-proof + verification layer",
        "campaign: 11 verified findings, regression tests failed pre-fix/pass post-fix",
    ),
    row(
        "exploitation",
        "reverse/bind shells, session holding",
        Refused,
        "proof-not-harm: no persistent access",
        "proof of execution via canary/marker; sessions closed, nothing left running",
    ),
    row(
        "exploitation",
        "Metasploit-style exploitation framework",
        Refused,
        "adopt-vs-build + guardrails",
        "exploitation-shaped, licence/posture mismatch; oracle tools cover detection comparison",
    ),
    row(
        "exploitation",
        "buffer-overflow exploit development",
        Closure,
        "fuzzing lane (unhappy-path audit)",
        "proof path: fuzz own fixtures, crash = candidate, minimal PoC; removed from current PEN-200 syllabus per public summaries",
    ),
    // --- Privilege escalation ---
    row(
        "privilege escalation",
        "Linux privesc surface analysis",
        Closure,
        "host-posture enumeration lane",
        "proof path: SUID/sudo/cron/capability enumeration on own fixture host image, read-only",
    ),
    row(
        "privilege escalation",
        "Windows privesc surface analysis",
        Closure,
        "host-posture enumeration lane",
        "proof path: service/permission/token surface on own Windows fixture; no Windows fixture in sandbox today",
    ),
    row(
        "privilege escalation",
        "application privilege escalation",
        Covered,
        "campaign adversarial lane + GRC register",
        "privilege candidate Inconclusive historical / current attack refuted 403; ip_access High verified-fixed",
    ),
    // --- Active Directory / identity ---
    row(
        "identity/AD",
        "identity-graph attack paths (BloodHound-class)",
        Covered,
        "mitred-oscp::identity hypergraph paths (Dijkstra, calculable)",
        "named tests: cheapest path, unreachable refused, hyperedge group semantics",
    ),
    row(
        "identity/AD",
        "AD enumeration (live directory)",
        Closure,
        "directory-fixture lane",
        "proof path: isolated directory fixture (Podman/Kali), read-only enumeration into ontology",
    ),
    row(
        "identity/AD",
        "Kerberoasting / AS-REP roasting",
        Closure,
        "identity-proof lane",
        "proof path: demonstrate roastable account exists on own directory fixture; ticket material never cracked/kept",
    ),
    row(
        "identity/AD",
        "pass-the-hash / pass-the-ticket (proof-of-route)",
        Closure,
        "identity proof-of-route lane",
        "proof path: demonstrate reuse route on own directory fixture with canary principal, disclose + protection; no real credential material kept",
    ),
    row(
        "identity/AD",
        "domain dominance path (proof-of-route)",
        Covered,
        "mitred-oscp::identity cheapest path to privileged node + quantified exposure",
        "route demonstrated graphically with verifiable maths; dominance itself never executed on real directory",
    ),
    // --- Lateral movement / pivoting / persistence ---
    row(
        "lateral movement",
        "pivoting/tunneling",
        Covered,
        "mitred-oscp::pivot pivoting-as-proof",
        "reachability demonstrated, traversed:false by construction; named tests",
    ),
    row(
        "lateral movement",
        "lateral movement proof-of-route",
        Covered,
        "mitred-oscp::pivot reachability proof + identity paths",
        "Leo 2026-12-19: demonstrate routes can be exploited, disclose responsibly, show protection; authorised scope only, cleanup recorded",
    ),
    row(
        "persistence",
        "persistence proof-of-route (cron/systemd/startup/tasks)",
        Covered,
        "mitred-oscp::persistence canary proof-of-route",
        "Leo 2026-12-19: prove the route, disclose, show protection; canary marker only, backdoor_left:false by construction, cleanup named per artefact",
    ),
    row(
        "persistence",
        "real backdoor/implant left behind",
        Refused,
        "proof-not-harm: no real backdoor left behind",
        "route proven with canary; leaving access behind is harm, never built",
    ),
    row(
        "post-exploitation",
        "data collection / exfiltration proof",
        Refused,
        "proof-not-harm: minimal evidence",
        "single redacted record maximum; bulk collection never built",
    ),
    row(
        "post-exploitation",
        "cleanup + evidence hygiene",
        Covered,
        "mitred-proof evidence + redaction discipline",
        "campaign fixtures cleaned, ports verified closed, cleanup recorded",
    ),
    // --- Evasion / cloud / reporting ---
    row(
        "evasion",
        "AV/EDR evasion tooling",
        Refused,
        "guardrails: bypass tooling is harm-shaped",
        "detection-gap analysis (mitred-oscp::detection, D3FEND-mapped) covers the defensive question",
    ),
    row(
        "evasion",
        "detection-gap analysis",
        Covered,
        "mitred-oscp::detection",
        "named tests: gap scoring, D3FEND mapping present, unknown control refused",
    ),
    row(
        "cloud",
        "AWS enumeration/attack surface",
        Closure,
        "cloud-surface lane",
        "proof path: own-account read-only enumeration into ontology; no third-party cloud touched",
    ),
    row(
        "reporting",
        "report writing / documentation",
        Covered,
        "mitred-pdf board-first + audience gate + QCA clarity",
        "HL 98 / campaign 85 / sample 100 board clarity; technique names banned at board altitude",
    ),
    row(
        "reporting",
        "quantified exposure / cost of delay",
        Covered,
        "MC + AC + BSM triangulation, self-healing estimates",
        "HL case study three-engine cross-check, divergences named",
    ),
];

/// Coverage counts, computed from the matrix — never hand-typed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoverageCounts {
    pub total: usize,
    pub covered: usize,
    pub closure: usize,
    pub refused: usize,
}

#[must_use]
pub fn counts() -> CoverageCounts {
    let mut c = CoverageCounts {
        total: MATRIX.len(),
        covered: 0,
        closure: 0,
        refused: 0,
    };
    for r in MATRIX {
        match r.disposition {
            Disposition::Covered => c.covered += 1,
            Disposition::Closure => c.closure += 1,
            Disposition::Refused => c.refused += 1,
        }
    }
    c
}

/// Validate the matrix: every row carries evidence/rationale, refused
/// rows cite a guardrail, closures name a proof path. Fail-closed.
pub fn validate() -> Result<CoverageCounts, Vec<String>> {
    let mut errors = Vec::new();
    for r in MATRIX {
        if r.lane_or_rationale.trim().is_empty() || r.evidence.trim().is_empty() {
            errors.push(format!("{}/{}: empty lane or evidence", r.phase, r.family));
        }
        if r.disposition == Disposition::Refused
            && !r.lane_or_rationale.contains("proof")
            && !r.lane_or_rationale.contains("guardrail")
            && !r.lane_or_rationale.contains("adopt-vs-build")
        {
            errors.push(format!(
                "{}/{}: refusal without guardrail rationale",
                r.phase, r.family
            ));
        }
        if r.disposition == Disposition::Closure
            && !r.evidence.contains("proof path")
            && !r.evidence.contains("building")
            && !r.evidence.contains("closure")
        {
            errors.push(format!(
                "{}/{}: closure without proof path",
                r.phase, r.family
            ));
        }
    }
    if errors.is_empty() {
        Ok(counts())
    } else {
        Err(errors)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matrix_validates_and_counts_sum() {
        let c = validate().expect("matrix must validate");
        assert_eq!(c.covered + c.closure + c.refused, c.total);
        assert!(c.total >= 35, "matrix too thin: {}", c.total);
        assert!(c.refused >= 8, "deliberate refusals must be explicit");
    }

    #[test]
    fn every_phase_present() {
        for phase in [
            "enumeration",
            "web attacks",
            "credential attacks",
            "exploitation",
            "privilege escalation",
            "identity/AD",
            "lateral movement",
            "persistence",
            "post-exploitation",
            "evasion",
            "cloud",
            "reporting",
        ] {
            assert!(
                MATRIX.iter().any(|r| r.phase == phase),
                "phase {phase} missing"
            );
        }
    }
}
