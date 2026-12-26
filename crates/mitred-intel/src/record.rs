//! Unified intel record, provenance, snapshot merge/dedup.
//!
//! Every source parser produces [`IntelRecord`]s plus [`Provenance`];
//! [`Snapshot::from_ingests`] merges records that share a CVE id
//! across sources into one record whose `sources` set names every
//! contributor. Merge is commutative and deterministic: ingesting
//! the same documents in any order yields a byte-identical snapshot
//! (and therefore identical N-Quads), which the tests pin.

use std::collections::{BTreeMap, BTreeSet};

use sha2::{Digest, Sha256};

use crate::error::{IntelError, SkippedRecord};

/// Hard cap on one feed document. The full KEV catalog is ~2 MB;
/// NVD API pages and OSV records are far smaller. Anything larger is
/// refused rather than buffered unboundedly (fail-closed).
pub const MAX_INPUT_BYTES: usize = 128 * 1024 * 1024;

/// A known-vulnerability intelligence source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Source {
    /// CISA Known Exploited Vulnerabilities catalog (JSON feed).
    CisaKev,
    /// NVD CVE API 2.0 responses.
    Nvd,
    /// OSV records (api.osv.dev / OSV schema JSON).
    Osv,
    /// Exploit-DB `files_exploits.csv` index.
    ExploitDb,
    /// VulnHub scenario fixtures. Fixtures only — VulnHub publishes
    /// no machine-readable feed/API, so there is no live ingest;
    /// see the closure recorded in `vulnhub` and the crate README.
    VulnHubFixture,
}

impl Source {
    /// Stable kebab-case label used in provenance, quads and reports.
    pub fn as_str(self) -> &'static str {
        match self {
            Source::CisaKev => "cisa-kev",
            Source::Nvd => "nvd",
            Source::Osv => "osv",
            Source::ExploitDb => "exploit-db",
            Source::VulnHubFixture => "vulnhub-fixture",
        }
    }
}

/// Where one ingested document came from. Attached to every ingest
/// and carried into the snapshot and the quad graph, so a prior can
/// always be traced back to the exact bytes that produced it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Provenance {
    /// Source feed.
    pub source: Source,
    /// Caller-supplied origin label, e.g.
    /// `live:https://www.cisa.gov/.../known_exploited_vulnerabilities.json`
    /// or `fixture:SAMPLE authored`. Never empty (enforced).
    pub origin_label: String,
    /// Caller-supplied ISO-8601 timestamp of fetch/recording. The
    /// library never reads a clock; determinism is the caller's to
    /// keep. Never empty (enforced).
    pub recorded_at: String,
    /// Feed version when the document carries one: KEV
    /// `catalogVersion`, NVD API `version`, OSV `schema_version`.
    pub feed_version: Option<String>,
    /// Lowercase hex SHA-256 of the exact input bytes.
    pub sha256_hex: String,
    /// Input size in bytes.
    pub input_bytes: usize,
}

impl Provenance {
    /// Build provenance for `bytes`, refusing empty labels.
    pub fn new(
        source: Source,
        origin_label: &str,
        recorded_at: &str,
        feed_version: Option<String>,
        bytes: &[u8],
    ) -> Result<Self, IntelError> {
        if origin_label.trim().is_empty() {
            return Err(IntelError::EmptyProvenance("origin_label"));
        }
        if recorded_at.trim().is_empty() {
            return Err(IntelError::EmptyProvenance("recorded_at"));
        }
        if bytes.len() > MAX_INPUT_BYTES {
            return Err(IntelError::InputTooLarge {
                bytes: bytes.len(),
                cap: MAX_INPUT_BYTES,
            });
        }
        Ok(Provenance {
            source,
            origin_label: origin_label.to_string(),
            recorded_at: recorded_at.to_string(),
            feed_version,
            sha256_hex: sha256_hex(bytes),
            input_bytes: bytes.len(),
        })
    }
}

/// Lowercase hex SHA-256 of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// A CVSS score as reported by a source. The base score is stored
/// as integer tenths (10.0 → 100) so records stay `Eq`/`Ord` and
/// merge deterministically without float comparison. OSV severity
/// entries carry a vector but no numeric score; that is represented
/// honestly as `base_score_tenths: None` rather than computed here.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct CvssScore {
    /// CVSS version string as reported ("3.1", "2.0", …).
    pub version: String,
    /// Base score × 10, 0..=100, when the source reported one.
    pub base_score_tenths: Option<u16>,
    /// Vector string when the source reported one.
    pub vector: Option<String>,
}

impl CvssScore {
    /// Base score formatted with one decimal ("10.0", "7.5").
    pub fn base_score_display(&self) -> Option<String> {
        self.base_score_tenths
            .map(|t| format!("{}.{}", t / 10, t % 10))
    }
}

/// One known-vulnerability record, unified across sources.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntelRecord {
    /// Identity used for display/subject IRIs: the CVE id when known,
    /// else a source-scoped id (`GHSA-…`, `EDB-12345`).
    pub primary_id: String,
    /// Normalized (uppercase, shape-validated) CVE id, when known.
    pub cve_id: Option<String>,
    /// Every source that contributed to this record.
    pub sources: BTreeSet<Source>,
    /// Listed in CISA KEV (or mirrored via NVD `cisaExploitAdd`):
    /// exploitation in the wild is confirmed by CISA.
    pub known_exploited: bool,
    /// KEV reports known ransomware campaign use.
    pub ransomware_known: bool,
    /// A public exploit is indexed (Exploit-DB row, or OSV
    /// `EVIDENCE` reference). Weaker than `known_exploited`: an
    /// exploit existing is not proof it is used in the wild.
    pub exploit_available: bool,
    /// Best CVSS score reported by any contributing source.
    pub cvss: Option<CvssScore>,
    /// Normalized `CWE-<n>` ids.
    pub cwe_ids: BTreeSet<String>,
    /// Affected products as `vendor product`, package names, or CPE
    /// vendor/product tokens, per source.
    pub affected_products: BTreeSet<String>,
    /// Short title/name when a source provides one.
    pub title: Option<String>,
    /// Longer summary/description when a source provides one.
    pub summary: Option<String>,
    /// Earliest publication date/datetime reported (ISO string).
    pub published: Option<String>,
    /// Latest modification date/datetime reported (ISO string).
    pub modified: Option<String>,
    /// Date added to KEV (`YYYY-MM-DD`), when listed.
    pub kev_date_added: Option<String>,
    /// Reference URLs / source-scoped ids (`EDB-12345`).
    pub references: BTreeSet<String>,
}

impl IntelRecord {
    /// Blank record for parsers to fill in.
    pub fn new(primary_id: String, cve_id: Option<String>, source: Source) -> Self {
        IntelRecord {
            primary_id,
            cve_id,
            sources: BTreeSet::from([source]),
            known_exploited: false,
            ransomware_known: false,
            exploit_available: false,
            cvss: None,
            cwe_ids: BTreeSet::new(),
            affected_products: BTreeSet::new(),
            title: None,
            summary: None,
            published: None,
            modified: None,
            kev_date_added: None,
            references: BTreeSet::new(),
        }
    }

    /// Merge key: CVE id when present, else the source-scoped
    /// primary id. Two records merge iff their keys are equal, so a
    /// CVE-less Exploit-DB row never merges into a CVE record.
    pub fn merge_key(&self) -> &str {
        self.cve_id.as_deref().unwrap_or(&self.primary_id)
    }
}

/// Merge two records with the same merge key. Commutative and
/// deterministic: set union, boolean OR, earliest `published`,
/// latest `modified`/`kev_date_added`, highest CVSS base score
/// (ties broken lexicographically), lexicographically smallest
/// title/summary. The lexicographic choices are arbitrary but
/// stable — determinism is the requirement, not editorial quality.
pub fn merge_records(a: IntelRecord, b: IntelRecord) -> IntelRecord {
    debug_assert_eq!(a.merge_key(), b.merge_key());
    let cve_id = a.cve_id.clone().or_else(|| b.cve_id.clone());
    let primary_id = match &cve_id {
        Some(cve) => cve.clone(),
        None => a.primary_id.clone().min(b.primary_id.clone()),
    };
    IntelRecord {
        primary_id,
        cve_id,
        sources: a.sources.union(&b.sources).copied().collect(),
        known_exploited: a.known_exploited || b.known_exploited,
        ransomware_known: a.ransomware_known || b.ransomware_known,
        exploit_available: a.exploit_available || b.exploit_available,
        cvss: merge_cvss(a.cvss, b.cvss),
        cwe_ids: a.cwe_ids.union(&b.cwe_ids).cloned().collect(),
        affected_products: a
            .affected_products
            .union(&b.affected_products)
            .cloned()
            .collect(),
        title: min_some(a.title, b.title),
        summary: min_some(a.summary, b.summary),
        published: min_some(a.published, b.published),
        modified: max_some(a.modified, b.modified),
        kev_date_added: max_some(a.kev_date_added, b.kev_date_added),
        references: a.references.union(&b.references).cloned().collect(),
    }
}

fn merge_cvss(a: Option<CvssScore>, b: Option<CvssScore>) -> Option<CvssScore> {
    match (a, b) {
        (None, x) | (x, None) => x,
        (Some(x), Some(y)) => {
            // Prefer a numeric score, then the higher score, then
            // lexicographically smaller (version, vector) for a
            // stable, order-independent result.
            let key = |c: &CvssScore| (c.base_score_tenths.is_some(), c.base_score_tenths);
            if key(&x) != key(&y) {
                if key(&x) > key(&y) { Some(x) } else { Some(y) }
            } else if (x.version.as_str(), x.vector.as_deref())
                <= (y.version.as_str(), y.vector.as_deref())
            {
                Some(x)
            } else {
                Some(y)
            }
        }
    }
}

fn min_some(a: Option<String>, b: Option<String>) -> Option<String> {
    match (a, b) {
        (None, x) | (x, None) => x,
        (Some(x), Some(y)) => Some(x.min(y)),
    }
}

fn max_some(a: Option<String>, b: Option<String>) -> Option<String> {
    match (a, b) {
        (None, x) | (x, None) => x,
        (Some(x), Some(y)) => Some(x.max(y)),
    }
}

/// Result of parsing one feed document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ingest {
    /// Provenance of the document these records came from.
    pub provenance: Provenance,
    /// Records accepted, in document order (snapshot sorts/merges).
    pub records: Vec<IntelRecord>,
    /// Records refused, with reasons. Never silently dropped.
    pub skipped: Vec<SkippedRecord>,
    /// Non-fatal accounting notes (e.g. documented placeholder
    /// values dropped, per-record caps applied), sorted.
    pub warnings: Vec<String>,
}

/// A merged, deterministically ordered set of intel records with
/// full provenance and skip accounting. This is what the prior API
/// and quad emission consume.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Snapshot {
    /// Merged records sorted by merge key.
    pub records: Vec<IntelRecord>,
    /// Provenance of every ingested document, sorted.
    pub provenances: Vec<Provenance>,
    /// Every skipped record across all ingests, sorted.
    pub skipped: Vec<SkippedRecord>,
    /// Every warning across all ingests, sorted and deduplicated.
    pub warnings: Vec<String>,
}

impl Snapshot {
    /// Merge any number of ingests into one snapshot. Order of
    /// `ingests` does not affect the result.
    pub fn from_ingests(ingests: Vec<Ingest>) -> Snapshot {
        let mut by_key: BTreeMap<String, IntelRecord> = BTreeMap::new();
        let mut provenances = Vec::new();
        let mut skipped = Vec::new();
        let mut warnings = BTreeSet::new();
        for ingest in ingests {
            provenances.push(ingest.provenance);
            skipped.extend(ingest.skipped);
            warnings.extend(ingest.warnings);
            for record in ingest.records {
                match by_key.remove(record.merge_key()) {
                    Some(existing) => {
                        let merged = merge_records(existing, record);
                        by_key.insert(merged.merge_key().to_string(), merged);
                    }
                    None => {
                        by_key.insert(record.merge_key().to_string(), record);
                    }
                }
            }
        }
        provenances.sort();
        provenances.dedup();
        skipped.sort();
        Snapshot {
            records: by_key.into_values().collect(),
            provenances,
            skipped,
            warnings: warnings.into_iter().collect(),
        }
    }

    /// Look up a record by exact CVE id (case-insensitive input).
    pub fn by_cve(&self, cve_id: &str) -> Option<&IntelRecord> {
        let normalized = normalize_cve_id(cve_id)?;
        self.records
            .iter()
            .find(|r| r.cve_id.as_deref() == Some(normalized.as_str()))
    }
}

/// Validate and normalize a CVE id: `CVE-<4-digit year>-<4+ digits>`,
/// returned uppercase. `None` for anything else.
pub fn normalize_cve_id(raw: &str) -> Option<String> {
    let upper = raw.trim().to_ascii_uppercase();
    let rest = upper.strip_prefix("CVE-")?;
    let (year, seq) = rest.split_once('-')?;
    if year.len() == 4
        && year.bytes().all(|b| b.is_ascii_digit())
        && seq.len() >= 4
        && seq.bytes().all(|b| b.is_ascii_digit())
    {
        Some(upper)
    } else {
        None
    }
}

/// Validate and normalize a CWE id: `CWE-<digits>`, uppercase.
/// NVD placeholders (`NVD-CWE-Other`, `NVD-CWE-noinfo`) are *not*
/// CWE ids and return `None`; the NVD parser accounts for them
/// explicitly instead of inventing a weakness.
pub fn normalize_cwe_id(raw: &str) -> Option<String> {
    let upper = raw.trim().to_ascii_uppercase();
    let digits = upper.strip_prefix("CWE-")?;
    if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
        Some(upper)
    } else {
        None
    }
}

/// Shape-check an ISO calendar date `YYYY-MM-DD` with plausible
/// month/day ranges. (Full calendar validity, e.g. Feb 30, is not
/// checked; feeds are the authority on their own dates.)
pub fn is_iso_date(raw: &str) -> bool {
    let b = raw.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return false;
    }
    let digits = |range: std::ops::Range<usize>| raw[range].bytes().all(|c| c.is_ascii_digit());
    if !(digits(0..4) && digits(5..7) && digits(8..10)) {
        return false;
    }
    let month: u32 = raw[5..7].parse().unwrap_or(0);
    let day: u32 = raw[8..10].parse().unwrap_or(0);
    (1..=12).contains(&month) && (1..=31).contains(&day)
}

/// Shape-check an ISO date or datetime: `YYYY-MM-DD` optionally
/// followed by `T…`. Feed timestamps vary in precision/zone; the
/// date part is what ordering and display rely on.
pub fn is_iso_datetime(raw: &str) -> bool {
    // Byte-based: slicing at 10 panics when a multibyte char
    // straddles the boundary in hostile feed input.
    let b = raw.as_bytes();
    b.len() >= 10 && raw.get(..10).is_some_and(is_iso_date) && (b.len() == 10 || b[10] == b'T')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_known_vector() {
        // FIPS 180-4 example: SHA-256("abc").
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn provenance_refuses_empty_labels() {
        assert!(matches!(
            Provenance::new(Source::CisaKev, "", "2026-12-18T00:00:00Z", None, b"{}"),
            Err(IntelError::EmptyProvenance("origin_label"))
        ));
        assert!(matches!(
            Provenance::new(Source::CisaKev, "fixture:SAMPLE", " ", None, b"{}"),
            Err(IntelError::EmptyProvenance("recorded_at"))
        ));
    }

    #[test]
    fn cve_and_cwe_normalization_is_strict() {
        assert_eq!(
            normalize_cve_id("cve-2021-44228").as_deref(),
            Some("CVE-2021-44228")
        );
        assert_eq!(normalize_cve_id("CVE-21-44228"), None);
        assert_eq!(normalize_cve_id("CVE-2021-442"), None);
        assert_eq!(normalize_cve_id("GHSA-jfh8-c2jp-5v3q"), None);
        assert_eq!(normalize_cwe_id("cwe-862").as_deref(), Some("CWE-862"));
        assert_eq!(normalize_cwe_id("NVD-CWE-Other"), None);
        assert_eq!(normalize_cwe_id("CWE-"), None);
    }

    #[test]
    fn iso_date_shape_check() {
        assert!(is_iso_date("2021-12-10"));
        assert!(!is_iso_date("2021-13-10"));
        assert!(!is_iso_date("10/12/2021"));
        assert!(is_iso_datetime("2021-12-10T10:15:09.143"));
        assert!(!is_iso_datetime("2021-12-10 10:15:09"));
    }
}
