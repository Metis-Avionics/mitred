//! Provenance — every fact carries its source.
//!
//! Provenance-first, after `prv-osint-db` (economic-prv PR #9,
//! `crates/osint_db`): every fact carries `source`, `source_url`,
//! `retrieved_at`, `content_hash` and a confidence with its basis.
//! A fact without a source is not stored as evidence. The
//! `SourceRecord` shape is reused verbatim from prv-osint-db, with
//! two changes: a `SourceKind::OsintProvider` variant, and a
//! `licence` field recording the terms under which the data may be
//! stored and re-published.

#![forbid(unsafe_code)]

use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};

/// Provenance of one fact: where it came from, when, and its hash.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Provenance {
    pub source: String,
    pub source_url: String,
    pub retrieved_at: DateTime<Utc>,
    /// `sha256:<hex>` of the raw payload.
    pub content_hash: String,
}

/// Jurisdiction a source or entity belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Jurisdiction {
    Ireland,
    EuropeanUnion,
    UnitedKingdom,
    International,
}

/// Kind of a source record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SourceKind {
    Statute,
    Regulation,
    GovernmentGuidance,
    StatisticalRelease,
    Research,
    Proposal,
    Journalism,
    /// OSINT provider (Shodan, Censys, GreyNoise, FOFA, ZoomEye,
    /// crt.sh, RIPEstat, CRO, Companies House). New vs prv-osint-db.
    OsintProvider,
}

/// A source record, reused verbatim from prv-osint-db
/// (`SourceRecord`), plus a `licence` field.
///
/// Licence matters: CRO open data is CC BY 4.0; Shodan/Censys
/// data is licensed, not owned — it may be stored for the
/// engagement but not re-published as a dataset.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceRecord {
    /// e.g. `ie-cro-core`, `shodan-host`.
    pub id: String,
    pub title: String,
    /// e.g. `Companies Registration Office`.
    pub publisher: String,
    pub url: String,
    pub jurisdiction: Jurisdiction,
    pub kind: SourceKind,
    pub published: NaiveDate,
    pub effective_from: Option<NaiveDate>,
    pub effective_to: Option<NaiveDate>,
    pub retrieved: NaiveDate,
    /// `"catalog-only:verify-at-ingest"` until fetched.
    pub content_hash: String,
    /// Terms under which the data may be stored / re-published.
    pub licence: Option<String>,
}
