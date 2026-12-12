//! Response cache — keyed by (source, query, retrieved_at).
//!
//! Caching is mandatory, not optional: every provider response is
//! cached with a per-source TTL, so re-running `enumerate` never
//! re-spends credits for unchanged data. The Shodan free tier
//! covers ~100 entities/month; the cache is what makes that
//! survivable.
//!
//! Status: SCAFFOLD — the key shape is real; storage is not
//! implemented yet.

#![forbid(unsafe_code)]

use crate::OsintError;
use serde::{Deserialize, Serialize};

/// Cache key: (source, query, retrieved_at).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CacheKey {
    pub source: String,
    pub query: String,
    pub retrieved_at: String,
}

/// One cached provider response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheEntry {
    pub key: CacheKey,
    /// SHA-256 hash of the raw payload (the payload itself is
    /// stored with the entry, redacted for secrets).
    pub payload_hash: String,
    /// TTL in days for this entry (per-source overrides apply).
    pub ttl_days: u32,
}

/// Look a response up in the cache. Scaffold — not implemented.
pub fn lookup(_key: &CacheKey) -> Result<Option<CacheEntry>, OsintError> {
    Err(OsintError::Scaffold(
        "mitred_osint::cache::lookup is scaffold-only: response cache not implemented yet",
    ))
}

/// Store a response in the cache. Scaffold — not implemented.
pub fn store(_entry: &CacheEntry) -> Result<(), OsintError> {
    Err(OsintError::Scaffold(
        "mitred_osint::cache::store is scaffold-only: response cache not implemented yet",
    ))
}
