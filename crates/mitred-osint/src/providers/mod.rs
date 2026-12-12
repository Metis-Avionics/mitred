//! OSINT providers — the source inventory, as data.
//!
//! Providers are data, not code paths: the inventory below is the
//! verified table from `~/workspace/metis/osint/sources.md`
//! (verified 2026-12-10). Config may only LOWER a rate limit,
//! never raise it above the provider's documented limit.
//!
//! **BinaryEdge is deliberately absent.** Its API stopped on
//! 31 March 2025. Do not integrate it. (If a future reader wonders
//! why the provider list skips from ZoomEye to crt.sh: this is why.)
//!
//! Keyless providers first (crt.sh, RIPEstat, DNS): they need no
//! keys and unblock the pipeline. Keyed providers behind
//! `OsintError::MissingKey` — a provider that needs a key and has
//! none returns a typed error, never a silent skip, never a
//! partial result presented as complete.

#![forbid(unsafe_code)]

use crate::OsintError;

/// An OSINT provider. No BinaryEdge — dead since 31 March 2025.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum OsintProvider {
    Shodan,
    Censys,
    GreyNoise,
    Fofa,
    ZoomEye,
    /// Keyless.
    CrtSh,
    /// Keyless.
    Ripestat,
    /// Ireland register (CRO Open Services API).
    Cro,
    /// UK register (Companies House Public Data API).
    CompaniesHouse,
}

impl OsintProvider {
    /// Config / CLI name for the provider.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Shodan => "shodan",
            Self::Censys => "censys",
            Self::GreyNoise => "greynoise",
            Self::Fofa => "fofa",
            Self::ZoomEye => "zoomeye",
            Self::CrtSh => "crtsh",
            Self::Ripestat => "ripestat",
            Self::Cro => "cro",
            Self::CompaniesHouse => "companies_house",
        }
    }

    /// Parse a provider name from config / CLI. Unknown names are
    /// a config error (fail closed), never a silent skip.
    pub fn parse(name: &str) -> Result<Self, OsintError> {
        match name {
            "shodan" => Ok(Self::Shodan),
            "censys" => Ok(Self::Censys),
            "greynoise" => Ok(Self::GreyNoise),
            "fofa" => Ok(Self::Fofa),
            "zoomeye" => Ok(Self::ZoomEye),
            "crtsh" => Ok(Self::CrtSh),
            "ripestat" => Ok(Self::Ripestat),
            "cro" => Ok(Self::Cro),
            "companies_house" => Ok(Self::CompaniesHouse),
            // BinaryEdge is dead (31 March 2025) — naming it is an
            // error, not a provider.
            "binaryedge" => Err(OsintError::InvalidInput(
                "binaryedge is dead (API stopped 31 March 2025) and must not be integrated",
            )),
            other => Err(OsintError::UnknownProvider(other.to_string())),
        }
    }
}

/// Rate limit: requests per window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RateLimit {
    pub requests: u32,
    pub window_secs: u64,
}

/// The verified inventory entry for one provider.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct ProviderInfo {
    pub provider: OsintProvider,
    /// Documented rate limit. Config may only lower it.
    pub limit: RateLimit,
    /// Free tier, as verified 2026-12-10.
    pub free_tier: &'static str,
    /// Notes for the operator.
    pub notes: &'static str,
    /// Whether the provider needs an API key.
    pub requires_key: bool,
}

/// The verified provider inventory (sources.md, 2026-12-10).
pub static PROVIDER_INVENTORY: &[ProviderInfo] = &[
    ProviderInfo {
        provider: OsintProvider::Shodan,
        limit: RateLimit {
            requests: 1,
            window_secs: 1,
        },
        free_tier: "100 query credits/month",
        notes: "Membership $49 one-time; Freelancer $69/mo (10,000 credits) is the minimum for a national list.",
        requires_key: true,
    },
    ProviderInfo {
        provider: OsintProvider::Censys,
        limit: RateLimit {
            requests: 25,
            window_secs: 1,
        },
        free_tier: "100 credits/month (Platform v3, lookups only)",
        notes: "1 credit per lookup / search page / aggregate. 1 concurrent request on free/Starter.",
        requires_key: true,
    },
    ProviderInfo {
        provider: OsintProvider::GreyNoise,
        limit: RateLimit {
            requests: 10,
            window_secs: 86_400,
        },
        free_tier: "Community: 10 lookups/day unauthenticated; 50 searches/week free account",
        notes: "Enterprise API paid; one key per workspace, no scopes.",
        requires_key: true,
    },
    ProviderInfo {
        provider: OsintProvider::Fofa,
        limit: RateLimit {
            requests: 2,
            window_secs: 1,
        },
        free_tier: "API is paid-only (free credits non-commercial, no API)",
        notes: "Personal $25/mo.",
        requires_key: true,
    },
    ProviderInfo {
        provider: OsintProvider::ZoomEye,
        limit: RateLimit {
            requests: 5,
            window_secs: 86_400,
        },
        free_tier: "5 results/day free; 3,000/month free",
        notes: "Paid from ~$19/mo.",
        requires_key: true,
    },
    ProviderInfo {
        provider: OsintProvider::CrtSh,
        limit: RateLimit {
            requests: 1,
            window_secs: 5,
        },
        free_tier: "Free, keyless",
        notes: "Slow (10-20 s) on large wildcard queries; bind at 25 s. Use first, always.",
        requires_key: false,
    },
    ProviderInfo {
        provider: OsintProvider::Ripestat,
        limit: RateLimit {
            requests: 8,
            window_secs: 1,
        },
        free_tier: "Free, keyless (register above 1,000 req/day)",
        notes: "8 concurrent requests per IP; `sourceapp` param requested. Use first, always.",
        requires_key: false,
    },
    ProviderInfo {
        provider: OsintProvider::Cro,
        limit: RateLimit {
            requests: 1,
            window_secs: 1,
        },
        free_tier: "Free search; paid document images ~€2.50",
        notes: "CRO Open Services API (sign-up required); daily open dataset on data.gov.ie (CC BY 4.0). RBO register restricted — mitred does NOT collect it.",
        requires_key: false,
    },
    ProviderInfo {
        provider: OsintProvider::CompaniesHouse,
        limit: RateLimit {
            requests: 600,
            window_secs: 300,
        },
        free_tier: "Free key (Developer Hub)",
        notes: "HTTP Basic, key as username. 600 req / 5 min per key.",
        requires_key: true,
    },
];

/// Look up a provider's verified inventory entry.
pub fn provider_info(provider: OsintProvider) -> &'static ProviderInfo {
    PROVIDER_INVENTORY
        .iter()
        .find(|info| info.provider == provider)
        .expect("every provider has an inventory entry")
}

/// The provider trait: exactly `name`, `search`, `lookup`,
/// `rate_limit`, `cost`, `requires_key`.
///
/// A provider that needs a key and has none returns
/// `OsintError::MissingKey` — never a silent skip.
pub trait Provider {
    fn name(&self) -> &'static str;
    fn search(&self, _query: &str) -> Result<Vec<serde_json::Value>, OsintError>;
    fn lookup(&self, _key: &str) -> Result<serde_json::Value, OsintError>;
    fn rate_limit(&self) -> RateLimit;
    /// Credits per call, for budgeting.
    fn cost(&self) -> u32;
    fn requires_key(&self) -> bool;
}

use serde::{Deserialize, Serialize};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inventory_covers_every_provider() {
        for provider in [
            OsintProvider::Shodan,
            OsintProvider::Censys,
            OsintProvider::GreyNoise,
            OsintProvider::Fofa,
            OsintProvider::ZoomEye,
            OsintProvider::CrtSh,
            OsintProvider::Ripestat,
            OsintProvider::Cro,
            OsintProvider::CompaniesHouse,
        ] {
            let info = provider_info(provider);
            assert_eq!(info.provider, provider);
        }
        // No BinaryEdge in the inventory: dead since 31 March 2025.
        assert_eq!(PROVIDER_INVENTORY.len(), 9);
    }

    #[test]
    fn binaryedge_is_rejected_not_a_provider() {
        assert!(matches!(
            OsintProvider::parse("binaryedge"),
            Err(OsintError::InvalidInput(_))
        ));
        assert!(matches!(
            OsintProvider::parse("nosuchprovider"),
            Err(OsintError::UnknownProvider(_))
        ));
    }

    #[test]
    fn keyless_providers_need_no_key() {
        assert!(!provider_info(OsintProvider::CrtSh).requires_key);
        assert!(!provider_info(OsintProvider::Ripestat).requires_key);
        assert!(!provider_info(OsintProvider::Cro).requires_key);
        assert!(provider_info(OsintProvider::Shodan).requires_key);
    }
}
