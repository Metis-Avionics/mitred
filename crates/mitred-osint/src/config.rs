//! `[osint]` config validation (fail closed).
//!
//! The `[osint]` shape lives in `mitred_config::OsintConfig`
//! (the whole file deserializes in one place); this module owns
//! the validation, which needs the provider inventory that lives
//! in this crate. Validation rules (fail closed):
//!
//! - Unknown provider name → config error, run refuses to start.
//! - A market in `markets` that is not verified → config error.
//! - A rate limit above the provider's documented limit → config
//!   error.
//!
//! Keys are NEVER in the config file. The config names the
//! environment variable that holds a key, never the key itself.
//! A key variable named in `[osint.keys]` that is unset in the
//! environment means that provider is skipped with a warning and
//! the run is marked partial — that rule is enforced by the
//! runner, not here.

#![forbid(unsafe_code)]

use crate::OsintError;
use crate::providers::{OsintProvider, provider_info};

pub use mitred_config::{OsintBudget, OsintCacheConfig, OsintConfig, RateLimitConfig};

/// Validate an `[osint]` config, fail closed.
pub fn validate_config(config: &OsintConfig) -> Result<(), OsintError> {
    for market in &config.markets {
        crate::verify_market(market)?;
    }
    if !config.markets.is_empty() {
        crate::verify_market(&config.default_market)?;
    }
    for name in &config.providers {
        let provider = OsintProvider::parse(name)?;
        if let Some(configured) = config.rate_limits.get(name) {
            let documented = provider_info(provider).limit;
            // A configured limit above the documented limit is an
            // error. Config may only lower a limit, never raise
            // it. Compare as requests-per-second.
            let configured_rps = configured.requests as f64 / configured.window_secs.max(1) as f64;
            let documented_rps = documented.requests as f64 / documented.window_secs.max(1) as f64;
            if configured_rps > documented_rps {
                return Err(OsintError::RateLimitAboveDocumented(name.clone()));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn config_with(markets: Vec<&str>, providers: Vec<&str>) -> OsintConfig {
        OsintConfig {
            markets: markets.iter().map(|s| s.to_string()).collect(),
            default_market: "ie".to_string(),
            providers: providers.iter().map(|s| s.to_string()).collect(),
            keys: HashMap::new(),
            rate_limits: HashMap::new(),
            cache: OsintCacheConfig::default(),
            budget: OsintBudget::default(),
        }
    }

    #[test]
    fn unknown_provider_is_a_config_error() {
        let config = config_with(vec!["ie"], vec!["nosuchprovider"]);
        assert!(matches!(
            validate_config(&config),
            Err(OsintError::UnknownProvider(_))
        ));
    }

    #[test]
    fn unverified_market_is_a_config_error() {
        let config = config_with(vec!["apac"], vec![]);
        assert!(matches!(
            validate_config(&config),
            Err(OsintError::UnverifiedMarket(_))
        ));
    }

    #[test]
    fn rate_limit_above_documented_is_a_config_error() {
        let mut config = config_with(vec!["ie"], vec!["shodan"]);
        config.rate_limits.insert(
            "shodan".to_string(),
            RateLimitConfig {
                requests: 100,
                window_secs: 1,
            },
        );
        assert!(matches!(
            validate_config(&config),
            Err(OsintError::RateLimitAboveDocumented(_))
        ));
    }

    #[test]
    fn phase_1_config_validates() {
        let config = config_with(vec!["ie", "gb"], vec!["crtsh", "ripestat"]);
        assert!(validate_config(&config).is_ok());
    }
}
