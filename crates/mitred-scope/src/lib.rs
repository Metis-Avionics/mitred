//! Scope + authorization validation — the fail-closed gate.
//!
//! Purpose: the single enforcement point that decides whether mitred
//! may touch a target at all. Every runner (scanner, probe, red-team
//! scenario, PoC) must call [`validate_run`] BEFORE doing anything.
//! This crate is REAL, not a stub: the rules are pure logic over the
//! loaded config, so they are implemented and tested here — unlike
//! the Python prototype, where enforcement was designed but not
//! implemented. The CLI's `scope` subcommand exercises it today.
//!
//! Fail-closed rules (see docs/guardrails.md):
//! - No scope record (empty owner or no targets) -> refuse.
//! - Target not in the scope allowlist -> refuse. This includes
//!   localhost services that are not listed, and any host outside
//!   the allowlist.
//! - Target on the program's out-of-scope list -> refuse, even if
//!   otherwise reachable.
//! - Testing type outside the program's allowed list -> refuse.
//! - Scope expired (`scope.expires` date passed) -> refuse.
//! - Target is not flagged `test_only` and the operation is a
//!   red-team scenario or PoC -> refuse. Production is never a
//!   default.
//! - Any refusal exits non-zero with a message naming the rule.
//!
//! Inputs: the loaded [`Config`](mitred_config::Config) plus the
//! target, the operation, the testing type (if known), and today's
//! date (passed in so the gate is pure and testable — the CLI
//! supplies the real date).

#![forbid(unsafe_code)]

use chrono::NaiveDate;
use mitred_config::Config;
use mitred_core::{MitredError, Operation};

/// Validate that a run may touch `target`.
///
/// Returns `Ok(())` when the run is allowed; `Err(MitredError::Scope)`
/// naming the rule otherwise. `testing_type` is the finding type
/// being pursued (e.g. "RCE", "IDOR") when known — it is checked
/// against the program's allowed list; pass `None` for operations
/// that do not pursue a specific finding type.
pub fn validate_run(
    config: &Config,
    target: &str,
    operation: Operation,
    testing_type: Option<&str>,
    today: NaiveDate,
) -> Result<(), MitredError> {
    check_scope_record(config, today)?;
    let matched = find_target(config, target).ok_or_else(|| {
        MitredError::Scope(format!(
            "target '{target}' is not in the scope allowlist ({} targets listed); \
             only allowlisted targets may be touched",
            config.scope.targets.len()
        ))
    })?;

    if let Some(program) = &config.scope.program
        && program.out_of_scope.iter().any(|t| t == target)
    {
        return Err(MitredError::Scope(format!(
            "target '{target}' is on the program's out-of-scope list; refused even though reachable"
        )));
    }
    if let Some(program) = &config.scope.program
        && let Some(testing_type) = testing_type
        && !program.allowed_types.is_empty()
        && !program.allowed_types.iter().any(|t| t == testing_type)
    {
        return Err(MitredError::Scope(format!(
            "testing type '{testing_type}' is not in the program's allowed list"
        )));
    }

    if operation.requires_test_only_target() && !matched.test_only {
        return Err(MitredError::Scope(format!(
            "operation '{}' requires a test-only target, but '{target}' is not flagged test_only; \
             production is never a default",
            operation.as_str()
        )));
    }
    Ok(())
}

/// Validate the scope record itself: present, owned, unexpired.
///
/// Called by [`validate_run`] and by the CLI's `scope` subcommand.
/// An unparsable expiry date is a refusal, not a pass — fail-closed.
pub fn check_scope_record(config: &Config, today: NaiveDate) -> Result<(), MitredError> {
    if config.scope.owner.trim().is_empty() {
        return Err(MitredError::Scope(
            "no scope owner: [scope] owner is required".to_string(),
        ));
    }
    if config.scope.targets.is_empty() {
        return Err(MitredError::Scope(
            "no scope targets: [[scope.targets]] is required".to_string(),
        ));
    }
    if config.scope.expires.trim().is_empty() {
        return Err(MitredError::Scope(
            "no scope expiry: [scope] expires is required".to_string(),
        ));
    }
    let expires =
        NaiveDate::parse_from_str(config.scope.expires.trim(), "%Y-%m-%d").map_err(|_| {
            MitredError::Scope(format!(
                "scope expiry '{}' is not an ISO date (YYYY-MM-DD)",
                config.scope.expires
            ))
        })?;
    if today >= expires {
        return Err(MitredError::Scope(format!(
            "scope expired on {expires}; runs on/after the expiry date are refused"
        )));
    }
    Ok(())
}

fn find_target<'a>(config: &'a Config, target: &str) -> Option<&'a mitred_config::ScopeTarget> {
    config
        .scope
        .targets
        .iter()
        .find(|t| t.path.as_deref() == Some(target) || t.url.as_deref() == Some(target))
}

#[cfg(test)]
mod tests {
    use super::*;
    use mitred_config::ScopeProgram;
    use mitred_core::Operation;

    fn test_config() -> Config {
        let toml = r#"
            schema_version = 1
            [scope]
            owner = "Leo"
            basis = "own repo"
            expires = "2027-06-10"
            [[scope.targets]]
            kind = "repo"
            path = "/home/hatch/workspace/metis/theSix"
            [[scope.targets]]
            kind = "test-instance"
            url = "http://127.0.0.1:8080"
            test_only = true
        "#;
        toml::from_str(toml).expect("test config parses")
    }

    fn date(s: &str) -> NaiveDate {
        NaiveDate::parse_from_str(s, "%Y-%m-%d").expect("test date parses")
    }

    #[test]
    fn accepts_a_listed_test_only_target() {
        let config = test_config();
        assert!(
            validate_run(
                &config,
                "http://127.0.0.1:8080",
                Operation::Prove,
                None,
                date("2026-12-10"),
            )
            .is_ok()
        );
    }

    #[test]
    fn refuses_an_unlisted_target() {
        let config = test_config();
        let err = validate_run(
            &config,
            "http://127.0.0.1:9999",
            Operation::Scan,
            None,
            date("2026-12-10"),
        )
        .expect_err("unlisted target is refused");
        assert!(matches!(err, MitredError::Scope(_)));
    }

    #[test]
    fn refuses_red_team_against_a_non_test_only_target() {
        let config = test_config();
        let err = validate_run(
            &config,
            "/home/hatch/workspace/metis/theSix",
            Operation::RedTeam,
            None,
            date("2026-12-10"),
        )
        .expect_err("red-team against a non-test-only target is refused");
        assert!(matches!(err, MitredError::Scope(_)));
    }

    #[test]
    fn refuses_an_expired_scope() {
        let config = test_config();
        let err = check_scope_record(&config, date("2027-06-10"))
            .expect_err("scope on/after expiry is refused");
        assert!(matches!(err, MitredError::Scope(_)));
    }

    #[test]
    fn refuses_a_disallowed_testing_type() {
        let mut config = test_config();
        config.scope.program = Some(ScopeProgram {
            name: "Example".to_string(),
            platform: "HackerOne".to_string(),
            scope_urls: vec!["http://127.0.0.1:8080".to_string()],
            allowed_types: vec!["IDOR".to_string()],
            out_of_scope: vec![],
        });
        let err = validate_run(
            &config,
            "http://127.0.0.1:8080",
            Operation::Prove,
            Some("RCE"),
            date("2026-12-10"),
        )
        .expect_err("disallowed testing type is refused");
        assert!(matches!(err, MitredError::Scope(_)));
    }

    #[test]
    fn accepts_an_allowed_testing_type() {
        let mut config = test_config();
        config.scope.program = Some(ScopeProgram {
            name: "Example".to_string(),
            platform: "HackerOne".to_string(),
            scope_urls: vec![],
            allowed_types: vec!["RCE".to_string()],
            out_of_scope: vec![],
        });
        assert!(
            validate_run(
                &config,
                "http://127.0.0.1:8080",
                Operation::Prove,
                Some("RCE"),
                date("2026-12-10"),
            )
            .is_ok()
        );
    }
}
