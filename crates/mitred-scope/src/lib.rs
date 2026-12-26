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
//! Inputs: the loaded [`mitred_config::Config`] plus the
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
    if suspicious_target(target) {
        return Err(MitredError::Scope(format!(
            "target '{target}' contains userinfo/fragment/backslash/traversal/encoded-separator shapes; refused"
        )));
    }
    let matched = find_target(config, target).ok_or_else(|| {
        MitredError::Scope(format!(
            "target '{target}' is not in the scope allowlist ({} targets listed); \
             only allowlisted targets may be touched",
            config.scope.targets.len()
        ))
    })?;

    if let Some(program) = &config.scope.program {
        // Out-of-scope wins over the allowlist, and matching is
        // normalised (trailing slash / scheme) plus path-boundary
        // prefix, so `https://x.test/` cannot slip past an
        // out-of-scope `https://x.test` entry (fail-open sweep
        // 2026-12-19).
        if program
            .out_of_scope
            .iter()
            .any(|t| target_matches_entry(target, t, true))
        {
            return Err(MitredError::Scope(format!(
                "target '{target}' is on the program's out-of-scope list; refused even though reachable"
            )));
        }
        // The program's published scope is authoritative for a
        // bounty run: an operator allowlist entry the program does
        // not list is not authorisation.
        if !program.scope_urls.is_empty()
            && !program
                .scope_urls
                .iter()
                .any(|t| target_matches_entry(target, t, false))
        {
            return Err(MitredError::Scope(format!(
                "target '{target}' is not in the program's published scope_urls; \
                 the operator allowlist alone is not bounty authorisation"
            )));
        }
        // An empty allowed_types list on an active program allows
        // nothing; with no program restriction recorded at all
        // (own-repo basis, inert template) there is no list to
        // check against. check_scope_record refuses an active
        // program with an empty list before this point.
        // None is not a wildcard: an active program run that is not
        // read-only must name its testing type so allowed_types is
        // actually enforced (round-two: CLI passed None always).
        if program_active(program) && operation != Operation::ReadOnly {
            let Some(testing_type) = testing_type else {
                return Err(MitredError::Scope(
                    "active bounty program: testing type is required (None does not bypass allowed_types)".to_string(),
                ));
            };
            if !program.allowed_types.iter().any(|t| t == testing_type) {
                return Err(MitredError::Scope(format!(
                    "testing type '{testing_type}' is not in the program's allowed list \
                 (an empty allowed_types list allows nothing, never everything)"
                )));
            }
        }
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

/// A `[scope.program]` section counts as a real program when any
/// field is filled. The shipped example config carries an empty
/// template section; that template is inert for own-repo runs and
/// insufficient for a bounty run (see [`check_scope_record`]).
fn program_active(program: &mitred_config::ScopeProgram) -> bool {
    !program.name.trim().is_empty()
        || !program.platform.trim().is_empty()
        || !program.scope_urls.is_empty()
        || !program.allowed_types.is_empty()
        || !program.out_of_scope.is_empty()
}

/// Shapes that let string matching disagree with URL resolution.
fn suspicious_target(raw: &str) -> bool {
    let lower = raw.to_ascii_lowercase();
    let urlish = raw.contains("://");
    (urlish && (raw.contains('@') || raw.contains('#') || raw.contains(char::is_whitespace)))
        || raw.contains('\\')
        || raw.chars().any(|c| c.is_control())
        || lower.contains("%2e")
        || lower.contains("%2f")
        || lower.contains("%5c")
        || raw.split('/').any(|seg| seg == ".." || seg == ".")
}

/// Normalise: trim, trailing slash, lowercase. Scheme is KEPT: an
/// https scope entry must not authorise http (round two). A bare
/// entry (no scheme) matches only the https form of a target, or a
/// bare target exactly/under it.
fn normalize_target(raw: &str) -> String {
    raw.trim().trim_end_matches('/').to_ascii_lowercase()
}

fn target_matches_entry(target: &str, entry: &str, bare_matches_http: bool) -> bool {
    if suspicious_target(target) || suspicious_target(entry) {
        return false;
    }
    let target = normalize_target(target);
    let entry = normalize_target(entry);
    if entry.is_empty() {
        return false;
    }
    let candidates: Vec<String> = if entry.contains("://") {
        vec![target.clone()]
    } else if let Some(rest) = target.strip_prefix("https://") {
        vec![rest.to_string()]
    } else if bare_matches_http {
        // Out-of-scope: a bare entry blocks every scheme.
        vec![
            target
                .strip_prefix("http://")
                .unwrap_or(&target)
                .to_string(),
        ]
    } else {
        vec![target.clone()]
    };
    candidates.iter().any(|t| {
        t == &entry
            || t.strip_prefix(&entry)
                .is_some_and(|rest| rest.starts_with('/'))
    })
}

/// Validate the scope record itself: present, owned, based,
/// unexpired, with well-formed, non-duplicated targets.
///
/// Called by [`validate_run`] and by the CLI's `scope` subcommand.
/// An unparsable expiry date is a refusal, not a pass — fail-closed.
pub fn check_scope_record(config: &Config, today: NaiveDate) -> Result<(), MitredError> {
    if config.scope.owner.trim().is_empty() {
        return Err(MitredError::Scope(
            "no scope owner: [scope] owner is required".to_string(),
        ));
    }
    // Basis is one of the three guardrails forms; an absent or
    // invented basis is not authorisation.
    let basis = config.scope.basis.trim().to_ascii_lowercase();
    // Exact match only: "written permission denied" / "own repoX"
    // must not prefix-match into authorisation (round two).
    let basis_kind = ["own repo", "bounty program", "written permission"]
        .into_iter()
        .find(|known| basis == *known);
    let Some(basis_kind) = basis_kind else {
        return Err(MitredError::Scope(format!(
            "scope basis {:?} is not one of 'own repo', 'bounty program', 'written permission'",
            config.scope.basis
        )));
    };
    match &config.scope.program {
        Some(program)
            if basis_kind == "bounty program"
                || !program.name.trim().is_empty()
                || !program.platform.trim().is_empty()
                || !program.scope_urls.is_empty()
                || !program.allowed_types.is_empty() =>
        {
            if program.name.trim().is_empty() || program.platform.trim().is_empty() {
                return Err(MitredError::Scope(
                    "[scope.program] is partially filled: name and platform are required                      once any program field is set"
                        .to_string(),
                ));
            }
            if program.scope_urls.is_empty()
                || program.scope_urls.iter().any(|u| u.trim().is_empty())
            {
                return Err(MitredError::Scope(
                    "[scope.program] scope_urls must list the program's in-scope URLs/domains"
                        .to_string(),
                ));
            }
            if program.allowed_types.is_empty()
                || program.allowed_types.iter().any(|t| t.trim().is_empty())
            {
                return Err(MitredError::Scope(
                    "[scope.program] allowed_types must list the program's allowed testing                      types (empty allows nothing)"
                        .to_string(),
                ));
            }
        }
        _ if basis_kind == "bounty program" => {
            return Err(MitredError::Scope(
                "basis is 'bounty program' but [scope.program] is absent or an empty                  template; the program's published scope must be recorded"
                    .to_string(),
            ));
        }
        _ => {}
    }
    if config.scope.targets.is_empty() {
        return Err(MitredError::Scope(
            "no scope targets: [[scope.targets]] is required".to_string(),
        ));
    }
    let mut seen: Vec<String> = Vec::new();
    for target in &config.scope.targets {
        let identity = match target.kind.as_str() {
            "repo" => match (&target.path, &target.url) {
                (Some(path), None) if !path.trim().is_empty() => path.clone(),
                _ => {
                    return Err(MitredError::Scope(
                        "scope target kind 'repo' requires a non-empty path and no url".to_string(),
                    ));
                }
            },
            "test-instance" => match (&target.url, &target.path) {
                (Some(url), None) if !url.trim().is_empty() => url.clone(),
                _ => {
                    return Err(MitredError::Scope(
                        "scope target kind 'test-instance' requires a non-empty url and no path"
                            .to_string(),
                    ));
                }
            },
            other => {
                return Err(MitredError::Scope(format!(
                    "scope target kind {other:?} is not 'repo' or 'test-instance'"
                )));
            }
        };
        // Duplicate entries could disagree on test_only and let the
        // first match win; ambiguity is a refusal.
        let identity = normalize_target(&identity);
        if seen.contains(&identity) {
            return Err(MitredError::Scope(format!(
                "duplicate scope target {identity:?}; one entry per target"
            )));
        }
        seen.push(identity);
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
            scope_urls: vec!["http://127.0.0.1:8080".to_string()],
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
    #[test]
    fn failopen_empty_basis_is_refused() {
        let mut config = test_config();
        config.scope.basis = String::new();
        assert!(check_scope_record(&config, date("2026-12-10")).is_err());
    }

    #[test]
    fn failopen_bounty_basis_without_program_is_refused() {
        let mut config = test_config();
        config.scope.basis = "bounty program".to_string();
        config.scope.program = None;
        assert!(check_scope_record(&config, date("2026-12-10")).is_err());
    }

    #[test]
    fn failopen_empty_allowed_types_allows_nothing() {
        let mut config = test_config();
        config.scope.basis = "bounty program".to_string();
        config.scope.program = Some(ScopeProgram {
            name: "Example".to_string(),
            platform: "HackerOne".to_string(),
            scope_urls: vec!["http://127.0.0.1:8080".to_string()],
            allowed_types: vec![],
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
            .is_err()
        );
    }

    #[test]
    fn failopen_target_outside_program_scope_urls_is_refused() {
        let mut config = test_config();
        config.scope.basis = "bounty program".to_string();
        config.scope.program = Some(ScopeProgram {
            name: "Example".to_string(),
            platform: "HackerOne".to_string(),
            scope_urls: vec!["https://other.example".to_string()],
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
            .is_err()
        );
    }

    #[test]
    fn failopen_out_of_scope_trailing_slash_cannot_be_slipped() {
        let mut config = test_config();
        config.scope.program = Some(ScopeProgram {
            out_of_scope: vec!["http://127.0.0.1:8080/".to_string()],
            ..ScopeProgram::default()
        });
        assert!(
            validate_run(
                &config,
                "http://127.0.0.1:8080",
                Operation::Scan,
                None,
                date("2026-12-10"),
            )
            .is_err()
        );
    }

    #[test]
    fn failopen_duplicate_target_is_refused() {
        let mut config = test_config();
        let dup = config.scope.targets[1].clone();
        config.scope.targets.push(dup);
        assert!(check_scope_record(&config, date("2026-12-10")).is_err());
    }

    #[test]
    fn failopen_unknown_target_kind_is_refused() {
        let mut config = test_config();
        config.scope.targets[0].kind = "production".to_string();
        assert!(check_scope_record(&config, date("2026-12-10")).is_err());
    }
    #[test]
    fn failopen2_none_testing_type_does_not_bypass_allowed_types() {
        let mut config = test_config();
        config.scope.basis = "bounty program".to_string();
        config.scope.program = Some(ScopeProgram {
            name: "Example".into(),
            platform: "HackerOne".into(),
            scope_urls: vec!["http://127.0.0.1:8080".into()],
            allowed_types: vec!["IDOR".into()],
            out_of_scope: vec![],
        });
        assert!(
            validate_run(
                &config,
                "http://127.0.0.1:8080",
                Operation::Scan,
                None,
                date("2026-12-10")
            )
            .is_err()
        );
    }
    #[test]
    fn failopen2_basis_prefix_is_not_authorisation() {
        let mut config = test_config();
        config.scope.basis = "written permission denied".to_string();
        assert!(check_scope_record(&config, date("2026-12-10")).is_err());
        config.scope.basis = "own repoX".to_string();
        assert!(check_scope_record(&config, date("2026-12-10")).is_err());
    }
    #[test]
    fn failopen2_https_scope_entry_does_not_authorise_http() {
        let mut config = test_config();
        config.scope.basis = "bounty program".to_string();
        config.scope.program = Some(ScopeProgram {
            name: "Example".into(),
            platform: "HackerOne".into(),
            scope_urls: vec!["https://127.0.0.1:8080".into()],
            allowed_types: vec!["IDOR".into()],
            out_of_scope: vec![],
        });
        assert!(
            validate_run(
                &config,
                "http://127.0.0.1:8080",
                Operation::Scan,
                Some("IDOR"),
                date("2026-12-10")
            )
            .is_err()
        );
    }
    #[test]
    fn failopen2_traversal_and_userinfo_targets_refused() {
        let config = test_config();
        for t in [
            "http://127.0.0.1:8080/app/../admin",
            "http://user@127.0.0.1:8080",
            "http://127.0.0.1:8080/%2e%2e/admin",
        ] {
            assert!(
                validate_run(&config, t, Operation::Scan, None, date("2026-12-10")).is_err(),
                "{t}"
            );
        }
    }
    #[test]
    fn failopen2_normalised_duplicate_target_refused() {
        let mut config = test_config();
        let mut dup = config.scope.targets[1].clone();
        dup.url = Some("HTTP://127.0.0.1:8080/".to_string());
        dup.test_only = false;
        config.scope.targets.push(dup);
        assert!(check_scope_record(&config, date("2026-12-10")).is_err());
    }
}
