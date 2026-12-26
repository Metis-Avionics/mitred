//! Lane A unhappy-path / fail-open regressions (2026-12-25).
use mitred_native::dalfox::{DalfoxConfig, validate_dom_claim};
use mitred_native::external::{FeroxbusterConfig, parse_feroxbuster_canonical};
use mitred_native::http::{CapturedResponse, LoopbackTarget, Request, send};
use mitred_native::plessor::{
    ExecutionContext, PlessorConfig, PrivilegeContext, ValidationEvidence,
    parse_ndjson as plessor_parse, validate as plessor_validate,
};
use mitred_native::toolmark::{
    LaneState, ScopeAllowlist, ToolmarkConfig, VerificationStatus, parse_ndjson as toolmark_parse,
    validate_technology_claim,
};
use mitred_native::voyage::{
    ApexAllowlist, PassiveConsent, VerificationStatus as VoyageStatus, VoyageConfig,
    WildcardProfile, parse_stream, plan_enum, validate_claim,
};
use std::collections::BTreeSet;
use std::time::Duration;

fn scope() -> ScopeAllowlist {
    ScopeAllowlist::new(vec!["http://127.0.0.1:18081".into()])
}

#[test]
fn truncated_streams_without_done_quarantine() {
    // Toolmark / Plessor / Voyage: a timeout-killed daemon leaves a
    // partial stream; no terminal done must not read as clean/complete.
    assert!(toolmark_parse("", &scope(), "2026-12-25T00:00:00Z").is_err());
    assert!(
        plessor_parse(
            "",
            &scope(),
            "2026-12-25T00:00:00Z",
            &"a".repeat(64),
            PrivilegeContext::NonAdmin,
            ExecutionContext::Functional,
        )
        .is_err()
    );
    let plan = plan_enum(
        &ApexAllowlist::new(vec!["fixture.test".into()]),
        "fixture.test",
        vec![],
        &PassiveConsent::Disabled,
        None,
        &[],
    )
    .unwrap();
    assert!(parse_stream("", &plan, "2026-12-25T00:00:00Z").is_err());
    // Feroxbuster has no done event; empty output is truncation, not clean.
    assert!(
        parse_feroxbuster_canonical(
            "",
            &scope(),
            "2026-12-25T00:00:00Z",
            &"a".repeat(64),
            "non-admin-unauthenticated",
        )
        .is_err()
    );
    assert!(
        parse_feroxbuster_canonical(
            "{\"type\":\"error\",\"message\":\"boom\"}\n",
            &scope(),
            "2026-12-25T00:00:00Z",
            &"a".repeat(64),
            "non-admin-unauthenticated",
        )
        .is_err()
    );
}

#[test]
fn voyage_error_event_unknown_status_and_conflicting_duplicate_refuse() {
    let plan = plan_enum(
        &ApexAllowlist::new(vec!["fixture.test".into()]),
        "fixture.test",
        vec![],
        &PassiveConsent::Disabled,
        None,
        &[],
    )
    .unwrap();
    let err = "{\"type\":\"error\",\"message\":\"dns died\"}\n{\"type\":\"done\"}\n";
    assert!(parse_stream(err, &plan, "t").is_err());
    let unknown = "{\"type\":\"result\",\"subdomain\":\"www.fixture.test\",\"status\":\"maybe\"}\n{\"type\":\"done\"}\n";
    assert!(parse_stream(unknown, &plan, "t").is_err());
    let conflict = concat!(
        "{\"type\":\"result\",\"subdomain\":\"www.fixture.test\",\"status\":\"not_found\"}\n",
        "{\"type\":\"result\",\"subdomain\":\"www.fixture.test\",\"status\":\"found\"}\n",
        "{\"type\":\"done\"}\n"
    );
    assert!(parse_stream(conflict, &plan, "t").is_err());
}

#[test]
fn voyage_unresolved_or_mismatched_wildcard_stays_unverified_lead() {
    let plan = plan_enum(
        &ApexAllowlist::new(vec!["fixture.test".into()]),
        "fixture.test",
        vec![],
        &PassiveConsent::Disabled,
        None,
        &[],
    )
    .unwrap();
    let raw = "{\"type\":\"result\",\"subdomain\":\"www.fixture.test\",\"status\":\"found\"}\n{\"type\":\"done\"}\n";
    let obs = parse_stream(raw, &plan, "t").unwrap().remove(0);
    let wild = WildcardProfile::from_probes("fixture.test", vec![BTreeSet::new()]);
    // Resolution failure/timeout is unknown, never refuted/clean.
    assert_eq!(
        validate_claim(&obs, None, &wild),
        VoyageStatus::UnverifiedLead
    );
    assert_eq!(
        validate_claim(&obs, Some(&BTreeSet::new()), &wild),
        VoyageStatus::UnverifiedLead
    );
    // Wildcard profile from another apex explains nothing here.
    let other = WildcardProfile::from_probes(
        "other.test",
        vec![BTreeSet::from(["127.0.0.2".to_string()])],
    );
    assert_eq!(
        validate_claim(
            &obs,
            Some(&BTreeSet::from(["127.0.0.2".to_string()])),
            &other
        ),
        VoyageStatus::Confirmed
    );
}

#[test]
fn plessor_unreproduced_or_no_boundary_is_inconclusive_not_fp_or_tp() {
    let raw = concat!(
        "{\"type\":\"finding\",\"data\":{\"matched_at\":\"http://127.0.0.1:18081/x\",\"template\":\"t1\"}}\n",
        "{\"type\":\"done\"}\n"
    );
    let parsed = plessor_parse(
        raw,
        &scope(),
        "2026-12-25T00:00:00Z",
        &"a".repeat(64),
        PrivilegeContext::NonAdmin,
        ExecutionContext::Functional,
    )
    .unwrap();
    let obs = &parsed.observations[0];
    let (status, labels, scoring) = plessor_validate(
        obs,
        ValidationEvidence {
            reproduced: false,
            clean_control: false,
            minimum_privilege: PrivilegeContext::NonAdmin,
            boundary_crossed: false,
            engineering_degradation: false,
            version_scoped: false,
        },
    );
    assert_eq!(status, VerificationStatus::Inconclusive);
    assert_eq!(labels.security, "candidate");
    assert!(!scoring);
    let (status, _labels, scoring) = plessor_validate(
        obs,
        ValidationEvidence {
            reproduced: true,
            clean_control: true,
            minimum_privilege: PrivilegeContext::NonAdmin,
            boundary_crossed: false,
            engineering_degradation: false,
            version_scoped: false,
        },
    );
    assert_eq!(status, VerificationStatus::Inconclusive);
    assert!(!scoring);
}

#[test]
fn empty_config_values_close_lanes() {
    let tm = ToolmarkConfig {
        binary_path: Some(String::new()),
        daemon_port: Some(0),
        token_configured: true,
    };
    assert!(matches!(
        tm.lane_state(),
        LaneState::ClosedUnavailable { .. }
    ));
    let pl = PlessorConfig {
        binary_path: Some("/opt/plessor".into()),
        daemon_port: Some(24444),
        token_configured: true,
        templates_dir: Some(String::new()),
        template_pack_sha256: Some("not-a-digest".into()),
    };
    assert!(matches!(
        pl.lane_state(),
        mitred_native::plessor::LaneState::ClosedUnavailable { .. }
    ));
    let vy = VoyageConfig {
        binary_path: Some("  ".into()),
        daemon_port: Some(0),
        token_configured: true,
    };
    assert!(matches!(
        vy.lane_state(),
        mitred_native::voyage::LaneState::ClosedUnavailable { .. }
    ));
    let dx = DalfoxConfig {
        binary_path: Some("/opt/dalfox".into()),
        binary_sha256: Some("a".repeat(64)),
        config_home: Some(String::new()),
    };
    assert!(matches!(
        dx.lane_state(),
        LaneState::ClosedUnavailable { .. }
    ));
    let fx = FeroxbusterConfig {
        binary_path: Some(String::new()),
    };
    assert!(matches!(
        fx.lane_state(),
        LaneState::ClosedUnavailable { .. }
    ));
}

#[test]
fn bait_empty_product_and_empty_payload_never_confirm() {
    let raw = concat!(
        "{\"type\":\"finding\",\"data\":{\"type\":\"technology\",\"name\":\"\",\"target\":\"http://127.0.0.1:18081/\"}}\n",
        "{\"type\":\"done\"}\n"
    );
    let obs = toolmark_parse(raw, &scope(), "2026-12-25T00:00:00Z").unwrap();
    let capture = CapturedResponse {
        status: 200,
        headers: vec![],
        body: "anything".into(),
        scheme: "http".into(),
        sensitive: false,
    };
    assert_eq!(
        validate_technology_claim(&obs[0], &capture),
        VerificationStatus::Inconclusive
    );
    // Dalfox: empty payload is in every body; "<" is in most.
    let dalfox_raw = "{\"meta\":{\"dalfox_version\":\"3.3.0\"},\"findings\":[{\"data\":\"http://127.0.0.1:18081/s?q=1\",\"param\":\"q\",\"payload\":\"\"}]}";
    let dobs = mitred_native::dalfox::parse_output(
        dalfox_raw,
        &scope(),
        "http://127.0.0.1:18081/s?q=1",
        "2026-12-25T00:00:00Z",
        &"a".repeat(64),
    )
    .unwrap();
    assert_eq!(
        validate_dom_claim(&dobs[0], "<html>hi</html>"),
        VerificationStatus::Inconclusive
    );
}

#[test]
fn zero_timeout_refuses_instead_of_panicking() {
    let target = LoopbackTarget::parse("http://127.0.0.1:9").unwrap();
    assert!(send(&target, &Request::get("/x"), Duration::ZERO).is_err());
}

#[test]
fn nuclei_write_methods_held_back_unsupported() {
    let yaml = "id: write-template\ninfo: {name: x, severity: low}\nhttp:\n  - method: PATCH\n    path: ['{{BaseURL}}/x']\n    matchers:\n      - type: status\n        status: [200]\n";
    let template = mitred_native::nuclei::parse_template(yaml).unwrap();
    let target = LoopbackTarget::parse("http://127.0.0.1:9").unwrap();
    let outcome = mitred_native::nuclei::execute(&template, &target, Duration::from_millis(200));
    assert!(
        matches!(
            outcome,
            mitred_native::nuclei::TemplateOutcome::Unsupported { .. }
        ),
        "write template must be held back, got {outcome:?}"
    );
}
