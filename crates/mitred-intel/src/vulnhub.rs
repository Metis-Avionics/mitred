//! VulnHub scenario fixtures — verification fixtures, not intel.
//!
//! **Closure (recorded 2026-12-18):** VulnHub publishes no
//! machine-readable feed or API for its machine catalogue, so there
//! is no live VulnHub ingest in this crate and none is claimed.
//! Scraping the site would be brittle and of unclear licence; the
//! surface is closed fail-closed instead. What exists is the
//! scenario-fixture record shape — name, vulnerability classes,
//! expected findings — so VulnHub-*style* scenarios (operator
//! authored, or transcribed by hand from a machine's description)
//! can serve as verification fixtures for the cross-check layer:
//! run the scanner/probe against the scenario target, compare
//! against `expected_findings`, feed the outcome to the eval loop.
//!
//! Fixtures are deliberately *not* [`crate::IntelRecord`]s and do
//! not enter the intel snapshot or prior lookup: an expected
//! finding in a training scenario is not evidence about a real
//! product. Their quads go to a separate named graph
//! (`urn:mitred:graph:fixtures`).

use std::collections::BTreeSet;

use serde::Deserialize;
use serde_json::Value;

use crate::error::{IntelError, SkippedRecord};
use crate::record::{Provenance, Source, normalize_cwe_id};

/// The recorded closure for VulnHub live ingest. Surfaced in code
/// (not just docs) so reports can quote it verbatim.
pub const VULNHUB_LIVE_INGEST_CLOSURE: &str = "CLOSED: no VulnHub live ingest — VulnHub publishes no machine-readable feed/API; scenario fixtures only (operator-authored), never scraped, never presented as live catalogue data.";

/// One expected finding inside a scenario fixture.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ExpectedFinding {
    /// What the verification layer should find.
    pub title: String,
    /// Weakness class of the expected finding.
    pub cwe_id: String,
    /// Optional operator note (oracle behaviour, proof limits…).
    pub notes: Option<String>,
}

/// One VulnHub-style scenario fixture.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScenarioFixture {
    /// Scenario/machine name as authored by the operator.
    pub name: String,
    /// Platform label when known ("linux", "windows", …).
    pub platform: Option<String>,
    /// Difficulty label when known.
    pub difficulty: Option<String>,
    /// Vulnerability classes the scenario exercises (`CWE-<n>`).
    pub vuln_classes: BTreeSet<String>,
    /// Findings a correct scan/probe run should produce.
    pub expected_findings: Vec<ExpectedFinding>,
}

/// Result of parsing a scenario-fixture document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScenarioIngest {
    /// Provenance of the fixture document.
    pub provenance: Provenance,
    /// Accepted scenarios, sorted by name.
    pub scenarios: Vec<ScenarioFixture>,
    /// Refused scenarios, with reasons.
    pub skipped: Vec<SkippedRecord>,
}

#[derive(Debug, Deserialize)]
struct ScenarioDocument {
    scenarios: Vec<Value>,
}

#[derive(Debug, Deserialize)]
struct RawScenario {
    name: String,
    platform: Option<String>,
    difficulty: Option<String>,
    vuln_classes: Vec<String>,
    expected_findings: Vec<RawExpectedFinding>,
}

#[derive(Debug, Deserialize)]
struct RawExpectedFinding {
    title: String,
    cwe_id: String,
    notes: Option<String>,
}

/// Parse a scenario-fixture document:
/// `{scenarios: [{name, platform?, difficulty?, vuln_classes:
/// ["CWE-862", …], expected_findings: [{title, cwe_id, notes?}]}]}`.
///
/// Fail-closed per scenario: non-empty name, at least one vuln
/// class, at least one expected finding, every CWE id valid —
/// otherwise the scenario is skipped with accounting. A fixture
/// with no expected findings verifies nothing and is refused.
pub fn parse_vulnhub_fixtures(
    bytes: &[u8],
    origin_label: &str,
    recorded_at: &str,
) -> Result<ScenarioIngest, IntelError> {
    let provenance = Provenance::new(
        Source::VulnHubFixture,
        origin_label,
        recorded_at,
        None,
        bytes,
    )?;
    let doc: ScenarioDocument =
        serde_json::from_slice(bytes).map_err(|e| IntelError::MalformedJson {
            source: Source::VulnHubFixture,
            detail: e.to_string(),
        })?;
    let mut scenarios = Vec::new();
    let mut skipped = Vec::new();
    for (index, raw) in doc.scenarios.into_iter().enumerate() {
        let identifier = raw.get("name").and_then(Value::as_str).map(str::to_string);
        match parse_scenario(raw) {
            Ok(scenario) => scenarios.push(scenario),
            Err(reason) => skipped.push(SkippedRecord {
                source: Source::VulnHubFixture,
                index,
                identifier,
                reason,
            }),
        }
    }
    scenarios.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(ScenarioIngest {
        provenance,
        scenarios,
        skipped,
    })
}

fn parse_scenario(raw: Value) -> Result<ScenarioFixture, String> {
    let scenario: RawScenario =
        serde_json::from_value(raw).map_err(|e| format!("scenario shape invalid: {e}"))?;
    if scenario.name.trim().is_empty() {
        return Err("scenario name is empty".to_string());
    }
    if scenario.vuln_classes.is_empty() {
        return Err("scenario has no vuln_classes".to_string());
    }
    if scenario.expected_findings.is_empty() {
        return Err(
            "scenario has no expected_findings (a fixture that expects nothing verifies nothing)"
                .to_string(),
        );
    }
    let mut vuln_classes = BTreeSet::new();
    for class in &scenario.vuln_classes {
        let normalized =
            normalize_cwe_id(class).ok_or_else(|| format!("invalid vuln class {class:?}"))?;
        vuln_classes.insert(normalized);
    }
    let mut expected_findings = Vec::new();
    for finding in scenario.expected_findings {
        if finding.title.trim().is_empty() {
            return Err("expected finding title is empty".to_string());
        }
        let cwe_id = normalize_cwe_id(&finding.cwe_id)
            .ok_or_else(|| format!("invalid expected finding cwe_id {:?}", finding.cwe_id))?;
        expected_findings.push(ExpectedFinding {
            title: finding.title,
            cwe_id,
            notes: finding.notes,
        });
    }
    expected_findings.sort();
    expected_findings.dedup();
    Ok(ScenarioFixture {
        name: scenario.name,
        platform: scenario.platform,
        difficulty: scenario.difficulty,
        vuln_classes,
        expected_findings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &[u8] = include_bytes!("../fixtures/vulnhub-scenarios.json");
    const AT: &str = "2026-12-18T00:56:14Z";

    #[test]
    fn vulnhub_parses_sample_scenario_fixtures() {
        let ingest = parse_vulnhub_fixtures(FIXTURE, "fixture:SAMPLE authored scenarios", AT)
            .expect("sample fixtures parse");
        assert_eq!(ingest.scenarios.len(), 3);
        assert!(ingest.skipped.is_empty());
        assert_eq!(ingest.provenance.source, Source::VulnHubFixture);
        let priv_esc = ingest
            .scenarios
            .iter()
            .find(|s| s.vuln_classes.contains("CWE-862"))
            .expect("privilege-escalation scenario present");
        assert_eq!(priv_esc.expected_findings.len(), 2);
    }

    #[test]
    fn vulnhub_closure_is_recorded() {
        assert!(VULNHUB_LIVE_INGEST_CLOSURE.contains("no VulnHub live ingest"));
        assert!(VULNHUB_LIVE_INGEST_CLOSURE.contains("fixtures only"));
    }

    #[test]
    fn vulnhub_skips_scenario_without_expected_findings() {
        let doc = br#"{"scenarios":[
          {"name":"SAMPLE empty","vuln_classes":["CWE-89"],"expected_findings":[]},
          {"name":"SAMPLE bad cwe","vuln_classes":["SQLi"],
           "expected_findings":[{"title":"x","cwe_id":"CWE-89"}]}
        ]}"#;
        let ingest =
            parse_vulnhub_fixtures(doc, "fixture:SAMPLE authored", AT).expect("document parses");
        assert_eq!(ingest.scenarios.len(), 0);
        assert_eq!(ingest.skipped.len(), 2);
        assert!(ingest.skipped[0].reason.contains("expected_findings"));
    }

    #[test]
    fn vulnhub_rejects_malformed_json() {
        assert!(matches!(
            parse_vulnhub_fixtures(b"{", "fixture:SAMPLE", AT),
            Err(IntelError::MalformedJson { .. })
        ));
    }
}
