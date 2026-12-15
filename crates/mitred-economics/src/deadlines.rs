//! The regulation deadline registry — the deadline authority.
//!
//! Rows are sourced from the program's living.toml `[[frameworks]]`
//! records plus the verified market tables in docs/economics.md; the
//! committed fixture is `fixtures/econ/regulation-deadlines.toml`
//! (embedded below) and every row carries its own source note. The
//! Almgren-Chriss scheduling binds to these: the earliest
//! early-warning/notification deadline among a tenant's applicable
//! regimes is the front-load clock, and the schedule's feasibility
//! gate runs against the binding window in the tenant file.
//!
//! NOT LEGAL ADVICE: engineering deadline data for scheduling gates.

use crate::provenance::Provenance;
use mitred_core::MitredError;
use serde::{Deserialize, Serialize};

/// The market tags of record — the record gate asserts all three are
/// covered by the registry (per the wave brief directive).
pub const REGISTRY_MARKETS: [&str; 3] = ["EMEA", "NA", "ASEAN"];

/// The deadline kinds the registry carries (`resilience-measure` is
/// the CER/DORA-style measure-deadline row the committed registry
/// carries — the fixture is the deadline authority, so the vocabulary
/// follows it).
pub const DEADLINE_KINDS: [&str; 5] = [
    "early-warning",
    "notification",
    "final-report",
    "breach-notification",
    "resilience-measure",
];

/// One deadline row.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeadlineRow {
    /// The regime id of record (living.toml framework id).
    pub regime_id: String,
    /// The obligation inside the regime.
    pub obligation_id: String,
    /// The deadline kind (one of `DEADLINE_KINDS`).
    pub kind: String,
    /// Hours from incident detection (0 = no fixed hour figure; the
    /// source note carries the rule).
    pub hours: u32,
    /// Market tag: `EMEA` | `NA` | `ASEAN`.
    pub market: String,
    /// The verified provenance line.
    pub source_note: String,
}

/// The registry: the parsed fixture.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeadlineRegistry {
    /// The fixture schema pin.
    pub schema: String,
    /// The fixture provenance line.
    pub provenance: String,
    pub rows: Vec<DeadlineRow>,
}

/// Load + validate the registry text.
pub fn load_registry(text: &str) -> Result<DeadlineRegistry, MitredError> {
    #[derive(Deserialize)]
    struct Raw {
        schema: String,
        provenance: String,
        rows: Vec<DeadlineRow>,
    }
    let raw: Raw = toml::from_str(text)
        .map_err(|e| MitredError::InvalidInput(format!("deadline registry does not parse: {e}")))?;
    if raw.schema != "mitred.econ.deadlines/v1" {
        return Err(MitredError::InvalidInput(format!(
            "deadline registry schema {:?} is not mitred.econ.deadlines/v1",
            raw.schema
        )));
    }
    if raw.provenance.trim().is_empty() {
        return Err(MitredError::InvalidInput(
            "deadline registry carries no provenance line — refusing".to_string(),
        ));
    }
    for row in &raw.rows {
        validate_row(row)?;
    }
    Ok(DeadlineRegistry {
        schema: raw.schema,
        provenance: raw.provenance,
        rows: raw.rows,
    })
}

/// Row validation: kinds and markets are closed vocabularies; every
/// row states its source; hours are a u32 by construction.
fn validate_row(row: &DeadlineRow) -> Result<(), MitredError> {
    if row.regime_id.trim().is_empty() || row.obligation_id.trim().is_empty() {
        return Err(MitredError::InvalidInput(
            "deadline row with an empty regime or obligation id — refusing".to_string(),
        ));
    }
    if !DEADLINE_KINDS.contains(&row.kind.as_str()) {
        return Err(MitredError::InvalidInput(format!(
            "deadline kind {:?} is outside the closed vocabulary {DEADLINE_KINDS:?}",
            row.kind
        )));
    }
    if !REGISTRY_MARKETS.contains(&row.market.as_str()) {
        return Err(MitredError::InvalidInput(format!(
            "deadline market {:?} is outside the closed vocabulary {REGISTRY_MARKETS:?}",
            row.market
        )));
    }
    if row.source_note.trim().is_empty() {
        return Err(MitredError::InvalidInput(format!(
            "deadline row {} / {} has no source note — refusing (provenance is never optional)",
            row.regime_id, row.obligation_id
        )));
    }
    Ok(())
}

impl DeadlineRegistry {
    /// The record coverage gate: all three markets are covered.
    pub fn assert_market_coverage(&self) -> Result<(), MitredError> {
        let covered: Vec<&str> = self.rows.iter().map(|r| r.market.as_str()).collect();
        for market in REGISTRY_MARKETS {
            assert!(!market.is_empty(), "market vocabulary stays bound");
            if !covered.contains(&market) {
                return Err(MitredError::Economics(format!(
                    "registry market-coverage gate failed: no row covers {market}"
                )));
            }
        }
        Ok(())
    }

    /// Rows for one regime.
    #[must_use]
    pub fn rows_for(&self, regime_id: &str) -> Vec<&DeadlineRow> {
        self.rows
            .iter()
            .filter(|r| r.regime_id == regime_id)
            .collect()
    }

    /// The deadline calendar for the tenant's applicable regimes, in
    /// registry order (deterministic).
    #[must_use]
    pub fn calendar(&self, regimes: &[String]) -> Vec<&DeadlineRow> {
        self.rows
            .iter()
            .filter(|r| regimes.iter().any(|regime| regime == &r.regime_id))
            .collect()
    }

    /// The front-load clock: the earliest fixed-hour
    /// early-warning/notification (or breach-notification) deadline
    /// among the applicable regimes. Zero when none of the regimes
    /// carries a fixed hour figure — the caller decides what that
    /// means (the scheduling inputs require > 0 to schedule).
    #[must_use]
    pub fn front_load_hours(&self, regimes: &[String]) -> u32 {
        self.calendar(regimes)
            .into_iter()
            .filter(|r| r.hours > 0)
            .map(|r| r.hours)
            .min()
            .unwrap_or(0)
    }

    /// Look up one row by regime + obligation (the tenant's binding
    /// schedule authority must resolve to exactly one row).
    pub fn binding_row(
        &self,
        regime: &str,
        obligation_id: &str,
    ) -> Result<&DeadlineRow, MitredError> {
        let matches: Vec<&DeadlineRow> = self
            .rows
            .iter()
            .filter(|r| r.regime_id == regime && r.obligation_id == obligation_id)
            .collect();
        if matches.len() != 1 {
            return Err(MitredError::NotFound(format!(
                "binding row {regime} / {obligation_id}: expected exactly one registry row, found {}",
                matches.len()
            )));
        }
        Ok(matches[0])
    }

    /// The registry provenance, as a report line.
    #[must_use]
    pub fn provenance(&self) -> Provenance {
        Provenance::new(
            "regulation-deadlines.toml (the mitred regulation registry)",
            &self.schema,
            &self.provenance,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_committed_registry_loads_and_covers_three_markets() {
        let registry = load_registry(crate::provenance::DEADLINE_REGISTRY).expect("registry loads");
        assert_eq!(registry.schema, "mitred.econ.deadlines/v1");
        assert!(registry.rows.len() >= 12, "the regime table set is present");
        registry
            .assert_market_coverage()
            .expect("three-market coverage");
        let markets: Vec<&str> = registry.rows.iter().map(|r| r.market.as_str()).collect();
        for market in REGISTRY_MARKETS {
            assert!(markets.contains(&market), "{market} covered");
        }
    }

    #[test]
    fn nis2_art_23_clock_is_the_deadline_authority() {
        let registry = load_registry(crate::provenance::DEADLINE_REGISTRY).expect("registry loads");
        let early = registry
            .binding_row("NIS2", "Art.23(3) early warning")
            .expect("early warning row");
        assert_eq!(early.hours, 24, "NIS2 Art. 23: 24-hour early warning");
        let notify = registry
            .binding_row("NIS2", "Art.23(3) incident notification")
            .expect("notification row");
        assert_eq!(notify.hours, 72, "NIS2 Art. 23: 72-hour notification");
        let final_report = registry
            .binding_row("NIS2", "Art.23(3) final report")
            .expect("final report row");
        assert_eq!(
            final_report.hours, 720,
            "NIS2 Art. 23: final report within one month"
        );
        assert!(early.source_note.contains("Art. 23"));
    }

    #[test]
    fn asean_clocks_land_where_the_directives_say() {
        let registry = load_registry(crate::provenance::DEADLINE_REGISTRY).expect("registry loads");
        let sg = registry
            .binding_row(
                "SG-PDPA+CSA+MAS-TRM",
                "PDPA Part IV data breach notification",
            )
            .expect("SG row");
        assert_eq!(sg.hours, 72, "SG PDPA: 3 days");
        let id = registry
            .binding_row(
                "ID-PDPL+VN-Dec13+TH-PDPA+PH-DPA",
                "ID UU 27/2022 Art.46 breach notice",
            )
            .expect("ID row");
        assert_eq!(id.hours, 72, "ID PDPL: 3 × 24 h");
        assert_eq!(id.market, "ASEAN");
    }

    #[test]
    fn front_load_clock_takes_the_earliest_notice() {
        let registry = load_registry(crate::provenance::DEADLINE_REGISTRY).expect("registry loads");
        let hc_regimes = vec![
            "NIS2".to_string(),
            "CER".to_string(),
            "GDPR".to_string(),
            "SG-PDPA+CSA+MAS-TRM".to_string(),
        ];
        // NIS2 24 h and CER 24 h are the earliest fixed-hour clocks.
        assert_eq!(registry.front_load_hours(&hc_regimes), 24);
        assert_eq!(registry.front_load_hours(&[]), 0);
    }

    #[test]
    fn calendar_is_deterministic_and_scoped_to_regimes() {
        let registry = load_registry(crate::provenance::DEADLINE_REGISTRY).expect("registry loads");
        let regimes = vec!["NIS2".to_string()];
        let cal = registry.calendar(&regimes);
        assert_eq!(cal.len(), 3);
        let again = registry.calendar(&regimes);
        assert_eq!(cal.len(), again.len());
        for (a, b) in cal.iter().zip(again.iter()) {
            assert_eq!(a.obligation_id, b.obligation_id);
        }
        assert!(registry.calendar(&["UNKNOWN".to_string()]).is_empty());
    }

    #[test]
    fn invalid_registry_rows_are_typed_refusals() {
        assert!(load_registry("[schema]\nnope\n").is_err());
        let text = "schema = \"mitred.econ.deadlines/v1\"\nprovenance = \"p\"\n[[rows]]\nregime_id = \"X\"\nobligation_id = \"Y\"\nkind = \"weird\"\nhours = 1\nmarket = \"MARS\"\nsource_note = \"n\"\n";
        assert!(
            matches!(load_registry(text), Err(MitredError::InvalidInput(msg)) if msg.contains("closed vocabulary"))
        );
        let no_note = "schema = \"mitred.econ.deadlines/v1\"\nprovenance = \"p\"\n[[rows]]\nregime_id = \"X\"\nobligation_id = \"Y\"\nkind = \"notification\"\nhours = 1\nmarket = \"EMEA\"\nsource_note = \"\"\n";
        assert!(
            matches!(load_registry(no_note), Err(MitredError::InvalidInput(msg)) if msg.contains("source note"))
        );
        let bad_schema = "schema = \"mitred.econ.deadlines/v0\"\nprovenance = \"p\"\nrows = []\n";
        assert!(
            matches!(load_registry(bad_schema), Err(MitredError::InvalidInput(msg)) if msg.contains("schema"))
        );
    }

    #[test]
    fn binding_lookup_refuses_ambiguity() {
        let registry = load_registry(crate::provenance::DEADLINE_REGISTRY).expect("registry loads");
        assert!(matches!(
            registry.binding_row("NIS2", "nonexistent obligation"),
            Err(MitredError::NotFound(_))
        ));
    }
}
