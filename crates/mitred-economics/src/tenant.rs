//! The GRC tenant — a healthcare data-centre operator as a
//! machine-checked fixture.
//!
//! The tenant is the unit of GRC scope: an operator (NIS2 sector,
//! CER critical-entity flag), its applicable regimes (declared, never
//! inferred), its attack surfaces (assets and services with the
//! ontology crosswalk anchors and FAIR-U loss inputs), its risk
//! appetite, and the controls it already runs.
//!
//! Every value is machine-checked here: the schema pin, the regime
//! ids (they must resolve in the deadline registry), the bounding
//! sanity rules (loss magnitude inside the asset value; ALE budget
//! positive; λ positive), and control ids (they must resolve in the
//! 800-53 registry). A fixture that cannot state its own invariants
//! is refused loud and early — invalid tenants are typed errors.

use crate::controls::CONTROL_REGISTRY;
use crate::deadlines::DeadlineRegistry;
use crate::provenance::Provenance;
use mitred_core::MitredError;
use serde::{Deserialize, Serialize};

/// The tenant fixture pin — `mitred.econ.tenant/v1`.
pub const TENANT_SCHEMA: &str = "mitred.econ.tenant/v1";

/// The currency allowlist for the fixture (the reporting currency the
/// config carries must agree with it).
pub const CURRENCIES: [&str; 4] = ["EUR", "USD", "GBP", "SGD"];

/// One attack surface (an asset or a service) with its loss inputs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Surface {
    /// `asset` or `service`.
    pub kind: String,
    /// Human name.
    pub name: String,
    /// Criticality 1–5 (5 = core, machine-checked).
    pub criticality: u32,
    /// Asset value (currency).
    pub asset_value_eur: f64,
    /// Cutover cost — the full mitigation disruption if front-loaded.
    pub cutover_cost_eur: f64,
    /// CWE ids the surface declares (the CVSS correlation lands here).
    pub cwes: Vec<String>,
    /// ATT&CK technique ids the surface mapping found.
    pub techniques: Vec<String>,
    /// Service dependencies (must resolve to declared surface ids;
    /// defaults empty — the fixture declares dependencies per surface).
    #[serde(default)]
    pub depends_on: Vec<String>,
    /// FAIR-U LEF: lognormal median, events per year.
    pub lef_median_per_year: f64,
    /// FAIR-U LEF lognormal sigma.
    pub lef_sigma: f64,
    /// FAIR-U LM triangular, minimum.
    pub lm_min_eur: f64,
    /// Triangular mode.
    pub lm_mode_eur: f64,
    /// Triangular maximum (≤ asset value, machine-checked).
    pub lm_max_eur: f64,
}

/// The operator + regime declaration block.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OperatorBlock {
    pub name: String,
    pub nis2_sector: String,
    pub cer_critical_entity: bool,
    pub markets: Vec<String>,
    pub currency: String,
    pub reporting_currency: String,
    pub regimes: Vec<String>,
}

/// The scheduling authority: the binding window mitigation must fit.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScheduleBinding {
    pub regime: String,
    pub obligation_id: String,
    pub hours: u32,
}

/// The tenant record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Tenant {
    pub schema: String,
    pub provenance: String,
    pub operator: OperatorBlock,
    pub risk_aversion_lambda: f64,
    pub ale_budget_eur: f64,
    pub schedule_binding: ScheduleBinding,
    pub surfaces: std::collections::BTreeMap<String, Surface>,
    pub controls_present: Vec<String>,
}

/// Parse + validate the tenant text.
pub fn load_tenant(text: &str) -> Result<Tenant, MitredError> {
    #[derive(Deserialize)]
    struct RawTenant {
        schema: String,
        provenance: String,
        operator: OperatorBlock,
        risk_aversion_lambda: f64,
        ale_budget_eur: f64,
        schedule_binding: ScheduleBinding,
        surfaces: std::collections::BTreeMap<String, Surface>,
        controls_present: Vec<String>,
    }
    let raw: RawTenant = toml::from_str(text)
        .map_err(|e| MitredError::InvalidInput(format!("tenant fixture does not parse: {e}")))?;
    if raw.schema != TENANT_SCHEMA {
        return Err(MitredError::InvalidInput(format!(
            "tenant schema {:?} is not {TENANT_SCHEMA}",
            raw.schema
        )));
    }
    if raw.provenance.trim().is_empty() {
        return Err(MitredError::InvalidInput(
            "tenant fixture carries no provenance line — refusing".to_string(),
        ));
    }
    let tenant = Tenant {
        schema: raw.schema,
        provenance: raw.provenance,
        operator: raw.operator,
        risk_aversion_lambda: raw.risk_aversion_lambda,
        ale_budget_eur: raw.ale_budget_eur,
        schedule_binding: raw.schedule_binding,
        surfaces: raw.surfaces,
        controls_present: raw.controls_present,
    };
    validate_tenant(&tenant)?;
    Ok(tenant)
}

/// The machine checks: every rule here is a gate the fixture cannot
/// quietly fail.
pub fn validate_tenant(tenant: &Tenant) -> Result<(), MitredError> {
    if tenant.operator.name.trim().is_empty() {
        return Err(MitredError::InvalidInput(
            "tenant operator name is empty — refusing".to_string(),
        ));
    }
    if !CURRENCIES.contains(&tenant.operator.currency.as_str()) {
        return Err(MitredError::InvalidInput(format!(
            "tenant currency {:?} outside the allowlist {CURRENCIES:?}",
            tenant.operator.currency
        )));
    }
    if tenant.operator.currency != tenant.operator.reporting_currency {
        return Err(MitredError::InvalidInput(
            "tenant currency and reporting currency disagree — refusing".to_string(),
        ));
    }
    if tenant.operator.regimes.is_empty() {
        return Err(MitredError::InvalidInput(
            "tenant declares no regimes — applicability is declared, never inferred".to_string(),
        ));
    }
    if tenant.risk_aversion_lambda <= 0.0 || !tenant.risk_aversion_lambda.is_finite() {
        return Err(MitredError::InvalidInput(format!(
            "tenant risk_aversion_lambda {} must be finite and positive (risk appetite is set deliberately)",
            tenant.risk_aversion_lambda
        )));
    }
    if tenant.ale_budget_eur <= 0.0 {
        return Err(MitredError::InvalidInput(format!(
            "tenant ALE budget {} must be positive",
            tenant.ale_budget_eur
        )));
    }
    if tenant.schedule_binding.hours == 0 {
        return Err(MitredError::InvalidInput(
            "tenant schedule binding carries zero hours — the mitigation window is empty"
                .to_string(),
        ));
    }
    for surface in tenant.surfaces.values() {
        validate_surface(surface)?;
    }
    resolve_graph_and_controls(tenant)?;
    Ok(())
}

/// Service-dependency resolution + 800-53 registry resolution.
fn resolve_graph_and_controls(tenant: &Tenant) -> Result<(), MitredError> {
    for (id, surface) in &tenant.surfaces {
        for dependency in &surface.depends_on {
            if !tenant.surfaces.contains_key(dependency) {
                return Err(MitredError::NotFound(format!(
                    "surface {id} depends on {dependency:?}, which the tenant does not declare"
                )));
            }
        }
    }
    for present in &tenant.controls_present {
        if !CONTROL_REGISTRY
            .iter()
            .any(|row| row.control_id == present.as_str())
        {
            return Err(MitredError::NotFound(format!(
                "tenant control {present:?} does not resolve in the 800-53 registry"
            )));
        }
    }
    assert!(
        !tenant.surfaces.is_empty(),
        "a tenant surfaces at least one attack surface"
    );
    Ok(())
}

/// One surface's checks: kind vocabulary, criticality bounds, value
/// sanity, id shapes, and the distribution bounds.
fn validate_surface(surface: &Surface) -> Result<(), MitredError> {
    if surface.kind != "asset" && surface.kind != "service" {
        return Err(MitredError::InvalidInput(format!(
            "surface kind {:?} is not asset|service",
            surface.kind
        )));
    }
    if !(1..=5).contains(&surface.criticality) {
        return Err(MitredError::InvalidInput(format!(
            "surface {} criticality {} outside 1–5",
            surface.name, surface.criticality
        )));
    }
    if surface.asset_value_eur <= 0.0 {
        return Err(MitredError::InvalidInput(format!(
            "surface {} asset value must be positive",
            surface.name
        )));
    }
    if surface.cutover_cost_eur <= 0.0 || surface.cutover_cost_eur >= surface.asset_value_eur {
        return Err(MitredError::InvalidInput(format!(
            "surface {} cutover cost {} must be inside (0, asset value)",
            surface.name, surface.cutover_cost_eur
        )));
    }
    validate_surface_losses(surface)?;
    validate_surface_ids(surface)?;
    Ok(())
}

/// The FAIR-U distribution bounds: magnitude inside the asset, LEF
/// at a sane event scale.
fn validate_surface_losses(surface: &Surface) -> Result<(), MitredError> {
    if surface.lm_max_eur > surface.asset_value_eur {
        return Err(MitredError::InvalidInput(format!(
            "surface {}: loss magnitude max {} exceeds the asset value {} — the ALE ≤ asset sanity gate cannot hold upstream",
            surface.name, surface.lm_max_eur, surface.asset_value_eur
        )));
    }
    if !(0.0..=surface.lm_max_eur).contains(&surface.lm_min_eur)
        || surface.lm_mode_eur < surface.lm_min_eur
        || surface.lm_mode_eur > surface.lm_max_eur
    {
        return Err(MitredError::InvalidInput(format!(
            "surface {}: triangular loss magnitude requires 0 ≤ min ≤ mode ≤ max ≤ asset value",
            surface.name
        )));
    }
    if surface.lef_median_per_year <= 0.0 || surface.lef_median_per_year > 365.0 {
        return Err(MitredError::InvalidInput(format!(
            "surface {} lef median {} outside (0, 365] events/year",
            surface.name, surface.lef_median_per_year
        )));
    }
    if !(0.0..2.0).contains(&surface.lef_sigma) {
        return Err(MitredError::InvalidInput(format!(
            "surface {} lef sigma {} outside (0, 2)",
            surface.name, surface.lef_sigma
        )));
    }
    Ok(())
}

/// Crosswalk id shapes: CWE (`CWE-###`) and technique (`T…`).
fn validate_surface_ids(surface: &Surface) -> Result<(), MitredError> {
    for cwe in &surface.cwes {
        if !cwe.starts_with("CWE-") || cwe.len() < 6 {
            return Err(MitredError::InvalidInput(format!(
                "surface {} declares malformed CWE id {cwe:?}",
                surface.name
            )));
        }
    }
    for technique in &surface.techniques {
        if !technique.starts_with('T') {
            return Err(MitredError::InvalidInput(format!(
                "surface {} declares malformed technique id {technique:?}",
                surface.name
            )));
        }
    }
    Ok(())
}

impl Tenant {
    /// Surfaces in declaration order (BTreeMap id order — deterministic).
    #[must_use]
    pub fn surface_ids(&self) -> Vec<String> {
        self.surfaces.keys().cloned().collect()
    }

    /// The tenant provenance as a report line.
    #[must_use]
    pub fn provenance(&self) -> Provenance {
        Provenance::new(
            &format!("GRC tenant fixture: {}", self.operator.name),
            &self.schema,
            &self.provenance,
        )
    }

    /// Resolve the binding row against the registry and return it.
    pub fn binding<'a>(
        &'a self,
        registry: &'a DeadlineRegistry,
    ) -> Result<(u32, &'a crate::deadlines::DeadlineRow), MitredError> {
        let row = registry.binding_row(
            &self.schedule_binding.regime,
            &self.schedule_binding.obligation_id,
        )?;
        if row.hours != self.schedule_binding.hours {
            return Err(MitredError::Economics(format!(
                "tenant binding declares {} h but the registry row says {} h — the fixture and the deadline authority disagree",
                self.schedule_binding.hours, row.hours
            )));
        }
        Ok((self.schedule_binding.hours, row))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_healthcare_tenant_loads_machine_checked() {
        let tenant = load_tenant(crate::provenance::HEALTHCARE_DC_TENANT).expect("tenant loads");
        assert_eq!(tenant.schema, TENANT_SCHEMA);
        assert_eq!(tenant.operator.nis2_sector, "health");
        assert!(tenant.operator.cer_critical_entity);
        assert_eq!(tenant.operator.regimes.len(), 4);
        assert_eq!(tenant.surfaces.len(), 5);
        assert!(tenant.risk_aversion_lambda > 0.0);
        assert!(tenant.ale_budget_eur > 0.0);
        // The currency consistency and dependency resolution gates hold.
        assert_eq!(tenant.operator.currency, "EUR");
        // The loss inputs stay inside the asset they belong to.
        for (id, surface) in &tenant.surfaces {
            assert!(
                surface.lm_max_eur <= surface.asset_value_eur,
                "{id}: lm max inside asset value"
            );
            assert!(surface.cutover_cost_eur < surface.asset_value_eur);
        }
    }

    #[test]
    fn binding_resolves_against_the_deadline_authority() {
        let registry = crate::deadlines::load_registry(crate::provenance::DEADLINE_REGISTRY)
            .expect("registry");
        let tenant = load_tenant(crate::provenance::HEALTHCARE_DC_TENANT).expect("tenant");
        let (hours, row) = tenant.binding(&registry).expect("binding resolves");
        assert_eq!(hours, 720, "NIS2 final-report window");
        assert_eq!(row.regime_id, "NIS2");
    }

    #[test]
    fn invalid_tenants_are_typed_refusals() {
        // Wrong schema pin.
        let bad = crate::provenance::HEALTHCARE_DC_TENANT.replacen(
            "mitred.econ.tenant/v1",
            "mitred.econ.tenant/v0",
            1,
        );
        assert!(
            matches!(load_tenant(&bad), Err(MitredError::InvalidInput(msg)) if msg.contains("schema"))
        );
        // Loss magnitude above the asset value → the sanity gate fires.
        let bad = crate::provenance::HEALTHCARE_DC_TENANT.replacen(
            "lm_max_eur = 1200000",
            "lm_max_eur = 1900000",
            1,
        );
        assert!(
            matches!(load_tenant(&bad), Err(MitredError::InvalidInput(msg)) if msg.contains("asset value"))
        );
        // Unknown regime declaration → the applicability gate fires.
        let bad = crate::provenance::HEALTHCARE_DC_TENANT.replacen(
            "regimes = [\"NIS2\", \"CER\", \"GDPR\", \"SG-PDPA+CSA+MAS-TRM\"]",
            "regimes = []",
            1,
        );
        assert!(
            matches!(load_tenant(&bad), Err(MitredError::InvalidInput(msg)) if msg.contains("regimes"))
        );
        // Unknown present control → registry resolution.
        let bad = crate::provenance::HEALTHCARE_DC_TENANT.replacen(
            "controls_present = [\"IA-2\"]",
            "controls_present = [\"XX-99\"]",
            1,
        );
        assert!(
            matches!(load_tenant(&bad), Err(MitredError::NotFound(msg)) if msg.contains("XX-99"))
        );
        // Dangling dependency.
        let bad = crate::provenance::HEALTHCARE_DC_TENANT.replacen(
            "depends_on = [\"phr-vault\"]",
            "depends_on = [\"ghost\"]",
            1,
        );
        assert!(
            matches!(load_tenant(&bad), Err(MitredError::NotFound(msg)) if msg.contains("ghost"))
        );
        // Negative risk appetite.
        let bad = crate::provenance::HEALTHCARE_DC_TENANT.replacen(
            "risk_aversion_lambda = 2.0",
            "risk_aversion_lambda = -1.0",
            1,
        );
        assert!(
            matches!(load_tenant(&bad), Err(MitredError::InvalidInput(msg)) if msg.contains("lambda"))
        );
    }

    #[test]
    fn surface_ids_are_deterministic() {
        let tenant = load_tenant(crate::provenance::HEALTHCARE_DC_TENANT).expect("tenant");
        let ids = tenant.surface_ids();
        assert_eq!(
            ids,
            vec![
                "backup-gateway".to_string(),
                "dc-fabric".to_string(),
                "hl7-interface".to_string(),
                "phr-api".to_string(),
                "phr-vault".to_string(),
            ]
        );
    }
}
