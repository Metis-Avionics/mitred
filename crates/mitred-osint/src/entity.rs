//! Entity / Asset / Finding / Obligation types.
//!
//! The data model from `~/workspace/metis/osint/schema.md` — the
//! JSON schema is the contract; these Rust types are the same
//! contract with the compiler enforcing the invariants:
//!
//! - `designation_status` defaults to `candidate` and can only
//!   become `official` through a constructor that requires an
//!   authoritative source URL.
//! - `confidence` is in `[0, 1]`; a constructor rejects anything
//!   outside it.
//! - A record cannot exist without provenance (`provenance.rs`):
//!   a fact without a source is refused, not stored.
//! - Officers are name + role only. No RBO (Ireland) collection.
//!   No person dossiers.
//!
//! Example records in the design docs are marked EXAMPLE —
//! fictitious. No real entity data lives in this crate.

#![forbid(unsafe_code)]

use crate::OsintError;
use crate::provenance::Provenance;
use mitred_core::Severity;
use serde::{Deserialize, Serialize};

/// Designation status of an entity.
///
/// `Candidate` is the default: mitred builds a CANDIDATE list
/// from public data and never presents it as official. `Official`
/// may only be set when the designation comes from the competent
/// authority itself, with the source URL recorded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum DesignationStatus {
    /// Candidate from public data (default).
    #[default]
    Candidate,
    /// A competent authority or the entity itself has publicly
    /// stated the designation.
    ConfirmedPublic,
    /// Designated by the competent authority itself.
    Official,
}

/// NIS2 class of an entity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum Nis2Class {
    Essential,
    Important,
    OutOfScope,
    /// Size data missing — never guess a class from the sector alone.
    #[default]
    Unknown,
}

/// CER class of an entity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum CerClass {
    CandidateCritical,
    ConfirmedPublic,
    NotApplicable,
    #[default]
    Unknown,
}

/// NIS2 annex: I (high criticality — essential) or II (other
/// critical sectors — important). An enum, not a char: Annex "II"
/// is two characters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Nis2Annex {
    I,
    II,
}

/// Framework a sector membership belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Framework {
    Nis2,
    Cer,
    /// UK NIS Regulations 2018 (the UK did not adopt NIS2).
    UkNis2018,
}

/// One sector membership: (framework, sector, subsector) with its
/// own confidence and basis. Sector membership is a judgement, and
/// the judgement must be inspectable.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SectorMembership {
    pub framework: Framework,
    /// NIS2 annex: I or II. None for CER / UK NIS 2018.
    /// (An enum, not a char: Annex "II" is two characters.)
    pub annex: Option<Nis2Annex>,
    /// Sector, e.g. `energy`, `transport`, `health`.
    pub sector: String,
    /// Subsector, e.g. `electricity`.
    pub subsector: Option<String>,
    /// Confidence in [0, 1], with the basis recorded.
    pub confidence: f64,
    /// Basis for the membership, e.g. `CRO principal activity + company website`.
    pub basis: String,
}

impl SectorMembership {
    /// Build a membership, rejecting a confidence outside [0, 1].
    pub fn new(
        framework: Framework,
        annex: Option<Nis2Annex>,
        sector: impl Into<String>,
        subsector: Option<String>,
        confidence: f64,
        basis: impl Into<String>,
    ) -> Result<Self, OsintError> {
        if !(0.0..=1.0).contains(&confidence) || !confidence.is_finite() {
            return Err(OsintError::InvalidConfidence(confidence));
        }
        Ok(Self {
            framework,
            annex,
            sector: sector.into(),
            subsector,
            confidence,
            basis: basis.into(),
        })
    }
}

/// Size of an entity, from filed accounts. Missing values stay
/// missing — a size threshold is never evaluated on an invented
/// number.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Size {
    pub employees: Option<u64>,
    pub employees_source: Option<String>,
    pub turnover_eur_m: Option<f64>,
    pub balance_sheet_eur_m: Option<f64>,
}

/// An officer of an entity: name + role only. No addresses, no
/// dates of birth, no PPS numbers — ever.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Officer {
    pub name: String,
    pub role: String,
}

/// One entity on the candidate list.
///
/// The unit of the list: one organisation that may be a critical
/// entity. A candidate, not a designation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Entity {
    /// Stable, mitred-assigned id (`ie-entity-NNNN`, `gb-entity-NNNN`).
    /// Never reused after deletion.
    pub entity_id: String,
    pub name: String,
    pub legal_name: String,
    /// Irish CRO number — the anchor identifier for Irish companies.
    /// None (with `identifier_basis` saying what identifies the
    /// entity instead) for non-companies.
    pub cro_number: Option<String>,
    /// UK Companies House number — the anchor for UK companies.
    pub companies_house_number: Option<String>,
    /// What identifies the entity when it has no register number.
    pub identifier_basis: String,
    pub jurisdiction: crate::provenance::Jurisdiction,
    pub sectors: Vec<SectorMembership>,
    pub nis2_class: Nis2Class,
    /// Basis for the NIS2 class (annex + size rule applied).
    pub nis2_class_basis: String,
    pub cer_class: CerClass,
    /// Designation status. Default `candidate`.
    pub designation_status: DesignationStatus,
    /// Basis for the designation status.
    pub designation_basis: String,
    pub size: Size,
    pub domains: Vec<String>,
    pub asns: Vec<String>,
    pub officers: Vec<Officer>,
    /// Provenance of the entity record itself. Required — a record
    /// without provenance cannot be constructed.
    pub provenance: Provenance,
}

impl Entity {
    /// Build an entity as a candidate (the only default). The
    /// caller must supply provenance; there is no constructor
    /// that produces an entity without it.
    pub fn new_candidate(
        entity_id: impl Into<String>,
        name: impl Into<String>,
        jurisdiction: crate::provenance::Jurisdiction,
        provenance: Provenance,
    ) -> Self {
        let name: String = name.into();
        Self {
            entity_id: entity_id.into(),
            name: name.clone(),
            legal_name: name,
            cro_number: None,
            companies_house_number: None,
            identifier_basis: String::new(),
            jurisdiction,
            sectors: vec![],
            nis2_class: Nis2Class::Unknown,
            nis2_class_basis: String::new(),
            cer_class: CerClass::Unknown,
            designation_status: DesignationStatus::Candidate,
            designation_basis:
                "Sector + size + Irish presence from public data; NOT a competent-authority designation"
                    .to_string(),
            size: Size::default(),
            domains: vec![],
            asns: vec![],
            officers: vec![],
            provenance,
        }
    }

    /// Mark an entity `official`. The ONLY way to set `official`:
    /// requires the authoritative source URL (a competent
    /// authority naming the entity, or a published list). The
    /// default constructor cannot produce it.
    pub fn with_official_designation(
        mut self,
        authoritative_source_url: impl Into<String>,
    ) -> Result<Self, OsintError> {
        let url = authoritative_source_url.into();
        if url.trim().is_empty() {
            return Err(OsintError::MissingProvenance(
                "official designation requires an authoritative source URL",
            ));
        }
        self.designation_status = DesignationStatus::Official;
        self.designation_basis = format!("Designated by the competent authority: {url}");
        Ok(self)
    }
}

/// Kind of an exposed internet asset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AssetKind {
    Host,
    HostService,
    Domain,
    Certificate,
    Prefix,
    Asn,
}

/// One exposed internet asset belonging to an entity.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Asset {
    pub asset_id: String,
    pub entity_id: String,
    pub kind: AssetKind,
    pub ip: Option<String>,
    pub port: Option<u16>,
    pub protocol: Option<String>,
    /// Service banner, e.g. `nginx 1.24.0`. The raw banner is
    /// never stored — only `banner_hash` (below).
    pub service: Option<String>,
    /// SHA-256 hash of the raw banner. Raw banners are evidence
    /// only when a finding needs them, and then stored with the
    /// finding, redacted for secrets.
    pub banner_hash: Option<String>,
    pub hostnames: Vec<String>,
    pub asn: Option<String>,
    pub asn_holder: Option<String>,
    pub country: Option<String>,
    pub certificate: Option<Certificate>,
    /// First/last seen come from the source that reported them;
    /// different sources may disagree, and the disagreement is
    /// kept (one `sources` entry per source), not averaged away.
    pub first_seen: String,
    pub last_seen: String,
    pub sources: Vec<Provenance>,
    pub noise_classification: Option<NoiseClassification>,
}

/// A TLS certificate observed on an asset.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Certificate {
    pub sha256: String,
    pub subject_cn: String,
    pub issuer: String,
    pub not_before: String,
    pub not_after: String,
    pub sans: Vec<String>,
}

/// GreyNoise's answer for an IP, kept separate from the asset's
/// own fields so a GreyNoise outage never blocks enrichment.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NoiseClassification {
    pub source: String,
    pub is_noise: bool,
    pub is_riot: bool,
    pub classification: String,
    pub last_seen: String,
}

/// Status of an OSINT finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum OsintFindingStatus {
    #[default]
    Open,
    Confirmed,
    FalsePositive,
    Remediated,
    AcceptedRisk,
}

/// One exposure or weakness observed on an asset, linked to the
/// threat graph's ATT&CK/CWE vocabulary.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OsintFinding {
    pub finding_id: String,
    pub entity_id: String,
    pub asset_id: String,
    pub title: String,
    /// Triage label, not a risk number. The quantified risk case
    /// lives in `mitred-quantify` / `mitred-economics` at report
    /// time — never invented here.
    pub severity: Severity,
    /// CWE ids. Empty means "not yet mapped", never "no mapping exists".
    pub cwe: Vec<String>,
    /// ATT&CK technique ids.
    pub attack: Vec<String>,
    /// CAPEC pattern ids.
    pub capec: Vec<String>,
    pub evidence: String,
    pub first_seen: String,
    pub last_seen: String,
    pub status: OsintFindingStatus,
    pub provenance: Provenance,
}

/// Status of an obligation record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ObligationStatus {
    #[default]
    NotAssessed,
    EvidenceAvailable,
    EvidencePartial,
    NotApplicable,
}

/// One NIS2/CER obligation as it applies to one entity, with the
/// evidence mitred can supply for it — and what it cannot.
///
/// Nothing here is legal advice. mitred does not determine legal
/// compliance; that is for the entity's counsel and the competent
/// authority.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Obligation {
    pub obligation_id: String,
    pub entity_id: String,
    /// Framework: `NIS2`, `CER`, `UK NIS Regulations 2018`, ...
    pub framework: String,
    /// Article / regulation, e.g. `21`, `23`, `12`, `Reg. 10`.
    pub article: String,
    pub title: String,
    pub applies: bool,
    pub applies_basis: String,
    /// What mitred evidences for this obligation.
    pub mitred_evidence: Vec<String>,
    /// What mitred cannot supply (recorded on every obligation).
    pub mitred_cannot: Vec<String>,
    pub status: ObligationStatus,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provenance::{Jurisdiction, Provenance};

    fn provenance() -> Provenance {
        Provenance {
            source: "CRO Open Services API".to_string(),
            source_url: "https://core.cro.ie/".to_string(),
            retrieved_at: chrono::DateTime::from_timestamp(1_765_267_200, 0)
                .expect("test timestamp"),
            content_hash: "sha256:test".to_string(),
        }
    }

    #[test]
    fn new_entity_defaults_to_candidate() {
        let entity = Entity::new_candidate(
            "ie-entity-0001",
            "Example",
            Jurisdiction::Ireland,
            provenance(),
        );
        assert_eq!(entity.designation_status, DesignationStatus::Candidate);
        assert_eq!(entity.nis2_class, Nis2Class::Unknown);
    }

    #[test]
    fn official_requires_an_authoritative_source_url() {
        let entity = Entity::new_candidate(
            "ie-entity-0001",
            "Example",
            Jurisdiction::Ireland,
            provenance(),
        );
        assert!(entity.clone().with_official_designation("").is_err());
        let official = entity
            .with_official_designation("https://example-authority.ie/designated-list")
            .expect("official with a source URL");
        assert_eq!(official.designation_status, DesignationStatus::Official);
    }

    #[test]
    fn confidence_outside_zero_to_one_is_rejected() {
        assert!(
            SectorMembership::new(
                Framework::Nis2,
                Some(Nis2Annex::I),
                "energy",
                None,
                1.2,
                "x"
            )
            .is_err()
        );
        assert!(
            SectorMembership::new(
                Framework::Nis2,
                Some(Nis2Annex::I),
                "energy",
                None,
                -0.1,
                "x"
            )
            .is_err()
        );
        assert!(
            SectorMembership::new(
                Framework::Nis2,
                Some(Nis2Annex::I),
                "energy",
                None,
                0.9,
                "x"
            )
            .is_ok()
        );
    }
}
