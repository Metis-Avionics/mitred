//! Sector tables + size thresholds, as versioned data.
//!
//! The sector tables for later markets are configuration/data
//! files, not new crates: adding Singapore means adding a
//! verified sector table and a register adapter, not a redesign.
//! Tables are versioned by id (e.g. `uk_nis_2018` is the current
//! UK pin; the Cyber Security and Resilience Bill, when enacted,
//! becomes a new pin — do not pre-apply the Bill's contents).
//!
//! Sources (verified 2026-12-10, see
//! `~/workspace/metis/osint/ireland-critical-entities.md` §2):
//! Directive (EU) 2022/2555 Annexes I and II; Directive (EU)
//! 2022/2557; the Network and Information Systems Regulations
//! 2018 (SI 2018/506) Schedules 1 and 2.

#![forbid(unsafe_code)]

use crate::entity::{Nis2Annex, Nis2Class};

/// One versioned sector table.
#[derive(Debug, Clone, Copy)]
pub struct SectorTable {
    /// Table id, e.g. `nis2_eu`, `cer_eu`, `uk_nis_2018`.
    pub id: &'static str,
    /// Version / pin, e.g. `Directive (EU) 2022/2555`.
    pub version: &'static str,
    /// Sectors in the table.
    pub sectors: &'static [&'static str],
}

/// NIS2 Annex I — sectors of high criticality (essential entities
/// where the size threshold is met).
pub const NIS2_ANNEX_I: &[&str] = &[
    "energy",
    "transport",
    "banking",
    "financial market infrastructure",
    "health",
    "drinking water",
    "waste water",
    "digital infrastructure",
    "ICT service management (B2B)",
    "public administration",
    "space",
];

/// NIS2 Annex II — other critical sectors (important entities
/// where the size threshold is met).
pub const NIS2_ANNEX_II: &[&str] = &[
    "postal and courier services",
    "waste management",
    "chemicals",
    "food",
    "manufacturing",
    "digital providers",
    "research",
];

/// CER sectors (11) — Directive (EU) 2022/2557.
pub const CER_SECTORS: &[&str] = &[
    "energy",
    "transport",
    "banking",
    "financial market infrastructure",
    "health",
    "drinking water",
    "waste water",
    "digital infrastructure",
    "public administration",
    "space",
    "large-scale food production, processing and distribution",
];

/// UK NIS Regulations 2018 — operators of essential services
/// (Schedule 2). Banking and financial market infrastructure are
/// EXCLUDED from the UK OES scope (covered by their own
/// regulators) — a deliberate difference from NIS2/CER, recorded
/// per entity rather than silently assumed.
pub const UK_OES_SECTORS: &[&str] = &[
    "energy",
    "transport",
    "health",
    "drinking water",
    "digital infrastructure",
];

/// UK NIS Regulations 2018 — relevant digital service providers.
pub const UK_RDSP_SECTORS: &[&str] = &[
    "online marketplaces",
    "online search engines",
    "cloud computing services",
];

/// All versioned sector tables.
pub static SECTOR_TABLES: &[SectorTable] = &[
    SectorTable {
        id: "nis2_eu",
        version: "Directive (EU) 2022/2555, Annexes I and II",
        sectors: NIS2_ANNEX_I,
    },
    SectorTable {
        id: "nis2_eu_annex_ii",
        version: "Directive (EU) 2022/2555, Annex II",
        sectors: NIS2_ANNEX_II,
    },
    SectorTable {
        id: "cer_eu",
        version: "Directive (EU) 2022/2557",
        sectors: CER_SECTORS,
    },
    SectorTable {
        id: "uk_nis_2018",
        version: "Network and Information Systems Regulations 2018 (SI 2018/506)",
        sectors: UK_OES_SECTORS,
    },
];

/// Look up a sector table by id.
pub fn sector_table(id: &str) -> Option<&'static SectorTable> {
    SECTOR_TABLES.iter().find(|table| table.id == id)
}

// --- NIS2 size thresholds (Art. 2/3) ---------------------------------

/// Medium entity: ≥ 50 employees, or turnover and balance sheet
/// total > €10m.
pub const NIS2_MEDIUM_EMPLOYEES: u64 = 50;
pub const NIS2_MEDIUM_TURNOVER_EUR_M: f64 = 10.0;
/// Large entity: ≥ 250 employees, or turnover > €50m and balance
/// sheet total > €43m.
pub const NIS2_LARGE_EMPLOYEES: u64 = 250;
pub const NIS2_LARGE_TURNOVER_EUR_M: f64 = 50.0;
pub const NIS2_LARGE_BALANCE_SHEET_EUR_M: f64 = 43.0;

/// NIS2 annex: I (high criticality — essential) or II (other
/// critical sectors — important). Defined in `entity.rs`
/// (`Nis2Annex`); used here by the class rule.
///
/// Apply the NIS2 class rule to public data.
///
/// The class is a function of sector (Annex I vs II) and size —
/// it is not a judgement mitred makes, it is a rule mitred
/// applies and records with confidence. Missing size data gives
/// `Unknown`: never guess a class from the sector alone. An
/// unknown annex also gives `Unknown`.
pub fn nis2_class(
    annex: Option<Nis2Annex>,
    employees: Option<u64>,
    turnover_eur_m: Option<f64>,
    balance_sheet_eur_m: Option<f64>,
) -> Nis2Class {
    let is_large = employees.is_some_and(|e| e >= NIS2_LARGE_EMPLOYEES)
        || (turnover_eur_m.is_some_and(|t| t > NIS2_LARGE_TURNOVER_EUR_M)
            && balance_sheet_eur_m.is_some_and(|b| b > NIS2_LARGE_BALANCE_SHEET_EUR_M));
    let is_medium = employees.is_some_and(|e| e >= NIS2_MEDIUM_EMPLOYEES)
        || (turnover_eur_m.is_some_and(|t| t > NIS2_MEDIUM_TURNOVER_EUR_M)
            && balance_sheet_eur_m.is_some_and(|b| b > NIS2_MEDIUM_TURNOVER_EUR_M));
    let size_known = employees.is_some()
        || turnover_eur_m.is_some()
        || balance_sheet_eur_m.is_some();
    if !size_known {
        return Nis2Class::Unknown;
    }
    let in_scope = is_large || is_medium;
    match annex {
        Some(Nis2Annex::I) => {
            if in_scope {
                Nis2Class::Essential
            } else {
                Nis2Class::OutOfScope
            }
        }
        Some(Nis2Annex::II) => {
            if in_scope {
                Nis2Class::Important
            } else {
                Nis2Class::OutOfScope
            }
        }
        None => Nis2Class::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn annex_i_large_is_essential() {
        assert_eq!(
            nis2_class(Some(Nis2Annex::I), Some(300), None, None),
            Nis2Class::Essential
        );
        assert_eq!(
            nis2_class(Some(Nis2Annex::I), Some(60), None, None),
            Nis2Class::Essential
        );
    }

    #[test]
    fn annex_ii_large_is_important() {
        assert_eq!(
            nis2_class(Some(Nis2Annex::II), Some(300), None, None),
            Nis2Class::Important
        );
        assert_eq!(
            nis2_class(Some(Nis2Annex::II), Some(60), None, None),
            Nis2Class::Important
        );
    }

    #[test]
    fn missing_size_is_unknown_never_guessed() {
        assert_eq!(nis2_class(Some(Nis2Annex::I), None, None, None), Nis2Class::Unknown);
        assert_eq!(
            nis2_class(Some(Nis2Annex::II), None, None, None),
            Nis2Class::Unknown
        );
        assert_eq!(
            nis2_class(None, Some(300), None, None),
            Nis2Class::Unknown
        );
    }

    #[test]
    fn below_medium_is_out_of_scope() {
        assert_eq!(
            nis2_class(Some(Nis2Annex::I), Some(10), Some(2.0), Some(2.0)),
            Nis2Class::OutOfScope
        );
        assert_eq!(
            nis2_class(Some(Nis2Annex::II), Some(10), Some(2.0), Some(2.0)),
            Nis2Class::OutOfScope
        );
    }

    #[test]
    fn sector_tables_are_versioned() {
        assert!(sector_table("uk_nis_2018").is_some());
        assert!(sector_table("nis2_eu").is_some());
        assert!(sector_table("cer_eu").is_some());
        assert!(sector_table("sg_csa").is_none());
    }
}
