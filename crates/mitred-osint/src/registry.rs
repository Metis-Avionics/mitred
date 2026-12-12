//! Per-jurisdiction register abstraction.
//!
//! The company register is the anchor identifier per market:
//! CRO number (Ireland), Companies House number (UK). Later
//! markets add their own register adapter — a register is data +
//! one adapter, not a redesign.
//!
//! Status: SCAFFOLD — adapters designed, not implemented. No live
//! queries run from this crate yet.

#![forbid(unsafe_code)]

use crate::entity::Entity;
use crate::OsintError;

/// A company register adapter: look a company up by its number,
/// search by name / sector code.
pub trait Register {
    /// Register name, e.g. `cro`, `companies_house`.
    fn name(&self) -> &'static str;
    /// Look up one company by its register number.
    fn lookup(&self, _number: &str) -> Result<Entity, OsintError>;
    /// Search companies by name.
    fn search(&self, _query: &str) -> Result<Vec<Entity>, OsintError>;
}

/// Ireland: Companies Registration Office (CRO).
///
/// Free name/number search; basic company data free; Open Services
/// API (sign-up required); daily open dataset on data.gov.ie
/// (CC BY 4.0). The RBO (beneficial-ownership) register is
/// restricted — mitred does NOT collect it.
#[derive(Debug, Clone, Copy, Default)]
pub struct CroRegister;

impl Register for CroRegister {
    fn name(&self) -> &'static str {
        "cro"
    }

    fn lookup(&self, _number: &str) -> Result<Entity, OsintError> {
        Err(OsintError::Scaffold(
            "CroRegister::lookup is scaffold-only: CRO adapter not implemented yet",
        ))
    }

    fn search(&self, _query: &str) -> Result<Vec<Entity>, OsintError> {
        Err(OsintError::Scaffold(
            "CroRegister::search is scaffold-only: CRO adapter not implemented yet",
        ))
    }
}

/// United Kingdom: Companies House.
///
/// Public Data API (free key, Developer Hub), 600 requests per
/// 5 minutes per key, HTTP Basic with the key as username. Company
/// number is 8 characters (`SC` prefix Scotland, `NI` Northern
/// Ireland). The public web search is free and needs no account.
#[derive(Debug, Clone, Copy, Default)]
pub struct CompaniesHouseRegister;

impl Register for CompaniesHouseRegister {
    fn name(&self) -> &'static str {
        "companies_house"
    }

    fn lookup(&self, _number: &str) -> Result<Entity, OsintError> {
        Err(OsintError::Scaffold(
            "CompaniesHouseRegister::lookup is scaffold-only: Companies House adapter not implemented yet",
        ))
    }

    fn search(&self, _query: &str) -> Result<Vec<Entity>, OsintError> {
        Err(OsintError::Scaffold(
            "CompaniesHouseRegister::search is scaffold-only: Companies House adapter not implemented yet",
        ))
    }
}
