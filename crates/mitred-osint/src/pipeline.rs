//! Pipeline — identify → enrich → advise orchestration.
//!
//! The OSINT pipeline, in order:
//!
//! 1. **Identify** — the four filters (sector → size → Irish
//!    presence → exposed footprint) produce the candidate list.
//! 2. **Enrich** — attach the public footprint (domains, IPs,
//!    ASNs, exposed services, certificates) to each entity.
//! 3. **Advise** — map each entity to its NIS2/CER obligations
//!    and the evidence mitred can supply for them.
//!
//! Later phases reuse the same pipeline and the same schema; only
//! the register, the sector law, and the competent authorities
//! change per market.
//!
//! Status: SCAFFOLD — orchestration designed, not implemented.

#![forbid(unsafe_code)]

use crate::OsintError;
use mitred_config::Config;

/// One stage of the OSINT pipeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PipelineStage {
    Identify,
    Enrich,
    Advise,
}

/// Run one pipeline stage for a market. Scaffold — not implemented.
///
/// The market must be verified first (`crate::verify_market`):
/// later markets are defined-but-pending slots, never silently run.
pub fn run_stage(
    _stage: PipelineStage,
    _market: &str,
    _config: &Config,
) -> Result<(), OsintError> {
    Err(OsintError::Scaffold(
        "mitred_osint::pipeline::run_stage is scaffold-only: OSINT pipeline not implemented yet",
    ))
}
