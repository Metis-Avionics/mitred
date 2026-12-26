//! Known-vulnerability intelligence ingest for mitred's Bayesian
//! eval loop (finishing programme, workstream 2).
//!
//! Sources: CISA KEV, NVD CVE API 2.0, OSV, Exploit-DB — parsed
//! from bytes the caller fetched, unified into [`IntelRecord`]s,
//! merged across sources by CVE id into a deterministic
//! [`Snapshot`] with full provenance (source, origin label,
//! recorded-at, feed version, SHA-256 of the exact input bytes).
//! VulnHub has no machine-readable feed/API: live ingest is closed
//! fail-closed and only scenario fixtures are supported
//! ([`vulnhub::VULNHUB_LIVE_INGEST_CLOSURE`]).
//!
//! Consumers:
//! - [`prior::lookup`] — verdict (`KnownExploited` /
//!   `ExploitAvailable` / `KnownVuln` / `NoMatch`), structured
//!   UNCALIBRATED prior adjustment, and probe suggestion. Match
//!   basis is anchored per record: exact CVE and same-record
//!   product+CWE carry full precedence, while CWE-only
//!   (cross-product) and product-only (namesake/version-blind)
//!   matches are capped at `KnownVuln` and never suggest a
//!   known-exploit probe (2026-12-18 campaign §4 shapes).
//!   Rationales name the basis and the snapshot provenance/scope.
//!   `NoMatch` is explicit evidence: absence lowers the
//!   known-exploit prior and raises novelty; the candidate stays
//!   unverified, unknown labelled unknown.
//! - [`quads::snapshot_to_nquads`] — deterministic N-Quads into
//!   `urn:mitred:graph:intel` for the live SPARQL knowledge graph,
//!   provenance included; fixtures emit into a separate graph.
//!
//! Boundaries (fail-closed wholesale):
//! - No network access in this crate. Fetching is the caller's job,
//!   at the edge, with the origin recorded in provenance. Nothing
//!   here claims live data it did not receive as bytes.
//! - Document-level shape violations reject the whole ingest;
//!   record-level violations skip with accounting. Nothing is
//!   dropped silently and no field is invented (OSV's CVSS vector
//!   stays a vector; NVD CWE placeholders stay dropped).
//! - Priors are UNCALIBRATED placeholders until scored against
//!   verification outcomes. Intel never verifies a finding.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod error;
pub mod exploitdb;
pub mod kev;
pub mod nvd;
pub mod osv;
pub mod prior;
pub mod quads;
pub mod record;
pub mod vulnhub;

pub use error::{IntelError, SkippedRecord};
pub use exploitdb::parse_exploitdb;
pub use kev::parse_kev;
pub use nvd::parse_nvd;
pub use osv::parse_osv;
pub use prior::{
    IntelAssessment, IntelQuery, IntelVerdict, MatchBasis, PriorAdjustment, ProbeSuggestion, lookup,
};
pub use quads::{scenarios_to_nquads, snapshot_to_nquads};
pub use record::{CvssScore, Ingest, IntelRecord, Provenance, Snapshot, Source};
pub use vulnhub::{ScenarioFixture, ScenarioIngest, parse_vulnhub_fixtures};

#[cfg(test)]
mod tests {
    use super::*;

    const AT: &str = "2026-12-18T00:56:14Z";

    fn all_fixture_ingests() -> Vec<Ingest> {
        vec![
            parse_kev(
                include_bytes!("../fixtures/kev-excerpt.json"),
                "fixture:excerpt of live KEV feed fetched 2026-12-18",
                AT,
            )
            .expect("kev fixture"),
            parse_nvd(
                include_bytes!("../fixtures/nvd-excerpt.json"),
                "fixture:excerpt of live NVD API 2.0 response fetched 2026-12-18",
                AT,
            )
            .expect("nvd fixture"),
            parse_osv(
                include_bytes!("../fixtures/osv-excerpt.json"),
                "fixture:excerpt of live OSV record fetched 2026-12-18",
                AT,
            )
            .expect("osv fixture"),
            parse_exploitdb(
                include_bytes!("../fixtures/exploitdb-excerpt.csv"),
                "fixture:excerpt of live Exploit-DB csv fetched 2026-12-18",
                AT,
            )
            .expect("exploitdb fixture"),
        ]
    }

    #[test]
    fn cross_source_merge_unifies_log4shell() {
        let snapshot = Snapshot::from_ingests(all_fixture_ingests());
        // KEV 3 + NVD 1 + OSV 1 + EDB 4 = 9 records in; Log4Shell
        // appears in KEV+NVD+OSV and merges to one ⇒ 7 out.
        assert_eq!(snapshot.records.len(), 7);
        assert!(snapshot.skipped.is_empty());
        assert_eq!(snapshot.provenances.len(), 4);
        let log4shell = snapshot
            .by_cve("cve-2021-44228")
            .expect("merged Log4Shell record");
        assert_eq!(log4shell.sources.len(), 3);
        assert!(log4shell.sources.contains(&Source::CisaKev));
        assert!(log4shell.sources.contains(&Source::Nvd));
        assert!(log4shell.sources.contains(&Source::Osv));
        assert!(log4shell.known_exploited);
        assert!(log4shell.ransomware_known);
        // Numeric CVSS from NVD wins over OSV's vector-only entry,
        // and the vector is retained from whichever source won.
        let cvss = log4shell.cvss.as_ref().expect("cvss merged");
        assert_eq!(cvss.base_score_tenths, Some(100));
        assert!(log4shell.cwe_ids.contains("CWE-917"));
        assert!(log4shell.references.contains("GHSA-jfh8-c2jp-5v3q"));
    }

    #[test]
    fn merge_and_quad_output_are_order_independent() {
        let forward = Snapshot::from_ingests(all_fixture_ingests());
        let mut reversed_ingests = all_fixture_ingests();
        reversed_ingests.reverse();
        // Also reverse record order inside one ingest.
        reversed_ingests[0].records.reverse();
        let reversed = Snapshot::from_ingests(reversed_ingests);
        assert_eq!(forward, reversed);
        assert_eq!(snapshot_to_nquads(&forward), snapshot_to_nquads(&reversed));
    }

    #[test]
    fn merged_snapshot_prior_lookup_end_to_end() {
        let snapshot = Snapshot::from_ingests(all_fixture_ingests());
        let assessment =
            lookup(&snapshot, &IntelQuery::by_cve("CVE-2021-44228")).expect("lookup succeeds");
        assert_eq!(assessment.verdict, IntelVerdict::KnownExploited);
        assert_eq!(assessment.matched_record_ids, vec!["CVE-2021-44228"]);
    }
}
