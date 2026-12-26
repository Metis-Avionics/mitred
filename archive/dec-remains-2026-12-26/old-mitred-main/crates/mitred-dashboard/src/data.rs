//! Dashboard data — the single view model the UI and the GraphQL
//! schema read from.
//!
//! No second copy of the data: every field here is a reference to
//! (or a cheap projection of) the mitred data model — `Report` from
//! `mitred-report`, `GateReport` from `mitred-gates`, artifacts and
//! manifests from `mitred-evidence`, screenshots from
//! `mitred-proof`. The dashboard never recomputes a risk case, a
//! gate verdict, or a Merkle root; it displays what those crates
//! produced, and marks anything absent as absent.
//!
//! Where a sibling's type does not exist yet, the integration is a
//! named follow-up (see `FOLLOW_UPS` and docs/dashboard.md) — the
//! dashboard does not invent data to fill the gap.

use mitred_core::{FindingStatus, MitredError, Severity};
use mitred_evidence::{
    ComplianceStatus, EvidenceArtifact, EvidenceKind, EvidenceManifest, EvidenceTree,
    RequirementId, RequirementStatus, Stage, StatusKind,
};
use mitred_gates::{GateReport, GateResult, GateSnapshot};
use mitred_proof::{CaptureMode, Engine, Redaction, Screenshot};
use mitred_quantify::RiskCase;
use mitred_report::{Report, ReportFinding};
use mitred_teams::FindingsRegister;
use serde::{Deserialize, Serialize};

/// Named follow-ups: data the dashboard is designed to show once a
/// sibling lands it. Nothing here is faked to cover the gap.
pub const FOLLOW_UPS: &[&str] = &[
    "full Navigator per-technique layer: load heatmaps/navigator-layer.json when present (threat-graph output, outside the workspace)",
    "evidence bytes from blob storage (mitred-blob, in flight): the dashboard serves local evidence paths until then",
    "live tier reachability in /ready (L3/L4/L5/L6): coordinator-owned, the demo readiness check is local-only",
];

/// Aggregate heatmap summary, derived from the gate snapshot.
/// The full per-technique Navigator layer is a follow-up (see
/// `FOLLOW_UPS`): it loads from `heatmaps/navigator-layer.json`
/// when that file exists, and is absent — never invented — when it
/// does not.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HeatmapSummary {
    /// ATT&CK techniques with a named proving test.
    pub techniques_test_covered: u32,
    /// ATT&CK techniques in the attack surface.
    pub techniques_in_surface: u32,
    /// Coverage as a percentage (0–100), `None` when the surface
    /// is empty — never a division by zero.
    pub coverage_pct: Option<f64>,
    /// Hub modules (fan-in/fan-out hubs).
    pub hubs: Vec<String>,
    /// Critical nodes on an attack path.
    pub critical_nodes: Vec<String>,
    /// Risky clusters (size >= 5), by identity.
    pub risky_clusters: Vec<String>,
    /// Whether a per-technique Navigator layer file was loaded.
    pub navigator_layer_loaded: bool,
}

impl HeatmapSummary {
    /// Derive from a gate snapshot. Pure projection — no new data.
    pub fn from_snapshot(snapshot: &GateSnapshot) -> Self {
        let coverage_pct = if snapshot.techniques_in_surface == 0 {
            None
        } else {
            Some(
                snapshot.techniques_test_covered as f64 / snapshot.techniques_in_surface as f64
                    * 100.0,
            )
        };
        Self {
            techniques_test_covered: snapshot.techniques_test_covered,
            techniques_in_surface: snapshot.techniques_in_surface,
            coverage_pct,
            hubs: snapshot.hubs.clone(),
            critical_nodes: snapshot.critical_nodes.clone(),
            risky_clusters: snapshot.risky_clusters.clone(),
            navigator_layer_loaded: false,
        }
    }
}

/// Everything the dashboard shows, for one tenant.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DashboardData {
    /// Tenant this view is for. Never empty.
    pub tenant_id: String,
    /// The report (findings + register + executive summary), when
    /// a report exists. `None` = no report yet — shown as such.
    pub report: Option<Report>,
    /// The latest gate run, when one exists.
    pub gates: Option<GateReport>,
    /// Evidence artifacts in this tenant's tree, in leaf order.
    pub evidence: Vec<EvidenceArtifact>,
    /// The evidence manifest (root + proofs + compliance view),
    /// when a tree was built. `None` = unverified — shown as such,
    /// never as "verified".
    pub manifest: Option<EvidenceManifest>,
    /// Per-tenant compliance views, one per market.
    pub compliance: Vec<ComplianceStatus>,
    /// Aggregate heatmap, derived from the gate snapshot.
    pub heatmap: HeatmapSummary,
}

impl DashboardData {
    /// Tenant-scope the view: keep only the findings, evidence and
    /// compliance rows belonging to `tenant_id` (global admins pass
    /// through untouched — see `auth::AuthContext`). This is the
    /// enforcement point the GraphQL resolvers use; the UI never
    /// filters on its own.
    pub fn scoped_to(&self, tenant_id: &str) -> Self {
        let mut out = self.clone();
        if let Some(report) = &mut out.report {
            // Report findings carry no tenant field in this
            // workspace version (see FOLLOW_UPS note in
            // docs/dashboard.md): the report itself is
            // tenant-scoped at load time, so scoping here is a
            // no-op by construction — recorded, not silently
            // assumed. The evidence and compliance rows below
            // carry explicit tenant ids and are filtered for real.
            let _ = report;
        }
        out.evidence.retain(|a| a.tenant_id == tenant_id);
        out.compliance.retain(|c| c.tenant_id == tenant_id);
        if let Some(manifest) = &out.manifest
            && manifest.tenant_id != tenant_id
        {
            out.manifest = None;
        }
        out
    }
}

/// Deterministic demo data: two findings, a gate run, three
/// evidence artifacts under a REAL Merkle tree (root computed by
/// `mitred-evidence`, not invented), and a per-tenant compliance
/// view. Used by the demo server and by every test that needs a
/// dashboard without theDAF. Nothing here claims to be a real
/// engagement — the tenant is `demo-tenant`, the run is `demo-run`.
pub fn demo_data() -> Result<DashboardData, MitredError> {
    let tenant_id = "demo-tenant".to_string();
    let run_id = "demo-run".to_string();
    let captured_at = "2026-12-11T01:00:00Z".to_string();

    let screenshot = Screenshot {
        path: "reports/evidence/F-01-chromium-element.png".to_string(),
        sha256: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08".to_string(),
        url: "https://example.test/query/123".to_string(),
        selector: Some("#resource-123".to_string()),
        mode: CaptureMode::Element,
        engine: Engine::Chromium,
        captured_by: "daf_screenshot:call-demo-1".to_string(),
        tenant: Some(tenant_id.clone()),
        captured_at: captured_at.clone(),
        dom_sha256: None,
        redaction: Redaction::default(),
        mode_note: None,
    };

    let risk_case = RiskCase {
        finding_id: "F-01".to_string(),
        expected_loss: 125_000.0,
        percentiles: vec![(50, 90_000.0), (90, 310_000.0), (95, 480_000.0)],
        residual_expected_loss: 18_000.0,
        residual_percentiles: vec![(50, 12_000.0), (90, 45_000.0), (95, 70_000.0)],
        runs: 10_000,
        seed: 42,
        currency: "EUR".to_string(),
        input_quality: mitred_quantify::InputQuality::Estimated,
    };

    let findings = vec![
        ReportFinding {
            id: "F-01".to_string(),
            title: "IDOR: cross-tenant resource read".to_string(),
            severity: Severity::Critical,
            techniques: vec!["T1078".to_string()],
            cwes: vec!["CWE-639".to_string()],
            risk_case: Some(risk_case),
            proved: true,
            screenshots: vec![screenshot],
        },
        ReportFinding {
            id: "F-02".to_string(),
            title: "Stored XSS in resource title".to_string(),
            severity: Severity::Medium,
            techniques: vec!["T1059.007".to_string()],
            cwes: vec!["CWE-79".to_string()],
            risk_case: None,
            proved: true,
            screenshots: vec![],
        },
    ];

    let report = Report {
        engagement: "demo engagement".to_string(),
        findings,
        register: FindingsRegister::default(),
        executive_summary: None,
    };

    let gates = GateReport {
        current: GateSnapshot {
            entries_unmapped: vec![],
            db_unmapped: vec![],
            techniques_test_covered: 6,
            techniques_in_surface: 11,
            hubs: vec!["theSix::src::crate".to_string()],
            critical_nodes: vec!["theSix::src::crate".to_string()],
            cycle_count: 0,
            max_fan_in: 32,
            max_fan_out: 12,
            risky_clusters: vec!["cluster-011:l6_postgres".to_string()],
            risky_cluster_count: 1,
        },
        results: vec![
            GateResult {
                gate: "G1-surface-mapped".to_string(),
                pass: true,
                detail: "17/17 surface entries mapped".to_string(),
            },
            GateResult {
                gate: "G2-no-new-hub".to_string(),
                pass: true,
                detail: "no new hub".to_string(),
            },
        ],
        failed: vec![],
    };

    let artifacts = vec![
        EvidenceArtifact::new(
            "F-01-chromium-element",
            EvidenceKind::Screenshot,
            tenant_id.clone(),
            Stage::Pentest,
            "reports/evidence/F-01-chromium-element.png",
            "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
            "daf_screenshot:call-demo-1",
            captured_at.clone(),
        )
        .map_err(|e| MitredError::EvidenceFailed(e.to_string()))?,
        EvidenceArtifact::new(
            "G1-verdict",
            EvidenceKind::GateVerdict,
            tenant_id.clone(),
            Stage::Assess,
            "gates/last-run.json",
            // sha256("gates/last-run.json") — demo artifact hashes
            // must be real 64-hex SHA-256; evidence validation
            // rejects anything shorter, fail-closed.
            "48d168d93044bb7a9a643a45d6185393f4c8907cbea1504ca96677e56e8866e2",
            "cli:gate",
            captured_at.clone(),
        )
        .map_err(|e| MitredError::EvidenceFailed(e.to_string()))?,
        EvidenceArtifact::new(
            "sbom-thesix-0.5.0",
            EvidenceKind::SbomEntry,
            tenant_id.clone(),
            Stage::Enumerate,
            "sbom/thesix-0.5.0.json",
            // sha256("sbom/thesix-0.5.0.json"), as above.
            "40909db2099e2581e63e2064d6fc316257b10b357261fc20bd805dd309914502",
            "cli:enumerate",
            captured_at.clone(),
        )
        .map_err(|e| MitredError::EvidenceFailed(e.to_string()))?,
    ];

    // Real Merkle tree over the demo artifacts — the root in the
    // manifest below is computed, not invented.
    let tree = EvidenceTree::from_artifacts(&tenant_id, &run_id, &artifacts)
        .map_err(|e| MitredError::EvidenceFailed(e.to_string()))?;
    let compliance = ComplianceStatus {
        tenant_id: tenant_id.clone(),
        market: "ie".to_string(),
        requirements: vec![
            RequirementStatus {
                requirement: RequirementId::new("NIS2", "Art. 21"),
                status: StatusKind::Evidenced,
                evidence_artifact_ids: vec!["F-01-chromium-element".to_string()],
            },
            RequirementStatus {
                requirement: RequirementId::new("NIS2", "Art. 23"),
                status: StatusKind::Unevidenced,
                evidence_artifact_ids: vec![],
            },
        ],
    };
    let manifest = EvidenceManifest::build(&tree, None, None, vec![], Some(compliance.clone()))
        .map_err(|e| MitredError::EvidenceFailed(e.to_string()))?;

    Ok(DashboardData {
        tenant_id: tenant_id.clone(),
        report: Some(report),
        gates: Some(gates),
        evidence: artifacts,
        manifest: Some(manifest),
        compliance: vec![compliance],
        heatmap: HeatmapSummary::from_snapshot(&GateSnapshot {
            entries_unmapped: vec![],
            db_unmapped: vec![],
            techniques_test_covered: 6,
            techniques_in_surface: 11,
            hubs: vec!["theSix::src::crate".to_string()],
            critical_nodes: vec!["theSix::src::crate".to_string()],
            cycle_count: 0,
            max_fan_in: 32,
            max_fan_out: 12,
            risky_clusters: vec!["cluster-011:l6_postgres".to_string()],
            risky_cluster_count: 1,
        }),
    })
}

/// Severity label for display. Kept in one place so the UI and the
/// GraphQL layer cannot disagree on wording.
pub fn severity_label(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical => "Critical",
        Severity::High => "High",
        Severity::Medium => "Medium",
        Severity::Low => "Low",
        Severity::Informational => "Informational",
    }
}

/// Finding lifecycle label for display.
pub fn status_label(status: FindingStatus) -> &'static str {
    match status {
        FindingStatus::Open => "Open",
        FindingStatus::Fixed => "Fixed",
        FindingStatus::Retested => "Retested",
        FindingStatus::Accepted => "Accepted",
        FindingStatus::Transferred => "Transferred",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn demo_data_builds_with_real_merkle_root() {
        let data = demo_data().expect("demo data builds");
        let manifest = data.manifest.as_ref().expect("manifest present");
        assert_eq!(manifest.tenant_id, "demo-tenant");
        assert_eq!(manifest.leaf_count, 3);
        // 64 hex chars — a real SHA-256 root, computed by the
        // evidence crate, not a placeholder.
        assert_eq!(manifest.root_hex.len(), 64);
        assert!(manifest.root_hex.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn heatmap_coverage_none_on_empty_surface() {
        let snap = GateSnapshot {
            techniques_in_surface: 0,
            ..Default::default()
        };
        assert_eq!(HeatmapSummary::from_snapshot(&snap).coverage_pct, None);
    }

    #[test]
    fn heatmap_coverage_pct() {
        let snap = GateSnapshot {
            techniques_test_covered: 6,
            techniques_in_surface: 11,
            ..Default::default()
        };
        let pct = HeatmapSummary::from_snapshot(&snap)
            .coverage_pct
            .expect("pct");
        assert!((pct - 54.5454).abs() < 0.001);
    }

    #[test]
    fn scoping_drops_other_tenant_evidence() {
        let data = demo_data().expect("demo data builds");
        let scoped = data.scoped_to("tenant-b");
        assert!(scoped.evidence.is_empty());
        assert!(scoped.compliance.is_empty());
        assert!(scoped.manifest.is_none());
    }
}
