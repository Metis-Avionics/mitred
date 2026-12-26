//! GraphQL API — the dashboard's native query layer.
//!
//! `async-graphql` (stable 7.x — NOT the 8.0.0-rc.5). Queries read
//! the dashboard data model; mutations are allowlisted and
//! ML-DSA-signed (the signing is a stub until daf-crypto lands, so
//! mutations are refused — never executed unsigned).
//!
//! Rulings, implemented and tested (see `tests/dashboard.rs`):
//! - Introspection OFF in production (on only in development mode,
//!   for the demo server's `--dev-introspection` flag).
//! - Query depth limit 10, complexity limit 100.
//! - Every resolver is tenant-scoped: the tenant comes from the
//!   verified `AuthContext`, never from a query argument. A query
//!   for another tenant's data returns an error and writes an audit
//!   line — it never returns an empty list pretending there is
//!   nothing there.

use crate::audit::AuditLog;
use crate::auth::{ALLOWED_MUTATIONS, AuthContext, verify_ml_dsa_signature};
use crate::data::{DashboardData, severity_label};
use async_graphql::{Context, EmptySubscription, Error, Object, Schema, SimpleObject};
use std::sync::Arc;

/// Query depth limit (async-graphql counts nested field levels).
pub const QUERY_DEPTH_LIMIT: usize = 10;
/// Query complexity limit (async-graphql's complexity score).
pub const QUERY_COMPLEXITY_LIMIT: usize = 100;

/// Everything a resolver needs: the data, the caller's auth, and
/// the audit log. Inserted into the request as one value so a
/// resolver cannot forget any of the three.
#[derive(Clone)]
pub struct GqlState {
    pub data: Arc<DashboardData>,
    pub auth: AuthContext,
    pub audit: Arc<AuditLog>,
}

impl GqlState {
    /// The tenant whose data this dashboard holds, after
    /// enforcing that the caller may view it. This is the
    /// enforcement point: the data's tenant is compared against
    /// the caller's tenant (or global admin) — the tenant never
    /// comes from a query argument, and a caller from another
    /// tenant gets an error, never the data.
    fn data_tenant(&self) -> Result<&str, Error> {
        let tenant = self.data.tenant_id.as_str();
        self.require_tenant(tenant)?;
        Ok(tenant)
    }

    /// Enforce tenant scoping for `tenant_id`: the caller's tenant
    /// (or a global admin). On refusal, audit-log the attempt and
    /// return the error.
    fn require_tenant(&self, tenant_id: &str) -> Result<(), Error> {
        self.auth.require_tenant(tenant_id).map_err(|e| {
            self.audit.denied(
                self.auth.actor_id().unwrap_or("anonymous"),
                self.auth.tenant_id().unwrap_or(""),
                "/graphql",
                "cross-tenant read",
                &e.to_string(),
            );
            Error::new(e.to_string())
        })
    }
}

// ---------------------------------------------------------------------
// View types — presentation projections of the workspace types. The
// data lives in mitred-report / mitred-gates / mitred-evidence /
// mitred-proof; these structs only shape it for GraphQL.
// ---------------------------------------------------------------------

#[derive(SimpleObject)]
pub struct RiskCaseGql {
    pub finding_id: String,
    pub expected_loss: f64,
    pub residual_expected_loss: f64,
    pub runs: i32,
    pub seed: i32,
    pub currency: String,
    pub input_quality: String,
}

#[derive(SimpleObject)]
pub struct ScreenshotGql {
    pub path: String,
    pub sha256: String,
    pub url: String,
    pub selector: Option<String>,
    pub mode: String,
    pub engine: String,
    pub captured_by: String,
    pub tenant: Option<String>,
}

#[derive(SimpleObject)]
pub struct FindingGql {
    pub id: String,
    pub title: String,
    pub severity: String,
    pub techniques: Vec<String>,
    pub cwes: Vec<String>,
    pub proved: bool,
    pub risk_case: Option<RiskCaseGql>,
    pub screenshots: Vec<ScreenshotGql>,
    /// Purple-team register status, when the finding is in the
    /// register. `None` = not in the register — shown as such.
    pub register_status: Option<String>,
}

#[derive(SimpleObject)]
pub struct GateResultGql {
    pub gate: String,
    pub pass: bool,
    pub detail: String,
}

#[derive(SimpleObject)]
pub struct GateReportGql {
    pub all_pass: bool,
    pub failed: Vec<String>,
    pub results: Vec<GateResultGql>,
    pub techniques_test_covered: i32,
    pub techniques_in_surface: i32,
}

#[derive(SimpleObject)]
pub struct EvidenceArtifactGql {
    pub id: String,
    pub kind: String,
    pub tenant_id: String,
    pub stage: String,
    pub path: String,
    pub sha256: String,
    pub captured_by: String,
    pub captured_at: String,
    pub finding_id: Option<String>,
    pub requirements: Vec<String>,
}

#[derive(SimpleObject)]
pub struct ManifestGql {
    pub tenant_id: String,
    pub run_id: String,
    pub root_hex: String,
    pub leaf_count: i32,
    pub signature_present: bool,
    pub anchor_present: bool,
}

#[derive(SimpleObject)]
pub struct RequirementStatusGql {
    pub requirement: String,
    pub status: String,
    pub evidence_artifact_ids: Vec<String>,
}

#[derive(SimpleObject)]
pub struct ComplianceGql {
    pub tenant_id: String,
    pub market: String,
    pub evidenced: i32,
    pub unevidenced: i32,
    pub requirements: Vec<RequirementStatusGql>,
}

#[derive(SimpleObject)]
pub struct HeatmapGql {
    pub techniques_test_covered: i32,
    pub techniques_in_surface: i32,
    pub coverage_pct: Option<f64>,
    pub hubs: Vec<String>,
    pub critical_nodes: Vec<String>,
    pub risky_clusters: Vec<String>,
}

// ---------------------------------------------------------------------
// Query
// ---------------------------------------------------------------------

pub struct Query;

#[Object]
impl Query {
    /// Findings for the caller's tenant, in severity order as
    /// stored. Never returns another tenant's findings.
    async fn findings(&self, ctx: &Context<'_>) -> Result<Vec<FindingGql>, Error> {
        let state = ctx.data::<GqlState>()?;
        // Tenant check is the point; the report is already tenant-scoped.
        let _tenant = state.data_tenant()?;
        let data = &state.data;
        let Some(report) = &data.report else {
            return Ok(vec![]);
        };
        // Tenant scoping: the report itself is loaded per-tenant
        // (see data.rs `scoped_to`); the evidence/compliance rows
        // below are filtered by explicit tenant id. A finding here
        // belongs to the dashboard's tenant by construction.
        let register = &report.register;
        Ok(report
            .findings
            .iter()
            .map(|f| {
                let register_status = register
                    .findings
                    .iter()
                    .find(|r| r.id == f.id)
                    .map(|r| format!("{:?}", r.status));
                FindingGql {
                    id: f.id.clone(),
                    title: f.title.clone(),
                    severity: severity_label(f.severity).to_string(),
                    techniques: f.techniques.clone(),
                    cwes: f.cwes.clone(),
                    proved: f.proved,
                    risk_case: f.risk_case.as_ref().map(|rc| RiskCaseGql {
                        finding_id: rc.finding_id.clone(),
                        expected_loss: rc.expected_loss,
                        residual_expected_loss: rc.residual_expected_loss,
                        runs: rc.runs as i32,
                        seed: rc.seed as i32,
                        currency: rc.currency.clone(),
                        input_quality: format!("{:?}", rc.input_quality),
                    }),
                    screenshots: f
                        .screenshots
                        .iter()
                        .map(|s| ScreenshotGql {
                            path: s.path.clone(),
                            sha256: s.sha256.clone(),
                            url: s.url.clone(),
                            selector: s.selector.clone(),
                            mode: format!("{:?}", s.mode),
                            engine: s.engine.as_str().to_string(),
                            captured_by: s.captured_by.clone(),
                            tenant: s.tenant.clone(),
                        })
                        .collect(),
                    register_status,
                }
            })
            .collect())
    }

    /// One finding by id, for the caller's tenant. A missing id
    /// returns an error — never another tenant's finding.
    async fn finding(&self, ctx: &Context<'_>, id: String) -> Result<FindingGql, Error> {
        let findings = self.findings(ctx).await?;
        findings
            .into_iter()
            .find(|f| f.id == id)
            .ok_or_else(|| Error::new(format!("finding not found: {id}")))
    }

    /// Latest gate run for the caller's tenant.
    async fn gates(&self, ctx: &Context<'_>) -> Result<Option<GateReportGql>, Error> {
        let state = ctx.data::<GqlState>()?;
        let _tenant = state.data_tenant()?;
        Ok(state.data.gates.as_ref().map(|g| GateReportGql {
            all_pass: g.all_pass(),
            failed: g.failed.clone(),
            results: g
                .results
                .iter()
                .map(|r| GateResultGql {
                    gate: r.gate.clone(),
                    pass: r.pass,
                    detail: r.detail.clone(),
                })
                .collect(),
            techniques_test_covered: g.current.techniques_test_covered as i32,
            techniques_in_surface: g.current.techniques_in_surface as i32,
        }))
    }

    /// Evidence artifacts for the caller's tenant, optionally
    /// filtered to one finding. Always tenant-filtered, even when
    /// no finding filter is given.
    async fn evidence(
        &self,
        ctx: &Context<'_>,
        finding_id: Option<String>,
    ) -> Result<Vec<EvidenceArtifactGql>, Error> {
        let state = ctx.data::<GqlState>()?;
        let tenant = state.data_tenant()?;
        Ok(state
            .data
            .evidence
            .iter()
            .filter(|a| a.tenant_id == tenant)
            .filter(|a| match &finding_id {
                Some(id) => a.finding_id.as_deref() == Some(id.as_str()),
                None => true,
            })
            .map(|a| EvidenceArtifactGql {
                id: a.id.clone(),
                kind: a.kind.as_str().to_string(),
                tenant_id: a.tenant_id.clone(),
                stage: a.stage.as_str().to_string(),
                path: a.path.clone(),
                sha256: a.sha256.clone(),
                captured_by: a.captured_by.clone(),
                captured_at: a.captured_at.clone(),
                finding_id: a.finding_id.clone(),
                requirements: a
                    .requirements
                    .iter()
                    .map(|r| format!("{}:{}", r.framework, r.control))
                    .collect(),
            })
            .collect())
    }

    /// The evidence manifest (Merkle root + proofs) for the
    /// caller's tenant. `None` = no tree built — unverified, shown
    /// as such.
    async fn manifest(&self, ctx: &Context<'_>) -> Result<Option<ManifestGql>, Error> {
        let state = ctx.data::<GqlState>()?;
        let tenant = state.data_tenant()?;
        Ok(state.data.manifest.as_ref().and_then(|m| {
            if m.tenant_id != tenant {
                return None;
            }
            Some(ManifestGql {
                tenant_id: m.tenant_id.clone(),
                run_id: m.run_id.clone(),
                root_hex: m.root_hex.clone(),
                leaf_count: m.leaf_count as i32,
                signature_present: m.signature.is_some(),
                anchor_present: m.anchor.is_some(),
            })
        }))
    }

    /// Per-tenant compliance views for the caller's tenant,
    /// optionally one market.
    async fn compliance(
        &self,
        ctx: &Context<'_>,
        market: Option<String>,
    ) -> Result<Vec<ComplianceGql>, Error> {
        let state = ctx.data::<GqlState>()?;
        let tenant = state.data_tenant()?;
        Ok(state
            .data
            .compliance
            .iter()
            .filter(|c| c.tenant_id == tenant)
            .filter(|c| match &market {
                Some(m) => &c.market == m,
                None => true,
            })
            .map(|c| ComplianceGql {
                tenant_id: c.tenant_id.clone(),
                market: c.market.clone(),
                evidenced: c.evidenced_count() as i32,
                unevidenced: c.unevidenced_count() as i32,
                requirements: c
                    .requirements
                    .iter()
                    .map(|r| RequirementStatusGql {
                        requirement: format!(
                            "{}:{}",
                            r.requirement.framework, r.requirement.control
                        ),
                        status: format!("{:?}", r.status),
                        evidence_artifact_ids: r.evidence_artifact_ids.clone(),
                    })
                    .collect(),
            })
            .collect())
    }

    /// Aggregate heatmap for the caller's tenant.
    async fn heatmap(&self, ctx: &Context<'_>) -> Result<HeatmapGql, Error> {
        let state = ctx.data::<GqlState>()?;
        let _tenant = state.data_tenant()?;
        let h = &state.data.heatmap;
        Ok(HeatmapGql {
            techniques_test_covered: h.techniques_test_covered as i32,
            techniques_in_surface: h.techniques_in_surface as i32,
            coverage_pct: h.coverage_pct,
            hubs: h.hubs.clone(),
            critical_nodes: h.critical_nodes.clone(),
            risky_clusters: h.risky_clusters.clone(),
        })
    }
}

// ---------------------------------------------------------------------
// Mutation — allowlisted, ML-DSA-signed. Signing is a stub until
// daf-crypto lands, so every mutation is REFUSED. The refusal is
// the behaviour, not a bug: see `auth::verify_ml_dsa_signature`.
// ---------------------------------------------------------------------

pub struct Mutation;

#[Object]
impl Mutation {
    /// Advance a disclosure workflow step for a finding.
    /// Allowlisted as `disclosure.advance`. Requires a signature;
    /// none is verifiable in this build, so this always returns an
    /// error and writes an audit line. It never mutates anything.
    async fn advance_disclosure(
        &self,
        ctx: &Context<'_>,
        finding_id: String,
        step: String,
        signature: Option<String>,
    ) -> Result<bool, Error> {
        let state = ctx.data::<GqlState>()?;
        let audit = state.audit.clone();
        let actor = state.auth.actor_id().unwrap_or("anonymous").to_string();
        let tenant = state.auth.tenant_id().unwrap_or("").to_string();
        let deny = |reason: String| -> Error {
            audit.denied(
                &actor,
                &tenant,
                "/graphql",
                "mutation advanceDisclosure",
                &reason,
            );
            Error::new(reason)
        };
        if !ALLOWED_MUTATIONS.contains(&"disclosure.advance") {
            return Err(deny(
                "mutation not allowlisted: disclosure.advance".to_string(),
            ));
        }
        // The finding must belong to the caller's tenant (the
        // dashboard's tenant in this build).
        let Some(report) = &state.data.report else {
            return Err(deny("no report loaded: nothing to advance".to_string()));
        };
        if !report.findings.iter().any(|f| f.id == finding_id) {
            return Err(deny(format!("finding not found: {finding_id}")));
        }
        state
            .require_tenant(state.data.tenant_id.as_str())
            .map_err(|e| deny(e.message))?;
        let Some(signature) = signature else {
            return Err(deny(
                "no signature presented: mutations require an ML-DSA-65 signature".to_string(),
            ));
        };
        let payload = format!("disclosure.advance:{finding_id}:{step}");
        verify_ml_dsa_signature(payload.as_bytes(), signature.as_bytes())
            .map_err(|e| deny(e.to_string()))?;
        // Unreachable while the signer is a stub — if the line
        // below ever runs, the stub was replaced without updating
        // this comment, and the tests must be updated with it.
        Err(deny(
            "mutation execution not implemented: disclosure saga step is coordinator-owned"
                .to_string(),
        ))
    }
}

/// Build the schema. `production = true` disables introspection;
/// development mode leaves it on for the demo server's
/// `--dev-introspection` flag only. Depth and complexity limits
/// apply in both modes.
pub fn build_schema(production: bool) -> Schema<Query, Mutation, EmptySubscription> {
    let mut builder = Schema::build(Query, Mutation, EmptySubscription)
        .limit_depth(QUERY_DEPTH_LIMIT)
        .limit_complexity(QUERY_COMPLEXITY_LIMIT);
    if production {
        builder = builder.disable_introspection();
    }
    builder.finish()
}

/// The mode a server runs in. Production is the default everywhere
/// except an explicit demo flag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DashboardMode {
    Production,
    Development,
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_graphql::Request;

    fn test_state() -> GqlState {
        GqlState {
            data: Arc::new(crate::data::demo_data().expect("demo data builds")),
            auth: AuthContext::from_actor(mitred_core::Actor::new("alice", "demo-tenant")),
            audit: Arc::new(AuditLog::new_memory()),
        }
    }

    #[tokio::test]
    async fn depth_limit_mechanism_is_enforced() {
        // The production schema's depth limit is 10, but the
        // schema is only ~3 deep, so no production query can
        // trigger it. This test proves the mechanism itself with
        // a limit of 2 (async-graphql counts every nested field
        // level, leaves included): a 3-level query is refused, a
        // 2-level query passes.
        let schema = Schema::build(Query, Mutation, EmptySubscription)
            .limit_depth(2)
            .finish();
        let three_level =
            Request::new("{ findings { screenshots { path } } }").data(test_state());
        let res = schema.execute(three_level).await;
        assert!(!res.errors.is_empty(), "depth-3 query refused at limit 2");
        // async-graphql 7.2.1's exact refusal wording.
        assert_eq!(res.errors[0].message, "Query is nested too deep.");
        let two_level = Request::new("{ findings { id } }").data(test_state());
        let res = schema.execute(two_level).await;
        assert!(
            res.errors.is_empty(),
            "depth-2 query passes: {:?}",
            res.errors
        );
    }

    #[tokio::test]
    async fn production_schema_allows_normal_queries() {
        let schema = build_schema(true);
        let req = Request::new("{ findings { id } }").data(test_state());
        let res = schema.execute(req).await;
        assert!(res.errors.is_empty(), "{:?}", res.errors);
    }
}
