//! Persistence proof-of-route: demonstrate the route, leave nothing.
//!
//! Leo's refinement (2026-12-19): persistence and lateral movement
//! are exactly the points to prove as a white-hat service —
//! demonstrate the routes can be exploited, disclose correctly and
//! responsibly, show protection against them. Within authorised
//! scope only, proof-not-harm: non-destructive minimal-evidence
//! proof of route, no real backdoor left behind, cleanup recorded,
//! coordinated disclosure.
//!
//! Shape: analyse an own-fixture host description for writable
//! persistence routes (cron, systemd units, shell startup, scheduled
//! tasks), prove a route exists, and emit a canary plan whose every
//! artefact has a named cleanup step. There is no API here that
//! installs anything; the canary is a marker file the fixture owner
//! places and removes, recorded both ways.

use crate::OscpError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PersistenceRoute {
    Cron,
    SystemdUnit,
    ShellStartup,
    ScheduledTask,
    ServiceBinary,
}

impl PersistenceRoute {
    #[must_use]
    pub fn attack_id(self) -> &'static str {
        match self {
            Self::Cron => "T1053.003",
            Self::SystemdUnit => "T1543.002",
            Self::ShellStartup => "T1546.004",
            Self::ScheduledTask => "T1053.005",
            Self::ServiceBinary => "T1543.003",
        }
    }

    /// D3FEND-aligned protection guidance for the report.
    #[must_use]
    pub fn defence(self) -> &'static str {
        match self {
            Self::Cron => "restrict crontab write access; monitor cron directories (D3-FIM)",
            Self::SystemdUnit => {
                "unit-file integrity monitoring; least-privilege service accounts (D3-FIM)"
            }
            Self::ShellStartup => {
                "startup-file integrity monitoring; read-only home profiles where feasible (D3-FIM)"
            }
            Self::ScheduledTask => {
                "task creation auditing; restrict task scheduler principals (D3-PSA)"
            }
            Self::ServiceBinary => "service binary path allowlisting and signature checks (D3-EAL)",
        }
    }
}

/// One enumerated persistence surface on the own fixture.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistenceSurface {
    pub route: PersistenceRoute,
    pub location: String,
    /// Writable by the principal whose compromise is being proven.
    pub writable_by_principal: bool,
    pub principal: String,
}

/// Proof-of-route record: route demonstrated on paper + canary plan,
/// nothing installed, cleanup named per artefact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistenceProof {
    pub route: PersistenceRoute,
    pub attack_id: &'static str,
    pub location: String,
    pub principal: String,
    /// Canary artefact the fixture owner places to prove the route
    /// fires, then removes. A marker, never a backdoor.
    pub canary: String,
    pub cleanup: Vec<String>,
    pub defence: &'static str,
    /// Always false: no real backdoor is left behind, by construction.
    pub backdoor_left: bool,
}

/// Prove persistence routes from enumerated surfaces. Only writable
/// surfaces prove a route; non-writable surfaces are evidence the
/// defence holds and produce no proof. Empty enumeration refused —
/// absence of looking is not absence of route.
pub fn prove_routes(surfaces: &[PersistenceSurface]) -> Result<Vec<PersistenceProof>, OscpError> {
    if surfaces.is_empty() {
        return Err(OscpError::Invalid(
            "no persistence surfaces enumerated: refusing to claim no route".into(),
        ));
    }
    Ok(surfaces
        .iter()
        .filter(|s| s.writable_by_principal)
        .map(|s| PersistenceProof {
            route: s.route,
            attack_id: s.route.attack_id(),
            location: s.location.clone(),
            principal: s.principal.clone(),
            canary: format!(
                "marker file at {} proving {} route fires for {}",
                s.location,
                s.route.attack_id(),
                s.principal
            ),
            cleanup: vec![
                format!("remove canary marker at {}", s.location),
                "verify no other artefact created; record cleanup in report".to_string(),
            ],
            defence: s.route.defence(),
            backdoor_left: false,
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn surface(writable: bool) -> PersistenceSurface {
        PersistenceSurface {
            route: PersistenceRoute::Cron,
            location: "/etc/cron.d/fixture".into(),
            writable_by_principal: writable,
            principal: "www-data".into(),
        }
    }

    #[test]
    fn writable_route_proven_with_cleanup_no_backdoor() {
        let proofs = prove_routes(&[surface(true)]).unwrap();
        assert_eq!(proofs.len(), 1);
        assert_eq!(proofs[0].attack_id, "T1053.003");
        assert!(!proofs[0].backdoor_left);
        assert!(!proofs[0].cleanup.is_empty());
        assert!(proofs[0].defence.contains("D3-"));
    }

    #[test]
    fn non_writable_surface_proves_no_route() {
        assert!(prove_routes(&[surface(false)]).unwrap().is_empty());
    }

    #[test]
    fn empty_enumeration_refused() {
        assert!(prove_routes(&[]).is_err());
    }
}
