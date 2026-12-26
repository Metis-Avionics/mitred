//! Auth — who is calling, and what tenant they may see.
//!
//! The actor is theDAF's verified `Subject` (`mitred_core::Actor`):
//! identity id, tenant id, roles, global-admin flag. Mitred does
//! NOT define a second identity system. The dashboard enforces
//! tenant scoping on every read: a caller sees only their own
//! tenant's data, unless they are a global admin.
//!
//! DEMO AUTH (headers `X-Mitred-Actor` / `X-Mitred-Tenant`) exists
//! ONLY so the dashboard can be verified standalone without
//! theDAF. It is not production auth: anyone who can reach the
//! demo server can claim any actor. Production maps BetterAuth
//! sessions to `Subject` (coordinator-owned — see the handoff spec
//! in docs/dashboard.md). The demo server binds localhost by
//! default and says so in its banner.
//!
//! Mutations additionally require an ML-DSA-65 signature. That
//! verifier does not exist yet (daf-crypto is pending), so
//! `verify_ml_dsa_signature` always refuses — a mutation is never
//! executed unsigned, and never executed on a signature this build
//! cannot verify.

use mitred_core::Actor;
use thiserror::Error;

/// Auth failure. The `reason` names the rule that refused — it is
/// safe to show to the caller (it contains no secrets).
#[derive(Debug, Error)]
pub enum AuthDenied {
    #[error("unauthenticated: {0}")]
    Unauthenticated(&'static str),
    #[error("tenant mismatch: {0}")]
    TenantMismatch(String),
    #[error("mutation refused: {0}")]
    MutationRefused(&'static str),
}

/// The verified caller for one request.
#[derive(Debug, Clone)]
pub struct AuthContext {
    pub actor: Option<Actor>,
}

impl AuthContext {
    /// Anonymous caller (no verified identity).
    pub fn anonymous() -> Self {
        Self { actor: None }
    }

    /// Build from a verified actor.
    pub fn from_actor(actor: Actor) -> Self {
        Self { actor: Some(actor) }
    }

    /// DEMO-ONLY: build an actor from the demo headers. Production
    /// must never call this — see the module docs.
    pub fn from_demo_headers(actor: Option<&str>, tenant: Option<&str>) -> Self {
        match (actor, tenant) {
            (Some(actor), Some(tenant)) if !actor.is_empty() && !tenant.is_empty() => {
                Self::from_actor(Actor::new(actor, tenant))
            }
            _ => Self::anonymous(),
        }
    }

    /// The caller's identity id, when authenticated. Audit lines
    /// record this as the actor — never the tenant id.
    pub fn actor_id(&self) -> Option<&str> {
        self.actor.as_ref().map(|a| a.identity_id.as_str())
    }

    /// The caller's tenant id, when authenticated.
    pub fn tenant_id(&self) -> Option<&str> {
        self.actor.as_ref().map(|a| a.tenant_id.as_str())
    }

    /// True when the caller is a global admin.
    pub fn is_admin(&self) -> bool {
        self.actor
            .as_ref()
            .map(|a| a.is_global_admin)
            .unwrap_or(false)
    }

    /// True when the caller may view `tenant_id`'s data: their own
    /// tenant, or any tenant when they are a global admin.
    pub fn can_view_tenant(&self, tenant_id: &str) -> bool {
        match &self.actor {
            Some(actor) => actor.is_global_admin || actor.tenant_id == tenant_id,
            None => false,
        }
    }

    /// Require authentication. Anonymous callers get nothing.
    pub fn require_authenticated(&self) -> Result<&Actor, AuthDenied> {
        self.actor.as_ref().ok_or(AuthDenied::Unauthenticated(
            "authentication required: present a verified session",
        ))
    }

    /// Require the caller may view `tenant_id`'s data.
    pub fn require_tenant(&self, tenant_id: &str) -> Result<(), AuthDenied> {
        let actor = self.require_authenticated()?;
        if actor.is_global_admin || actor.tenant_id == tenant_id {
            Ok(())
        } else {
            Err(AuthDenied::TenantMismatch(format!(
                "actor '{}' (tenant '{}') may not view tenant '{tenant_id}'",
                actor.identity_id, actor.tenant_id
            )))
        }
    }
}

/// Mutations allowed by policy. Anything not on this list is
/// refused before any other check — the allowlist is the first
/// gate, not the last.
pub const ALLOWED_MUTATIONS: &[&str] = &["disclosure.advance"];

/// Verify an ML-DSA-65 signature over a mutation payload.
///
/// STUB — always refuses. daf-crypto does not exist yet, so there
/// is no verifier to call; a mutation executed on an unverifiable
/// signature would be worse than a refused mutation. When
/// daf-crypto lands, this calls its verifier and the mutation path
/// executes on success. The refusal message says exactly that.
pub fn verify_ml_dsa_signature(_payload: &[u8], _signature: &[u8]) -> Result<(), AuthDenied> {
    Err(AuthDenied::MutationRefused(
        "ML-DSA signing unavailable: daf-crypto is pending — mutation refused, never executed unsigned",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn anonymous_sees_nothing() {
        let ctx = AuthContext::anonymous();
        assert!(!ctx.can_view_tenant("tenant-a"));
        assert!(ctx.require_tenant("tenant-a").is_err());
    }

    #[test]
    fn tenant_sees_own_only() {
        let ctx = AuthContext::from_actor(Actor::new("alice", "tenant-a"));
        assert!(ctx.can_view_tenant("tenant-a"));
        assert!(!ctx.can_view_tenant("tenant-b"));
        assert!(ctx.require_tenant("tenant-a").is_ok());
        assert!(ctx.require_tenant("tenant-b").is_err());
    }

    #[test]
    fn global_admin_sees_all() {
        let ctx = AuthContext::from_actor(Actor::new("root", "tenant-a").with_global_admin(true));
        assert!(ctx.can_view_tenant("tenant-b"));
        assert!(ctx.require_tenant("tenant-b").is_ok());
    }

    #[test]
    fn signing_stub_always_refuses() {
        assert!(verify_ml_dsa_signature(b"payload", b"sig").is_err());
    }
}
