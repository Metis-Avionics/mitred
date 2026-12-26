//! Live submission executor (Leo, 2026-12-19): the layer that actually
//! executes a rendered [`PlatformPayload`] — HackerOne researcher-API
//! client, vault seam, approval binding/single-use enforcement,
//! idempotency/duplicate guard, browser-attach fallback state machine,
//! and submission-id capture into the [`Ledger`].
//!
//! Fail-closed closures, stated plainly:
//! - **No live transport ships here.** [`HttpTransport`] is a seam; the
//!   only implementation in this crate is [`MockTransport`]. A real
//!   HTTPS transport is injected by the host, so nothing in this crate
//!   can contact HackerOne — the live API shape below is per public
//!   docs (checked 2026-12-19, see `submission.rs`) and is UNPROVEN
//!   until Leo supplies a token/sandbox run.
//! - **No credential is stored, logged, or serialised here.** The vault
//!   seam hands a [`Secret`] over at call time, per request; it is
//!   redacted in `Debug`, has no `Display`/`Serialize`, is scrubbed out
//!   of any error text the server echoes back, and is overwritten on drop (safe-code best effort; crate forbids unsafe).
//! - **Validation is re-enforced at the executor** (Leo, 2026-12-25):
//!   create requires the candidate + [`FindingPolicy`] pair, runs
//!   [`promote_validated`] before any lookup, and re-checks
//!   [`authorize_submission_validated`] immediately before create —
//!   after scope/weakness lookup, before the grant is burned. A
//!   forged/tampered policy record, unproven minimum privilege, a
//!   performance claim without measured server completion, a settled
//!   security false positive, or an expired policy refuses by name;
//!   the approval grant waives none of it. Validation refusal burns
//!   no grant and writes no ledger intent, so a corrected policy can
//!   retry under the same grant.
//! - **Approval is re-enforced at the executor** (defence in depth
//!   behind the mitred-agent gateway): the grant must bind to the exact
//!   payload digest, be unexpired, verify under the host's
//!   [`ApprovalVerifier`] (ML-DSA adapter lives host-side with the
//!   approver keys), and be single-use — burned immediately before the
//!   create call, so a failed create cannot be replayed under the same
//!   grant. The spent-token set must be persisted by the host across
//!   restarts ([`SubmissionExecutor::spent_token_ids`] /
//!   [`SubmissionExecutor::restore_spent`]); an executor that forgets
//!   spent grants across a restart would reopen replay, so persistence
//!   is part of the host contract, not optional.
//! - **Idempotency is intent-first.** The ledger entry is written
//!   *before* the create call. A definitive not-created answer
//!   (401/403/404/422/429/budget) rolls the intent back so a corrected
//!   retry is possible under a fresh grant. An ambiguous outcome
//!   (transport failure, 5xx, malformed success body) keeps the intent:
//!   the report may exist server-side, so the fingerprint stays blocked
//!   and a human reconciles — never an automatic resubmit. Create is
//!   never auto-retried; only idempotent GET lookups retry on 429.
//! - **Attach fallback** encodes the 2026-12-19 lesson (submissions
//!   4329581/4329599, evidence zips attached by Leo himself after the
//!   dropzone refused automation): dropzone attempt → comment attach →
//!   manual-attach escalation to the human. The submission id is in the
//!   ledger before any attach attempt, so attach failure can never lose
//!   the report. Driving the browser itself is the host's lane; this
//!   crate owns the state machine the driver reports outcomes into.

use std::collections::{BTreeSet, VecDeque};
use std::fmt;
use std::sync::Mutex;

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::pipeline_rules::CandidateRecord;
use crate::submission::{
    Attachment, Ledger, LedgerEntry, Outcome, Platform, PlatformPayload, Route, SubmissionDetails,
};
use crate::validation::{
    FindingPolicy, PolicyTrustStore, ValidationRefusal, authorize_submission_validated,
    promote_validated,
};

// ── Transport seam ───────────────────────────────────────────────────

/// One HTTP request. Header values for credential-bearing names are
/// redacted in `Debug` — a request must be safe to log.
#[derive(Clone, PartialEq, Eq)]
pub struct HttpRequest {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

fn is_sensitive_header(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "authorization" | "cookie" | "x-api-key" | "x-auth-token" | "proxy-authorization"
    )
}

impl fmt::Debug for HttpRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let headers: Vec<(&str, &str)> = self
            .headers
            .iter()
            .map(|(k, v)| {
                (
                    k.as_str(),
                    if is_sensitive_header(k) {
                        "[REDACTED]"
                    } else {
                        v.as_str()
                    },
                )
            })
            .collect();
        f.debug_struct("HttpRequest")
            .field("method", &self.method)
            .field("url", &self.url)
            .field("headers", &headers)
            .field("body_len", &self.body.len())
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Transport failure as reported by the host transport. The executor
/// scrubs any secret material out of this text before surfacing it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransportError(pub String);

/// The network seam. The host injects a real HTTPS transport; this
/// crate ships only [`MockTransport`], so no code path here can make a
/// live call.
pub trait HttpTransport {
    fn send(&self, request: &HttpRequest) -> Result<HttpResponse, TransportError>;
}

/// Test double: queued responses in, recorded requests out. Recorded
/// requests keep headers for assertions but redact them in `Debug`
/// exactly like [`HttpRequest`].
#[derive(Default)]
pub struct MockTransport {
    responses: Mutex<VecDeque<Result<HttpResponse, TransportError>>>,
    requests: Mutex<Vec<HttpRequest>>,
}

impl MockTransport {
    #[must_use]
    pub fn new(responses: Vec<Result<HttpResponse, TransportError>>) -> Self {
        Self {
            responses: Mutex::new(responses.into()),
            requests: Mutex::new(Vec::new()),
        }
    }

    #[must_use]
    pub fn requests(&self) -> Vec<HttpRequest> {
        self.requests.lock().expect("mock lock").clone()
    }
}

impl HttpTransport for MockTransport {
    fn send(&self, request: &HttpRequest) -> Result<HttpResponse, TransportError> {
        self.requests
            .lock()
            .expect("mock lock")
            .push(request.clone());
        self.responses
            .lock()
            .expect("mock lock")
            .pop_front()
            .unwrap_or_else(|| Err(TransportError("mock transport: no queued response".into())))
    }
}

// ── Vault seam ───────────────────────────────────────────────────────

/// A secret value in transit from vault to request. Redacted in
/// `Debug`, no `Display`, no `Serialize`, overwritten on drop. The only
/// way out is `expose`, crate-private: host code can put a secret in,
/// never read one back out through this type.
pub struct Secret(Vec<u8>);

impl Secret {
    #[must_use]
    pub fn new(value: String) -> Self {
        Self(value.into_bytes())
    }

    pub(crate) fn expose(&self) -> &str {
        // Vault values are UTF-8 by construction (`Secret::new` takes a
        // String); lossy conversion is unreachable in practice and
        // fail-closed (a mangled token simply fails auth).
        std::str::from_utf8(&self.0).unwrap_or("")
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret([REDACTED])")
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        // Crate forbids unsafe, so no volatile wipe: overwrite plus
        // black_box/fence is the safe-code best effort, recorded as
        // such rather than claimed as guaranteed zeroisation.
        self.0.fill(0);
        std::hint::black_box(&mut self.0);
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultError {
    /// Slot name only — never a value, never a vault-internal detail
    /// that could carry one.
    pub slot: String,
}

/// The credential seam. Implementations (secure vault, OS keychain,
/// host secret store) hand the secret over at call time; the executor
/// asks per request and keeps nothing between calls.
pub trait Vault {
    fn secret(&self, slot: &str) -> Result<Secret, VaultError>;
}

/// In-memory vault for tests and host-side injection of an
/// already-unlocked secret. Not a storage recommendation: a real
/// deployment backs [`Vault`] with the secure vault.
pub struct InMemoryVault {
    slot: String,
    value: Secret,
}

impl InMemoryVault {
    #[must_use]
    pub fn new(slot: &str, value: String) -> Self {
        Self {
            slot: slot.to_string(),
            value: Secret::new(value),
        }
    }
}

impl fmt::Debug for InMemoryVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InMemoryVault")
            .field("slot", &self.slot)
            .field("value", &"[REDACTED]")
            .finish()
    }
}

impl Vault for InMemoryVault {
    fn secret(&self, slot: &str) -> Result<Secret, VaultError> {
        if slot == self.slot {
            Ok(Secret::new(self.value.expose().to_string()))
        } else {
            Err(VaultError {
                slot: slot.to_string(),
            })
        }
    }
}

/// Waiting seam for 429 backoff on idempotent lookups. Injected so
/// tests record waits instead of sleeping; the executor never sleeps
/// on its own authority.
pub trait Sleeper {
    fn sleep_secs(&self, secs: u64);
}

/// Sleeper that records requested waits (tests / dry runs).
#[derive(Debug, Default)]
pub struct RecordingSleeper {
    pub waits: Mutex<Vec<u64>>,
}

impl Sleeper for RecordingSleeper {
    fn sleep_secs(&self, secs: u64) {
        self.waits.lock().expect("sleeper lock").push(secs);
    }
}

// ── Errors ───────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalRefusal {
    EmptyTokenId,
    Expired { expires_at: u64, now_unix: u64 },
    BindingMismatch,
    BadSignature,
    Replayed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecError {
    /// Vault could not produce the slot (name only).
    Vault {
        slot: String,
    },
    /// Secret was not in the expected `identifier:token` shape.
    BadSecretFormat,
    /// Transport failed; text scrubbed of secret material. Ambiguous
    /// for create: the request may have landed.
    Transport(String),
    /// Server said 429. `retry_after_secs` from `Retry-After` when the
    /// server sent a sane one.
    RateLimited {
        retry_after_secs: Option<u64>,
    },
    /// Local write budget (published 25 writes / 20s) exhausted before
    /// any request was sent.
    WriteBudgetExhausted {
        retry_after_secs: u64,
    },
    AuthRefused {
        status: u16,
    },
    NotFound {
        what: String,
    },
    /// 4xx validation refusal; detail is a scrubbed body excerpt.
    Validation {
        status: u16,
        detail: String,
    },
    /// 5xx: infrastructure, ambiguous for create.
    Server {
        status: u16,
    },
    /// Response did not parse into the documented shape. Ambiguous
    /// for create (a 2xx we cannot read may still have created).
    Malformed(String),
    ScopeNotFound {
        asset: String,
    },
    ScopeAmbiguous {
        asset: String,
        matches: usize,
    },
    WeaknessNotFound {
        cwe: String,
    },
    WeaknessAmbiguous {
        cwe: String,
        matches: usize,
    },
    Approval(ApprovalRefusal),
    /// FindingPolicy validation refused (promote_validated /
    /// authorize_submission_validated). Named refusals, all at once;
    /// no grant burned, no ledger intent written, nothing created.
    ValidationRefused(Vec<ValidationRefusal>),
    /// Fingerprint already in the ledger: duplicate guard, checked
    /// before the approval grant is burned.
    Duplicate {
        fingerprint: String,
    },
    /// This executor executes HackerOne API routes only; browser /
    /// email lanes belong to the host driver.
    RouteNotExecutable {
        platform: Platform,
        route: Route,
    },
}

impl ExecError {
    /// True when the report definitively does not exist server-side,
    /// so the ledger intent may roll back and a corrected retry (fresh
    /// grant) is safe. False means ambiguous: keep the intent, block
    /// the fingerprint, human reconciles.
    #[must_use]
    pub fn definitively_not_created(&self) -> bool {
        matches!(
            self,
            Self::Vault { .. }
                | Self::BadSecretFormat
                | Self::RateLimited { .. }
                | Self::WriteBudgetExhausted { .. }
                | Self::AuthRefused { .. }
                | Self::NotFound { .. }
                | Self::Validation { .. }
                | Self::ScopeNotFound { .. }
                | Self::ScopeAmbiguous { .. }
                | Self::WeaknessNotFound { .. }
                | Self::WeaknessAmbiguous { .. }
                | Self::Approval(_)
                | Self::ValidationRefused(_)
                | Self::Duplicate { .. }
                | Self::RouteNotExecutable { .. }
        )
    }
}

impl fmt::Display for ExecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Vault { slot } => write!(f, "vault slot {slot:?} unavailable"),
            Self::BadSecretFormat => write!(f, "vault secret not in identifier:token shape"),
            Self::Transport(m) => write!(f, "transport failure: {m}"),
            Self::RateLimited { retry_after_secs } => {
                write!(f, "rate limited (retry_after={retry_after_secs:?})")
            }
            Self::WriteBudgetExhausted { retry_after_secs } => {
                write!(
                    f,
                    "local write budget exhausted, retry in {retry_after_secs}s"
                )
            }
            Self::AuthRefused { status } => write!(f, "auth refused ({status})"),
            Self::NotFound { what } => write!(f, "not found: {what}"),
            Self::Validation { status, detail } => {
                write!(f, "validation refused ({status}): {detail}")
            }
            Self::Server { status } => write!(f, "server error ({status})"),
            Self::Malformed(m) => write!(f, "malformed response: {m}"),
            Self::ScopeNotFound { asset } => {
                write!(f, "no eligible structured scope for asset {asset:?}")
            }
            Self::ScopeAmbiguous { asset, matches } => {
                write!(
                    f,
                    "{matches} eligible scopes match asset {asset:?}; refusing to guess"
                )
            }
            Self::WeaknessNotFound { cwe } => write!(f, "no weakness maps to {cwe}"),
            Self::WeaknessAmbiguous { cwe, matches } => {
                write!(f, "{matches} weaknesses map to {cwe}; refusing to guess")
            }
            Self::Approval(r) => write!(f, "approval refused: {r:?}"),
            Self::ValidationRefused(rs) => write!(f, "validation refused: {rs:?}"),
            Self::Duplicate { fingerprint } => {
                write!(f, "duplicate fingerprint {fingerprint} already in ledger")
            }
            Self::RouteNotExecutable { platform, route } => {
                write!(f, "route {route:?} for {platform:?} is not executable here")
            }
        }
    }
}

impl std::error::Error for ExecError {}

/// Remove every occurrence of each secret fragment from `text`.
/// Applied to anything server- or transport-supplied before it can
/// reach an error, a log, or the ledger.
fn scrub(text: &str, fragments: &[&str]) -> String {
    let mut out = text.to_string();
    for frag in fragments {
        if !frag.is_empty() {
            out = out.replace(frag, "[REDACTED]");
        }
    }
    out
}

fn excerpt(body: &[u8], fragments: &[&str]) -> String {
    let text = String::from_utf8_lossy(&body[..body.len().min(512)]);
    scrub(&text, fragments)
}

// ── Approval grant ───────────────────────────────────────────────────

/// A human approval grant as the executor sees it. The signature is
/// verified through the host's [`ApprovalVerifier`]; binding, expiry
/// and single-use are enforced here regardless of what the gateway
/// already checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalGrant {
    pub token_id: String,
    pub approver_id: String,
    /// Must equal [`binding_digest`] for the exact payload executed.
    pub binding_digest: String,
    pub expires_at: u64,
    pub signature: Vec<u8>,
}

impl ApprovalGrant {
    /// Canonical bytes the approver signs (host verifier checks the
    /// signature over exactly these).
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = b"mitred-executor/approval/v1".to_vec();
        for field in [
            self.token_id.as_bytes(),
            self.approver_id.as_bytes(),
            self.binding_digest.as_bytes(),
            &self.expires_at.to_be_bytes(),
        ] {
            out.extend_from_slice(&(field.len() as u64).to_be_bytes());
            out.extend_from_slice(field);
        }
        out
    }
}

/// Signature verification seam. Production: ML-DSA adapter over the
/// approver keyring (mitred-agent gateway side). Tests: closure.
pub trait ApprovalVerifier {
    fn verify(&self, grant: &ApprovalGrant) -> bool;
}

impl<F: Fn(&ApprovalGrant) -> bool> ApprovalVerifier for F {
    fn verify(&self, grant: &ApprovalGrant) -> bool {
        self(grant)
    }
}

/// Digest binding a grant to one exact submission: platform, program,
/// fingerprint, route, body, and attachment hashes. Retargeting a
/// grant to a different report, programme, or evidence set changes
/// the digest and is refused.
#[must_use]
pub fn binding_digest(payload: &PlatformPayload, details: &SubmissionDetails) -> String {
    let mut h = Sha256::new();
    h.update(b"mitred-executor/binding/v1");
    // Asset, endpoint, CWE set and impact are bound too: the executor
    // resolves scope/weakness and sends impact from `details`, so an
    // approval that did not cover them could be retargeted after
    // signing (lane A, 2026-12-25). Every field is length-prefixed,
    // attachments included, so field boundaries cannot be shifted.
    let mut fields = vec![
        format!("{:?}", payload.platform),
        details.program.clone(),
        details.asset.clone(),
        details.endpoint.clone(),
        details.impact.clone(),
        payload.fingerprint.clone(),
        format!("{:?}", payload.route),
        crate::sha256_hex(payload.body_markdown.as_bytes()),
        details.cwe_ids.len().to_string(),
    ];
    fields.extend(details.cwe_ids.iter().cloned());
    fields.push(details.attachments.len().to_string());
    for a in &details.attachments {
        fields.push(a.filename.clone());
        fields.push(a.sha256.clone());
    }
    for field in fields {
        h.update((field.len() as u64).to_be_bytes());
        h.update(field.as_bytes());
    }
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

// ── Attach fallback state machine ────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttachVia {
    Dropzone,
    Comment,
    Manual,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttachAction {
    /// Try the form dropzone (the lane that refused automation on
    /// 2026-12-19 — attempted, never assumed).
    Dropzone {
        filename: String,
        sha256: String,
        attempt: u32,
    },
    /// Attach via a report comment instead.
    CommentAttach { filename: String, sha256: String },
    /// Escalate to the human to attach by hand (what Leo did for
    /// 4329581/4329599). `record(true)` = human attached it.
    ManualAttach { filename: String, sha256: String },
    /// Every file attached.
    Done,
    /// Human escalation also failed/declined: files still missing,
    /// named, never silently dropped.
    Escalated { pending: Vec<String> },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AttachStage {
    Dropzone,
    Comment,
    Manual,
    Attached(AttachVia),
    Escalated,
}

#[derive(Debug, Clone)]
struct AttachFile {
    filename: String,
    sha256: String,
    stage: AttachStage,
    dropzone_attempts: u32,
}

/// Per-file attach fallback: dropzone (bounded retries) → comment
/// attach → manual escalation. The host browser driver performs each
/// [`AttachAction`] and reports the outcome via
/// [`AttachMachine::record`]; this machine owns the sequencing so no
/// driver can skip the escalation or loop forever.
#[derive(Debug, Clone)]
pub struct AttachMachine {
    files: Vec<AttachFile>,
    max_dropzone_attempts: u32,
}

impl AttachMachine {
    #[must_use]
    pub fn new(attachments: &[Attachment]) -> Self {
        Self::with_dropzone_attempts(attachments, 2)
    }

    #[must_use]
    pub fn with_dropzone_attempts(attachments: &[Attachment], max_dropzone_attempts: u32) -> Self {
        Self {
            files: attachments
                .iter()
                .map(|a| AttachFile {
                    filename: a.filename.clone(),
                    sha256: a.sha256.clone(),
                    stage: AttachStage::Dropzone,
                    dropzone_attempts: 0,
                })
                .collect(),
            max_dropzone_attempts: max_dropzone_attempts.max(1),
        }
    }

    /// Next action for the driver, in file order.
    #[must_use]
    pub fn next_action(&self) -> AttachAction {
        for file in &self.files {
            match file.stage {
                AttachStage::Dropzone => {
                    return AttachAction::Dropzone {
                        filename: file.filename.clone(),
                        sha256: file.sha256.clone(),
                        attempt: file.dropzone_attempts + 1,
                    };
                }
                AttachStage::Comment => {
                    return AttachAction::CommentAttach {
                        filename: file.filename.clone(),
                        sha256: file.sha256.clone(),
                    };
                }
                AttachStage::Manual => {
                    return AttachAction::ManualAttach {
                        filename: file.filename.clone(),
                        sha256: file.sha256.clone(),
                    };
                }
                AttachStage::Attached(_) | AttachStage::Escalated => {}
            }
        }
        let pending = self.pending();
        if pending.is_empty() {
            AttachAction::Done
        } else {
            AttachAction::Escalated { pending }
        }
    }

    /// Record the outcome of the action [`Self::next_action`] issued.
    /// Returns false (no state change) when there is no outstanding
    /// action to record against.
    pub fn record(&mut self, success: bool) -> bool {
        let Some(file) = self.files.iter_mut().find(|f| {
            matches!(
                f.stage,
                AttachStage::Dropzone | AttachStage::Comment | AttachStage::Manual
            )
        }) else {
            return false;
        };
        match file.stage {
            AttachStage::Dropzone => {
                file.dropzone_attempts += 1;
                if success {
                    file.stage = AttachStage::Attached(AttachVia::Dropzone);
                } else if file.dropzone_attempts >= self.max_dropzone_attempts {
                    file.stage = AttachStage::Comment;
                }
            }
            AttachStage::Comment => {
                file.stage = if success {
                    AttachStage::Attached(AttachVia::Comment)
                } else {
                    AttachStage::Manual
                };
            }
            AttachStage::Manual => {
                file.stage = if success {
                    AttachStage::Attached(AttachVia::Manual)
                } else {
                    AttachStage::Escalated
                };
            }
            AttachStage::Attached(_) | AttachStage::Escalated => return false,
        }
        true
    }

    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.files
            .iter()
            .all(|f| matches!(f.stage, AttachStage::Attached(_)))
    }

    /// Files not attached (still in flight or escalated), by name.
    #[must_use]
    pub fn pending(&self) -> Vec<String> {
        self.files
            .iter()
            .filter(|f| !matches!(f.stage, AttachStage::Attached(_)))
            .map(|f| f.filename.clone())
            .collect()
    }

    /// How each attached file got attached: `(filename, via)`.
    #[must_use]
    pub fn attached_via(&self) -> Vec<(String, AttachVia)> {
        self.files
            .iter()
            .filter_map(|f| match f.stage {
                AttachStage::Attached(via) => Some((f.filename.clone(), via)),
                _ => None,
            })
            .collect()
    }
}

// ── HackerOne researcher-API client ──────────────────────────────────

/// Published HackerOne write limit: 25 writes per 20 seconds (public
/// docs, 2026-12-19). Enforced locally before any request is sent.
pub const WRITE_LIMIT: usize = 25;
pub const WRITE_WINDOW_SECS: u64 = 20;
/// Bounded 429 retries for idempotent GET lookups only.
pub const MAX_LOOKUP_RETRIES: u32 = 2;
/// Never sleep longer than this on a server's say-so; longer waits
/// surface as [`ExecError::RateLimited`] for the caller to schedule.
pub const MAX_RETRY_SLEEP_SECS: u64 = 60;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StructuredScope {
    pub id: String,
    pub asset_identifier: String,
    pub asset_type: String,
    pub eligible_for_submission: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Weakness {
    pub id: String,
    pub name: String,
    /// External id, e.g. `CWE-345`, when the API provides one.
    pub external_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreatedReport {
    pub id: String,
    pub state: Option<String>,
}

fn base64_encode(input: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        out.push(ALPHABET[(b[0] >> 2) as usize] as char);
        out.push(ALPHABET[(((b[0] & 0x03) << 4) | (b[1] >> 4)) as usize] as char);
        out.push(if chunk.len() > 1 {
            ALPHABET[(((b[1] & 0x0f) << 2) | (b[2] >> 6)) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[(b[2] & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

/// HackerOne researcher-API client over injected transport/vault/
/// sleeper seams. Holds no credential between calls: the vault is
/// asked per request and the [`Secret`] dies with the call.
///
/// Endpoint shapes are per HackerOne's public Hacker API docs
/// (2026-12-19) and UNPROVEN against the live API until a token/
/// sandbox run: `GET /hackers/programs/{handle}/structured_scopes`,
/// `GET /hackers/weaknesses`, `POST /hackers/reports`, HTTP Basic auth
/// with `identifier:token` from the vault slot.
pub struct HackerOneClient<T: HttpTransport, V: Vault, S: Sleeper> {
    transport: T,
    vault: V,
    sleeper: S,
    base_url: String,
    vault_slot: String,
    write_attempts: Vec<u64>,
}

impl<T: HttpTransport, V: Vault, S: Sleeper> HackerOneClient<T, V, S> {
    #[must_use]
    pub fn new(transport: T, vault: V, sleeper: S, vault_slot: &str) -> Self {
        Self {
            transport,
            vault,
            sleeper,
            base_url: "https://api.hackerone.com/v1".to_string(),
            vault_slot: vault_slot.to_string(),
            write_attempts: Vec::new(),
        }
    }

    /// Point at a sandbox/mock base URL. Trailing slash trimmed.
    #[must_use]
    pub fn with_base_url(mut self, base_url: &str) -> Self {
        self.base_url = base_url.trim_end_matches('/').to_string();
        self
    }

    pub fn transport(&self) -> &T {
        &self.transport
    }

    pub fn sleeper(&self) -> &S {
        &self.sleeper
    }

    fn check_write_budget(&mut self, now_unix: u64) -> Result<(), ExecError> {
        self.write_attempts
            .retain(|t| now_unix.saturating_sub(*t) < WRITE_WINDOW_SECS);
        if self.write_attempts.len() >= WRITE_LIMIT {
            let oldest = *self.write_attempts.iter().min().expect("non-empty");
            return Err(ExecError::WriteBudgetExhausted {
                retry_after_secs: (oldest + WRITE_WINDOW_SECS).saturating_sub(now_unix).max(1),
            });
        }
        self.write_attempts.push(now_unix);
        Ok(())
    }

    /// One authenticated request. `write` requests count against the
    /// local write budget and are never auto-retried; reads retry a
    /// bounded number of times on 429, waiting via the sleeper seam.
    fn request(
        &mut self,
        method: &str,
        path: &str,
        body: Option<&Value>,
        write: bool,
        now_unix: u64,
    ) -> Result<Value, ExecError> {
        // Credentials ride this request: https only, or http to a
        // loopback mock. A downgraded/retargeted base URL must not
        // receive the vault token (lane A, 2026-12-25).
        let base_ok = self.base_url.starts_with("https://")
            || self.base_url.starts_with("http://127.")
            || self.base_url.starts_with("http://[::1]");
        if !base_ok {
            return Err(ExecError::Malformed(format!(
                "base_url {:?} is not https or loopback http; refusing to send credentials",
                self.base_url
            )));
        }
        if write {
            self.check_write_budget(now_unix)?;
        }
        let mut retries = 0;
        loop {
            // Token injected at call time, per attempt, never stored.
            let secret = self
                .vault
                .secret(&self.vault_slot)
                .map_err(|e| ExecError::Vault { slot: e.slot })?;
            let raw = secret.expose();
            let Some((identifier, token)) = raw.split_once(':') else {
                return Err(ExecError::BadSecretFormat);
            };
            if identifier.is_empty() || token.is_empty() {
                return Err(ExecError::BadSecretFormat);
            }
            let auth = format!("Basic {}", base64_encode(raw.as_bytes()));
            // Fragments that must never surface in errors/logs.
            let fragments: Vec<&str> = vec![raw, identifier, token, auth.as_str()];
            let mut headers = vec![
                ("Authorization".to_string(), auth.clone()),
                ("Accept".to_string(), "application/json".to_string()),
            ];
            let body_bytes = match body {
                Some(v) => {
                    headers.push(("Content-Type".to_string(), "application/json".to_string()));
                    serde_json::to_vec(v).expect("json value serialises")
                }
                None => Vec::new(),
            };
            let request = HttpRequest {
                method: method.to_string(),
                url: format!("{}{path}", self.base_url),
                headers,
                body: body_bytes,
            };
            let response = match self.transport.send(&request) {
                Ok(r) => r,
                Err(e) => return Err(ExecError::Transport(scrub(&e.0, &fragments))),
            };
            match response.status {
                200..=299 => {
                    if response.body.is_empty() {
                        return Ok(Value::Null);
                    }
                    return serde_json::from_slice(&response.body).map_err(|e| {
                        ExecError::Malformed(scrub(
                            &format!("{e}; body excerpt: {}", excerpt(&response.body, &fragments)),
                            &fragments,
                        ))
                    });
                }
                429 => {
                    let retry_after = response
                        .header("Retry-After")
                        .and_then(|v| v.trim().parse::<u64>().ok());
                    if !write
                        && retries < MAX_LOOKUP_RETRIES
                        && retry_after.is_some_and(|s| s <= MAX_RETRY_SLEEP_SECS)
                    {
                        retries += 1;
                        self.sleeper.sleep_secs(retry_after.expect("checked"));
                        continue;
                    }
                    return Err(ExecError::RateLimited {
                        retry_after_secs: retry_after,
                    });
                }
                401 | 403 => {
                    return Err(ExecError::AuthRefused {
                        status: response.status,
                    });
                }
                404 => {
                    return Err(ExecError::NotFound {
                        what: format!("{method} {path}"),
                    });
                }
                400..=499 => {
                    return Err(ExecError::Validation {
                        status: response.status,
                        detail: excerpt(&response.body, &fragments),
                    });
                }
                500..=599 => {
                    return Err(ExecError::Server {
                        status: response.status,
                    });
                }
                other => {
                    return Err(ExecError::Malformed(format!(
                        "unexpected HTTP status {other}"
                    )));
                }
            }
        }
    }

    /// Structured scopes for a programme (shape per public docs).
    pub fn list_scopes(
        &mut self,
        program_handle: &str,
        now_unix: u64,
    ) -> Result<Vec<StructuredScope>, ExecError> {
        // Programme handle is interpolated into the path: a handle with
        // `/`, `?` or `..` could retarget the lookup at another
        // programme (tenant cross-talk). Exact handle charset only.
        if program_handle.is_empty()
            || !program_handle
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
            || program_handle.contains("..")
        {
            return Err(ExecError::Malformed(format!(
                "program handle {program_handle:?} is not a plain handle; refusing path interpolation"
            )));
        }
        let value = self.request(
            "GET",
            &format!("/hackers/programs/{program_handle}/structured_scopes"),
            None,
            false,
            now_unix,
        )?;
        let data = value
            .get("data")
            .and_then(Value::as_array)
            .ok_or_else(|| ExecError::Malformed("structured_scopes: no data array".into()))?;
        let mut scopes = Vec::new();
        for item in data {
            let id = item
                .get("id")
                .and_then(Value::as_str)
                .ok_or_else(|| ExecError::Malformed("structured scope without id".into()))?;
            let attrs = item.get("attributes").cloned().unwrap_or(Value::Null);
            scopes.push(StructuredScope {
                id: id.to_string(),
                asset_identifier: attrs
                    .get("asset_identifier")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string(),
                asset_type: attrs
                    .get("asset_type")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string(),
                eligible_for_submission: attrs
                    .get("eligible_for_submission")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            });
        }
        Ok(scopes)
    }

    /// Weakness catalogue (shape per public docs).
    pub fn list_weaknesses(&mut self, now_unix: u64) -> Result<Vec<Weakness>, ExecError> {
        let value = self.request("GET", "/hackers/weaknesses", None, false, now_unix)?;
        let data = value
            .get("data")
            .and_then(Value::as_array)
            .ok_or_else(|| ExecError::Malformed("weaknesses: no data array".into()))?;
        let mut weaknesses = Vec::new();
        for item in data {
            let id = item
                .get("id")
                .and_then(Value::as_str)
                .ok_or_else(|| ExecError::Malformed("weakness without id".into()))?;
            let attrs = item.get("attributes").cloned().unwrap_or(Value::Null);
            weaknesses.push(Weakness {
                id: id.to_string(),
                name: attrs
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string(),
                external_id: attrs
                    .get("external_id")
                    .and_then(Value::as_str)
                    .map(str::to_string),
            });
        }
        Ok(weaknesses)
    }

    /// Create a report. Never auto-retried: a second POST could
    /// duplicate the submission. Attachment support on this endpoint
    /// is doubtful (see `submission.rs`), so evidence rides the
    /// browser-attach fallback after creation.
    pub fn create_report(
        &mut self,
        payload: &PlatformPayload,
        details: &SubmissionDetails,
        scope_id: &str,
        weakness_id: &str,
        now_unix: u64,
    ) -> Result<CreatedReport, ExecError> {
        let field = |name: &str| {
            payload
                .fields
                .iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.clone())
                .unwrap_or_default()
        };
        let body = json!({
            "data": {
                "type": "report",
                "attributes": {
                    "team_handle": details.program,
                    "title": field("title"),
                    "vulnerability_information": payload.body_markdown,
                    "impact": details.impact,
                    "severity_rating": field("severity_rating"),
                },
                "relationships": {
                    "structured_scope": {
                        "data": { "type": "structured-scope", "id": scope_id }
                    },
                    "weakness": {
                        "data": { "type": "weakness", "id": weakness_id }
                    }
                }
            }
        });
        let value = self.request("POST", "/hackers/reports", Some(&body), true, now_unix)?;
        let data = value
            .get("data")
            .ok_or_else(|| ExecError::Malformed("create report: no data object".into()))?;
        let id = data
            .get("id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ExecError::Malformed("create report: no id in response".into()))?;
        Ok(CreatedReport {
            id: id.to_string(),
            state: data
                .get("attributes")
                .and_then(|a| a.get("state"))
                .and_then(Value::as_str)
                .map(str::to_string),
        })
    }
}

/// Resolve the structured scope for an asset: exact identifier match,
/// eligible only. Zero matches and multiple matches both refuse —
/// submitting against a guessed scope is a scope violation risk.
pub fn resolve_scope<'a>(
    scopes: &'a [StructuredScope],
    asset: &str,
) -> Result<&'a StructuredScope, ExecError> {
    let matches: Vec<&StructuredScope> = scopes
        .iter()
        .filter(|s| s.eligible_for_submission && s.asset_identifier == asset)
        .collect();
    match matches.len() {
        1 => Ok(matches[0]),
        0 => Err(ExecError::ScopeNotFound {
            asset: asset.to_string(),
        }),
        n => Err(ExecError::ScopeAmbiguous {
            asset: asset.to_string(),
            matches: n,
        }),
    }
}

/// Resolve a weakness by CWE external id (exact, case-insensitive).
pub fn resolve_weakness<'a>(
    weaknesses: &'a [Weakness],
    cwe: &str,
) -> Result<&'a Weakness, ExecError> {
    if cwe.trim().is_empty() {
        return Err(ExecError::WeaknessNotFound {
            cwe: cwe.to_string(),
        });
    }
    let matches: Vec<&Weakness> = weaknesses
        .iter()
        .filter(|w| {
            w.external_id
                .as_deref()
                .is_some_and(|e| e.eq_ignore_ascii_case(cwe))
        })
        .collect();
    match matches.len() {
        1 => Ok(matches[0]),
        0 => Err(ExecError::WeaknessNotFound {
            cwe: cwe.to_string(),
        }),
        n => Err(ExecError::WeaknessAmbiguous {
            cwe: cwe.to_string(),
            matches: n,
        }),
    }
}

// ── Executor ─────────────────────────────────────────────────────────

/// What the host hands the executor for one submission. The payload
/// must come from `submission::render` (promoted finding only);
/// `today`/`now_unix` are caller-supplied — no clock is read here.
pub struct ExecuteRequest<'a> {
    pub payload: &'a PlatformPayload,
    pub details: &'a SubmissionDetails,
    pub finding_id: &'a str,
    pub grant: &'a ApprovalGrant,
    pub today: &'a str,
    pub now_unix: u64,
    /// Pipeline candidate the payload was rendered from. Re-promoted
    /// through `promote_validated` at execute time; a payload alone
    /// is never sufficient evidence to create.
    pub candidate: &'a CandidateRecord,
    /// FindingPolicy the candidate must validate under. Integrity,
    /// minimum-privilege, server-completion, label and expiry gates
    /// are re-checked at execute time and again immediately before
    /// create; `suppression_allowed` must be false throughout.
    pub policy: &'a FindingPolicy,
    /// Host-pinned policy trust store: the policy's ML-DSA signature,
    /// trust and revocation are verified at promotion and again
    /// immediately before create. Unsigned/forged/revoked refuses.
    pub policy_trust: &'a PolicyTrustStore,
    /// Caller-supplied ISO-8601 now for policy expiry judgement
    /// (crate convention: no clock is read here).
    pub now_iso: &'a str,
}

/// Proof of execution. Contains no credential material; the attach
/// machine is handed back for the host browser driver to drive when
/// the route carries attachments.
#[derive(Debug)]
pub struct Receipt {
    pub submission_id: String,
    pub fingerprint: String,
    pub route: Route,
    pub attach: AttachMachine,
    /// FindingPolicy version the create was authorised under.
    pub policy_version: u32,
}

/// The executor: HackerOne client + approval verifier + spent-grant
/// registry. `&mut self` execution serialises submissions — one report
/// at a time, human-paced, matching the browser-lane rate bound.
pub struct SubmissionExecutor<T: HttpTransport, V: Vault, S: Sleeper, A: ApprovalVerifier> {
    client: HackerOneClient<T, V, S>,
    verifier: A,
    spent: BTreeSet<String>,
}

impl<T: HttpTransport, V: Vault, S: Sleeper, A: ApprovalVerifier> SubmissionExecutor<T, V, S, A> {
    #[must_use]
    pub fn new(client: HackerOneClient<T, V, S>, verifier: A) -> Self {
        Self {
            client,
            verifier,
            spent: BTreeSet::new(),
        }
    }

    pub fn client(&self) -> &HackerOneClient<T, V, S> {
        &self.client
    }

    /// Spent grant ids, for host persistence across restarts.
    #[must_use]
    pub fn spent_token_ids(&self) -> Vec<String> {
        self.spent.iter().cloned().collect()
    }

    /// Restore previously persisted spent grant ids at startup.
    pub fn restore_spent(&mut self, ids: impl IntoIterator<Item = String>) {
        self.spent.extend(ids);
    }

    fn check_grant(
        &self,
        grant: &ApprovalGrant,
        payload: &PlatformPayload,
        details: &SubmissionDetails,
        now_unix: u64,
    ) -> Result<(), ExecError> {
        let refuse = |r: ApprovalRefusal| Err(ExecError::Approval(r));
        if grant.token_id.trim().is_empty() || grant.approver_id.trim().is_empty() {
            return refuse(ApprovalRefusal::EmptyTokenId);
        }
        if self.spent.contains(&grant.token_id) {
            return refuse(ApprovalRefusal::Replayed);
        }
        if now_unix > grant.expires_at {
            return refuse(ApprovalRefusal::Expired {
                expires_at: grant.expires_at,
                now_unix,
            });
        }
        if grant.binding_digest != binding_digest(payload, details) {
            return refuse(ApprovalRefusal::BindingMismatch);
        }
        if !self.verifier.verify(grant) {
            return refuse(ApprovalRefusal::BadSignature);
        }
        Ok(())
    }

    /// Execute one HackerOne submission end to end:
    /// route check → validation (`promote_validated`) → duplicate
    /// guard → approval check → scope/weakness lookup → validation
    /// re-check (`authorize_submission_validated`) → burn grant →
    /// ledger intent → create → capture id into ledger → attach
    /// machine for the browser lane.
    ///
    /// Validation runs before the duplicate guard and grant check so
    /// an invalid policy burns nothing and writes no intent; it is
    /// re-checked immediately before the burn/create so a policy
    /// that expired or was tampered with between promotion and
    /// create still refuses. The approval grant is checked between
    /// the two validation passes and waives neither. Lookup happens
    /// before the burn so a lookup failure does not waste the grant;
    /// the burn happens immediately before create so no outcome of
    /// create — success, refusal, or ambiguity — can be replayed
    /// under the same grant.
    pub fn execute(
        &mut self,
        req: &ExecuteRequest<'_>,
        ledger: &mut Ledger,
    ) -> Result<Receipt, ExecError> {
        let payload = req.payload;
        let details = req.details;
        if payload.platform != Platform::HackerOne
            || !matches!(payload.route, Route::Api | Route::ApiThenBrowserAttach)
        {
            return Err(ExecError::RouteNotExecutable {
                platform: payload.platform,
                route: payload.route,
            });
        }
        // Validation gate first: candidate + FindingPolicy must
        // promote through promote_validated (integrity, proven
        // minimum privilege, measured server completion for
        // performance claims, settled true positive, unexpired,
        // suppression false). The payload's finding must be the
        // candidate's finding — a payload rendered from another
        // finding cannot ride this policy.
        if req.candidate.id != req.finding_id {
            return Err(ExecError::ValidationRefused(vec![
                ValidationRefusal::IdMismatch,
            ]));
        }
        let validated = promote_validated(req.candidate, req.policy, req.now_iso, req.policy_trust)
            .map_err(ExecError::ValidationRefused)?;
        // Duplicate guard before burning anything: a refused duplicate
        // must not consume the human's grant.
        if ledger.contains(&payload.fingerprint) {
            return Err(ExecError::Duplicate {
                fingerprint: payload.fingerprint.clone(),
            });
        }
        if details.asset.trim().is_empty() {
            return Err(ExecError::ScopeNotFound {
                asset: details.asset.clone(),
            });
        }
        self.check_grant(req.grant, payload, details, req.now_unix)?;

        let scopes = self.client.list_scopes(&details.program, req.now_unix)?;
        let scope_id = resolve_scope(&scopes, &details.asset)?.id.clone();
        let weaknesses = self.client.list_weaknesses(req.now_unix)?;
        let cwe = details.cwe_ids.first().map_or("", String::as_str);
        let weakness_id = resolve_weakness(&weaknesses, cwe)?.id.clone();

        // Re-check validation immediately before create: policy must
        // still permit scoring/submission at now_iso under the exact
        // version/matrix promoted above, with the grant's approver as
        // the human approval. Approval waives nothing — an expired,
        // forged or detached policy refuses here however valid the
        // grant, and the grant is not burned by this refusal.
        authorize_submission_validated(
            &validated,
            req.policy,
            req.now_iso,
            Some(req.grant.approver_id.as_str()),
            req.policy_trust,
        )
        .map_err(ExecError::ValidationRefused)?;

        // Burn the grant, then write intent, then create. Order is the
        // idempotency argument; do not reorder.
        self.spent.insert(req.grant.token_id.clone());
        ledger.record(LedgerEntry {
            fingerprint: payload.fingerprint.clone(),
            finding_id: req.finding_id.to_string(),
            platform: payload.platform,
            program: details.program.clone(),
            submission_id: None,
            submitted_on: None,
            outcome: Outcome::Pending,
        });
        match self
            .client
            .create_report(payload, details, &scope_id, &weakness_id, req.now_unix)
        {
            Ok(created) => {
                ledger.set_submission_id(&payload.fingerprint, &created.id, req.today);
                Ok(Receipt {
                    submission_id: created.id,
                    fingerprint: payload.fingerprint.clone(),
                    route: payload.route,
                    attach: AttachMachine::new(&details.attachments),
                    policy_version: validated.policy_version,
                })
            }
            Err(e) => {
                if e.definitively_not_created() {
                    // Safe to retry corrected, under a fresh grant.
                    ledger.remove(&payload.fingerprint);
                }
                // Ambiguous: intent stays, fingerprint blocked, human
                // reconciles against the platform before any resubmit.
                Err(e)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pipeline_rules::{
        CandidateRecord, CrossCheck, FixRecord, Quantity, VerificationEvidence, promote,
    };
    use crate::policy::{ComplexityContext, Execution, PolicyCandidate, Privilege, Resilience};
    use crate::submission::{ExecutorAccess, render};
    use crate::validation::{Confidence, Detection, Provenance, ServerCompletion};

    const TOKEN: &str = "s3cr3t-token-value";
    const SECRET: &str = "leo-api-id:s3cr3t-token-value";
    const NOW: u64 = 1_767_000_000;

    fn payload_and_details() -> (
        PlatformPayload,
        SubmissionDetails,
        CandidateRecord,
        FindingPolicy,
        crate::validation::PolicyTrustStore,
    ) {
        let candidate = CandidateRecord {
            id: "A1".into(),
            title: "Cache poisoning via ambiguous key".into(),
            verification: Some(VerificationEvidence {
                fixture_executed: true,
                control_executed: true,
                control_clean: true,
                attack_sha256: "a".repeat(64),
                observed_sha256: "a".repeat(64),
                control_sha256: "b".repeat(64),
                reproduced_runs: 2,
                cleanup_recorded: true,
            }),
            cross_check: Some(CrossCheck {
                primary_method: "e2e fixture".into(),
                second_method: "static reading".into(),
                second_method_agrees: true,
                attack_ids: vec!["T1491.001".into()],
                cwe_ids: vec!["CWE-345".into()],
                capec_ids: vec!["CAPEC-141".into()],
                d3fend_ids: vec!["D3-ACH".into()],
                atlas: "N/A: no ML surface".into(),
                defence: "length-prefix fields".into(),
                quantities: vec![Quantity {
                    name: "cvss".into(),
                    calibration_state: "argued".into(),
                    interval: "6.3-7.0".into(),
                    provenance: "precondition".into(),
                }],
                scope_authorised: true,
                roe_compliant: true,
                confidentiality_recorded: true,
            }),
            fix: Some(FixRecord {
                proposal: "length-prefix".into(),
                fix_in_scope: false,
                out_of_scope_reason: "third-party".into(),
                regression_fails_pre_fix: false,
                regression_passes_post_fix: false,
            }),
        };
        let finding = promote(&candidate).expect("promotes");
        let policy = FindingPolicy::build(
            "A1",
            &PolicyCandidate {
                context: ComplexityContext {
                    minimum_privilege: Privilege::Unauthenticated,
                    execution: Execution::Functional,
                    resilience: Resilience::FailClosed,
                    unhappy_paths_exercised: true,
                    randomised_exercised: false,
                },
                privilege_proven: true,
                boundary_crossed: true,
                reproduced: true,
                clean_control: true,
                server_completion_proven: false,
                version_specific: false,
            },
            Detection::TruePositive,
            Provenance {
                privilege_evidence: "unauthenticated fixture request served attacker bytes".into(),
                execution_evidence: "e2e fixture plus clean control, reproduced twice".into(),
                server_completion: ServerCompletion {
                    client_timeout_ms: None,
                    server_completed: None,
                    queue_drained: None,
                    recovery_ms: None,
                    evidence: "functional claim; no performance claim made".into(),
                },
                version_scope: "fixture version pinned in candidate evidence".into(),
                evidence_refs: vec!["evidence.zip sha256 pinned".into()],
                recorded_by: "mitred-test".into(),
                recorded_at: "2026-12-25T12:00:00Z".into(),
            },
            Confidence {
                value: 0.9,
                calibration_state: "argued".into(),
            },
            None,
        )
        .expect("policy builds");
        let mut policy = policy;
        let signer =
            crate::validation::generate_policy_signer("policy-signer-executor").expect("signer");
        policy
            .sign_with(&signer, "2026-12-25T12:00:00Z")
            .expect("policy signs");
        let mut trust = crate::validation::PolicyTrustStore::new().expect("trust");
        trust
            .register_policy_signer(
                "policy-signer-executor",
                signer.verifying_key_bytes().to_vec(),
            )
            .expect("registers");
        let details = SubmissionDetails {
            program: "vercel".into(),
            asset: "Next.js".into(),
            endpoint: "/_next/image".into(),
            cwe_ids: vec!["CWE-345".into()],
            cvss_vector: "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:N/VI:H/VA:N/SC:N/SI:N/SA:N".into(),
            cvss_score_tenths: 70,
            summary: "s".into(),
            reproduction: "r".into(),
            impact: "i".into(),
            fix: "f".into(),
            attachments: vec![Attachment {
                filename: "evidence.zip".into(),
                sha256: "c".repeat(64),
            }],
            credit: "Rayan Aliane (RAliane-REBORN)".into(),
            policy_checked_on: "2026-12-19".into(),
            confidentiality: "2 years".into(),
        };
        let payload = render(
            Platform::HackerOne,
            &finding,
            &details,
            ExecutorAccess {
                api_token_confirmed: true,
                browser_session: true,
            },
            "2026-12-19",
            &Ledger::default(),
        )
        .expect("renders");
        (payload, details, candidate, policy, trust)
    }

    fn ok_json(body: &str) -> Result<HttpResponse, TransportError> {
        Ok(HttpResponse {
            status: 200,
            headers: vec![("Content-Type".into(), "application/json".into())],
            body: body.as_bytes().to_vec(),
        })
    }

    fn scopes_json() -> Result<HttpResponse, TransportError> {
        ok_json(
            r#"{"data":[{"id":"42","type":"structured-scope","attributes":{"asset_identifier":"Next.js","asset_type":"SOURCE_CODE","eligible_for_submission":true}}]}"#,
        )
    }

    fn weaknesses_json() -> Result<HttpResponse, TransportError> {
        ok_json(
            r#"{"data":[{"id":"7","type":"weakness","attributes":{"name":"Insufficient Verification of Data Authenticity","external_id":"CWE-345"}}]}"#,
        )
    }

    fn created_json() -> Result<HttpResponse, TransportError> {
        Ok(HttpResponse {
            status: 201,
            headers: vec![],
            body: br#"{"data":{"id":"4329581","type":"report","attributes":{"state":"new"}}}"#
                .to_vec(),
        })
    }

    fn grant_for(payload: &PlatformPayload, details: &SubmissionDetails) -> ApprovalGrant {
        ApprovalGrant {
            token_id: "grant-1".into(),
            approver_id: "leo".into(),
            binding_digest: binding_digest(payload, details),
            expires_at: NOW + 300,
            signature: vec![1, 2, 3],
        }
    }

    fn executor(
        responses: Vec<Result<HttpResponse, TransportError>>,
    ) -> SubmissionExecutor<
        MockTransport,
        InMemoryVault,
        RecordingSleeper,
        impl Fn(&ApprovalGrant) -> bool,
    > {
        let client = HackerOneClient::new(
            MockTransport::new(responses),
            InMemoryVault::new("hackerone", SECRET.to_string()),
            RecordingSleeper::default(),
            "hackerone",
        );
        SubmissionExecutor::new(client, |g: &ApprovalGrant| g.signature == [1, 2, 3])
    }

    fn request<'a>(
        payload: &'a PlatformPayload,
        details: &'a SubmissionDetails,
        grant: &'a ApprovalGrant,
        candidate: &'a CandidateRecord,
        policy: &'a FindingPolicy,
        trust: &'a crate::validation::PolicyTrustStore,
    ) -> ExecuteRequest<'a> {
        ExecuteRequest {
            payload,
            details,
            finding_id: "A1",
            grant,
            today: "2026-12-19",
            now_unix: NOW,
            candidate,
            policy,
            policy_trust: trust,
            now_iso: "2026-12-25T12:00:00Z",
        }
    }

    #[test]
    fn happy_path_captures_id_into_ledger_and_redacts_token() {
        let (payload, details, candidate, policy, trust) = payload_and_details();
        let grant = grant_for(&payload, &details);
        let mut exec = executor(vec![scopes_json(), weaknesses_json(), created_json()]);
        let mut ledger = Ledger::default();
        let receipt = exec
            .execute(
                &request(&payload, &details, &grant, &candidate, &policy, &trust),
                &mut ledger,
            )
            .expect("executes");
        assert_eq!(receipt.submission_id, "4329581");
        assert_eq!(receipt.route, Route::ApiThenBrowserAttach);
        assert_eq!(receipt.attach.pending(), vec!["evidence.zip".to_string()]);
        let entry = &ledger.entries[0];
        assert_eq!(entry.submission_id.as_deref(), Some("4329581"));
        assert_eq!(entry.submitted_on.as_deref(), Some("2026-12-19"));

        // Auth went on the wire; the token appears nowhere loggable.
        let requests = exec.client().transport().requests();
        assert_eq!(requests.len(), 3);
        let create = &requests[2];
        assert_eq!(create.method, "POST");
        assert!(create.url.ends_with("/hackers/reports"));
        let auth = create
            .headers
            .iter()
            .find(|(k, _)| k == "Authorization")
            .map(|(_, v)| v.clone())
            .expect("auth header");
        assert_eq!(auth, format!("Basic {}", base64_encode(SECRET.as_bytes())));
        let body: Value = serde_json::from_slice(&create.body).expect("json body");
        assert_eq!(
            body["data"]["relationships"]["structured_scope"]["data"]["id"],
            "42"
        );
        assert_eq!(body["data"]["relationships"]["weakness"]["data"]["id"], "7");
        for surface in [
            format!("{create:?}"),
            format!("{receipt:?}"),
            serde_json::to_string(&ledger).expect("ledger json"),
            format!("{:?}", Secret::new(SECRET.to_string())),
        ] {
            assert!(!surface.contains(TOKEN), "token leaked into {surface}");
            assert!(!surface.contains(&auth), "auth leaked into {surface}");
        }
    }

    #[test]
    fn approval_binding_expiry_signature_and_replay_enforced() {
        let (payload, details, candidate, policy, trust) = payload_and_details();

        // Binding mismatch: grant minted for a different programme.
        let mut other = details.clone();
        other.program = "other-program".into();
        let grant = grant_for(&payload, &other);
        let mut exec = executor(vec![]);
        let mut ledger = Ledger::default();
        let err = exec
            .execute(
                &request(&payload, &details, &grant, &candidate, &policy, &trust),
                &mut ledger,
            )
            .unwrap_err();
        assert_eq!(err, ExecError::Approval(ApprovalRefusal::BindingMismatch));
        assert!(exec.client().transport().requests().is_empty());
        assert!(ledger.entries.is_empty());

        // Expired.
        let mut grant = grant_for(&payload, &details);
        grant.expires_at = NOW - 1;
        let err = exec
            .execute(
                &request(&payload, &details, &grant, &candidate, &policy, &trust),
                &mut ledger,
            )
            .unwrap_err();
        assert!(matches!(
            err,
            ExecError::Approval(ApprovalRefusal::Expired { .. })
        ));

        // Bad signature.
        let mut grant = grant_for(&payload, &details);
        grant.signature = vec![9];
        let err = exec
            .execute(
                &request(&payload, &details, &grant, &candidate, &policy, &trust),
                &mut ledger,
            )
            .unwrap_err();
        assert_eq!(err, ExecError::Approval(ApprovalRefusal::BadSignature));

        // Replay: same grant after a successful execute.
        let grant = grant_for(&payload, &details);
        let mut exec = executor(vec![scopes_json(), weaknesses_json(), created_json()]);
        exec.execute(
            &request(&payload, &details, &grant, &candidate, &policy, &trust),
            &mut ledger,
        )
        .expect("first execute");
        let mut fresh_ledger = Ledger::default();
        let err = exec
            .execute(
                &request(&payload, &details, &grant, &candidate, &policy, &trust),
                &mut fresh_ledger,
            )
            .unwrap_err();
        assert_eq!(err, ExecError::Approval(ApprovalRefusal::Replayed));

        // Spent set survives via export/restore (host persistence).
        let spent = exec.spent_token_ids();
        let mut exec2 = executor(vec![]);
        exec2.restore_spent(spent);
        let err = exec2
            .execute(
                &request(&payload, &details, &grant, &candidate, &policy, &trust),
                &mut fresh_ledger,
            )
            .unwrap_err();
        assert_eq!(err, ExecError::Approval(ApprovalRefusal::Replayed));
    }

    #[test]
    fn duplicate_guard_refuses_before_burning_grant() {
        let (payload, details, candidate, policy, trust) = payload_and_details();
        let grant = grant_for(&payload, &details);
        let mut ledger = Ledger::default();
        ledger.record(LedgerEntry {
            fingerprint: payload.fingerprint.clone(),
            finding_id: "A1".into(),
            platform: Platform::HackerOne,
            program: "vercel".into(),
            submission_id: Some("999".into()),
            submitted_on: Some("2026-12-19".into()),
            outcome: Outcome::Pending,
        });
        let mut exec = executor(vec![scopes_json(), weaknesses_json(), created_json()]);
        let err = exec
            .execute(
                &request(&payload, &details, &grant, &candidate, &policy, &trust),
                &mut ledger,
            )
            .unwrap_err();
        assert!(matches!(err, ExecError::Duplicate { .. }));
        assert!(exec.spent_token_ids().is_empty(), "grant must not burn");
        assert!(exec.client().transport().requests().is_empty());
    }

    #[test]
    fn definitive_refusal_rolls_back_intent_ambiguous_keeps_it() {
        let (payload, details, candidate, policy, trust) = payload_and_details();

        // 422 validation: definitively not created, intent rolled back,
        // grant still burned (retry needs a fresh grant).
        let grant = grant_for(&payload, &details);
        let mut exec = executor(vec![
            scopes_json(),
            weaknesses_json(),
            Ok(HttpResponse {
                status: 422,
                headers: vec![],
                body: format!("title too short; echoed {TOKEN}").into_bytes(),
            }),
        ]);
        let mut ledger = Ledger::default();
        let err = exec
            .execute(
                &request(&payload, &details, &grant, &candidate, &policy, &trust),
                &mut ledger,
            )
            .unwrap_err();
        match &err {
            ExecError::Validation { detail, .. } => {
                assert!(
                    !detail.contains(TOKEN),
                    "server echo not scrubbed: {detail}"
                );
                assert!(detail.contains("[REDACTED]"));
            }
            other => panic!("expected validation, got {other:?}"),
        }
        assert!(ledger.entries.is_empty(), "intent rolled back");
        assert_eq!(exec.spent_token_ids(), vec!["grant-1".to_string()]);

        // Transport failure on create: ambiguous, intent kept so the
        // fingerprint stays blocked pending human reconciliation.
        let grant = grant_for(&payload, &details);
        let mut exec = executor(vec![
            scopes_json(),
            weaknesses_json(),
            Err(TransportError(format!("connection reset ({SECRET})"))),
        ]);
        let err = exec
            .execute(
                &request(&payload, &details, &grant, &candidate, &policy, &trust),
                &mut ledger,
            )
            .unwrap_err();
        assert!(!err.definitively_not_created());
        assert!(!format!("{err}").contains(TOKEN));
        assert_eq!(ledger.entries.len(), 1);
        assert_eq!(ledger.entries[0].submission_id, None);
    }

    #[test]
    fn rate_limit_lookup_retries_create_does_not() {
        let (payload, details, candidate, policy, trust) = payload_and_details();
        let limited = || {
            Ok(HttpResponse {
                status: 429,
                headers: vec![("Retry-After".into(), "3".into())],
                body: b"slow down".to_vec(),
            })
        };

        // Lookup 429 -> sleep via seam -> retry -> success overall.
        let grant = grant_for(&payload, &details);
        let mut exec = executor(vec![
            limited(),
            scopes_json(),
            weaknesses_json(),
            created_json(),
        ]);
        let mut ledger = Ledger::default();
        exec.execute(
            &request(&payload, &details, &grant, &candidate, &policy, &trust),
            &mut ledger,
        )
        .expect("executes after lookup retry");
        assert_eq!(
            *exec.client().sleeper().waits.lock().expect("lock"),
            vec![3]
        );

        // Create 429 -> no retry, typed error, intent rolled back.
        let grant = grant_for(&payload, &details);
        let mut exec = executor(vec![scopes_json(), weaknesses_json(), limited()]);
        let mut ledger = Ledger::default();
        let err = exec
            .execute(
                &request(&payload, &details, &grant, &candidate, &policy, &trust),
                &mut ledger,
            )
            .unwrap_err();
        assert_eq!(
            err,
            ExecError::RateLimited {
                retry_after_secs: Some(3)
            }
        );
        assert_eq!(exec.client().transport().requests().len(), 3);
        assert!(ledger.entries.is_empty());
    }

    #[test]
    fn write_budget_refuses_before_sending() {
        let (payload, details, _candidate, _policy, _trust) = payload_and_details();
        let mut client = HackerOneClient::new(
            MockTransport::new(vec![]),
            InMemoryVault::new("hackerone", SECRET.to_string()),
            RecordingSleeper::default(),
            "hackerone",
        );
        for _ in 0..WRITE_LIMIT {
            // Budget is charged per attempt even when transport fails.
            let _ = client.create_report(&payload, &details, "42", "7", NOW);
        }
        let sent = client.transport().requests().len();
        let err = client
            .create_report(&payload, &details, "42", "7", NOW)
            .unwrap_err();
        assert!(matches!(err, ExecError::WriteBudgetExhausted { .. }));
        assert_eq!(client.transport().requests().len(), sent, "nothing sent");
        // Window slides: after WRITE_WINDOW_SECS the budget frees.
        let _ = client.create_report(&payload, &details, "42", "7", NOW + WRITE_WINDOW_SECS);
        assert_eq!(client.transport().requests().len(), sent + 1);
    }

    #[test]
    fn scope_and_weakness_resolution_refuse_to_guess() {
        let scope = |id: &str, asset: &str, eligible: bool| StructuredScope {
            id: id.into(),
            asset_identifier: asset.into(),
            asset_type: "URL".into(),
            eligible_for_submission: eligible,
        };
        assert!(matches!(
            resolve_scope(&[scope("1", "other", true)], "Next.js"),
            Err(ExecError::ScopeNotFound { .. })
        ));
        // Ineligible scope does not count as a match.
        assert!(matches!(
            resolve_scope(&[scope("1", "Next.js", false)], "Next.js"),
            Err(ExecError::ScopeNotFound { .. })
        ));
        assert!(matches!(
            resolve_scope(
                &[scope("1", "Next.js", true), scope("2", "Next.js", true)],
                "Next.js"
            ),
            Err(ExecError::ScopeAmbiguous { matches: 2, .. })
        ));
        assert!(matches!(
            resolve_weakness(&[], "CWE-345"),
            Err(ExecError::WeaknessNotFound { .. })
        ));
    }

    #[test]
    fn attach_machine_dropzone_comment_manual_escalation() {
        let attachments = vec![
            Attachment {
                filename: "evidence.zip".into(),
                sha256: "c".repeat(64),
            },
            Attachment {
                filename: "poc.txt".into(),
                sha256: "d".repeat(64),
            },
        ];
        let mut machine = AttachMachine::new(&attachments);
        // File 1: dropzone refuses twice (2026-12-19 lesson), comment
        // attach also fails, human attaches manually.
        assert!(matches!(
            machine.next_action(),
            AttachAction::Dropzone { attempt: 1, .. }
        ));
        assert!(machine.record(false));
        assert!(matches!(
            machine.next_action(),
            AttachAction::Dropzone { attempt: 2, .. }
        ));
        assert!(machine.record(false));
        assert!(matches!(
            machine.next_action(),
            AttachAction::CommentAttach { .. }
        ));
        assert!(machine.record(false));
        assert!(matches!(
            machine.next_action(),
            AttachAction::ManualAttach { .. }
        ));
        assert!(machine.record(true));
        // File 2: dropzone works first try.
        assert!(matches!(
            machine.next_action(),
            AttachAction::Dropzone { ref filename, attempt: 1, .. } if filename == "poc.txt"
        ));
        assert!(machine.record(true));
        assert_eq!(machine.next_action(), AttachAction::Done);
        assert!(machine.is_complete());
        assert_eq!(
            machine.attached_via(),
            vec![
                ("evidence.zip".to_string(), AttachVia::Manual),
                ("poc.txt".to_string(), AttachVia::Dropzone),
            ]
        );
        assert!(!machine.record(true), "nothing outstanding to record");

        // Manual escalation failing leaves the file named as pending,
        // never silently dropped.
        let mut machine = AttachMachine::with_dropzone_attempts(&attachments[..1], 1);
        assert!(machine.record(false)); // dropzone
        assert!(machine.record(false)); // comment
        assert!(machine.record(false)); // manual declined
        assert_eq!(
            machine.next_action(),
            AttachAction::Escalated {
                pending: vec!["evidence.zip".to_string()]
            }
        );
        assert!(!machine.is_complete());
    }

    #[test]
    fn vault_and_secret_shape_fail_closed() {
        let (payload, details, candidate, policy, trust) = payload_and_details();
        let grant = grant_for(&payload, &details);
        // Wrong slot.
        let client = HackerOneClient::new(
            MockTransport::new(vec![]),
            InMemoryVault::new("other-slot", SECRET.to_string()),
            RecordingSleeper::default(),
            "hackerone",
        );
        let mut exec = SubmissionExecutor::new(client, |_: &ApprovalGrant| true);
        let mut ledger = Ledger::default();
        let err = exec
            .execute(
                &request(&payload, &details, &grant, &candidate, &policy, &trust),
                &mut ledger,
            )
            .unwrap_err();
        assert_eq!(
            err,
            ExecError::Vault {
                slot: "hackerone".into()
            }
        );
        assert!(
            exec.spent_token_ids().is_empty(),
            "lookup failure keeps grant"
        );

        // Malformed secret shape.
        let client = HackerOneClient::new(
            MockTransport::new(vec![]),
            InMemoryVault::new("hackerone", "no-colon-here".to_string()),
            RecordingSleeper::default(),
            "hackerone",
        );
        let mut exec = SubmissionExecutor::new(client, |_: &ApprovalGrant| true);
        let err = exec
            .execute(
                &request(&payload, &details, &grant, &candidate, &policy, &trust),
                &mut ledger,
            )
            .unwrap_err();
        assert_eq!(err, ExecError::BadSecretFormat);
    }

    #[test]
    fn base64_vectors() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(
            base64_encode(b"identifier:token"),
            "aWRlbnRpZmllcjp0b2tlbg=="
        );
    }

    // ── Validation gate (2026-12-25) ────────────────────────────────
    // Create requires promote_validated + authorize_submission_validated;
    // the approval grant waives neither, refusal burns no grant,
    // writes no ledger intent and sends no request (mock transport).

    fn policy_with(
        privilege: Privilege,
        privilege_proven: bool,
        execution: Execution,
        server_completion_proven: bool,
        boundary_crossed: bool,
        detection: Detection,
        expires_at: Option<String>,
    ) -> FindingPolicy {
        FindingPolicy::build(
            "A1",
            &PolicyCandidate {
                context: ComplexityContext {
                    minimum_privilege: privilege,
                    execution,
                    resilience: Resilience::FailClosed,
                    unhappy_paths_exercised: true,
                    randomised_exercised: false,
                },
                privilege_proven,
                boundary_crossed,
                reproduced: true,
                clean_control: true,
                server_completion_proven,
                version_specific: false,
            },
            detection,
            Provenance {
                privilege_evidence: "actors tried by test".into(),
                execution_evidence: "fixture plus clean control".into(),
                server_completion: if server_completion_proven {
                    ServerCompletion {
                        client_timeout_ms: Some(15_000),
                        server_completed: Some(true),
                        queue_drained: Some(true),
                        recovery_ms: Some(13),
                        evidence: "DB poll and recovery read".into(),
                    }
                } else {
                    ServerCompletion {
                        client_timeout_ms: None,
                        server_completed: None,
                        queue_drained: None,
                        recovery_ms: None,
                        evidence: "not measured".into(),
                    }
                },
                version_scope: "pinned fixture version".into(),
                evidence_refs: vec!["evidence ref".into()],
                recorded_by: "mitred-test".into(),
                recorded_at: "2026-12-25T12:00:00Z".into(),
            },
            Confidence {
                value: 0.9,
                calibration_state: "argued".into(),
            },
            expires_at,
        )
        .expect("policy builds")
    }

    fn assert_validation_refused(policy: &FindingPolicy, expect: ValidationRefusal) {
        let (payload, details, candidate, _good, trust) = payload_and_details();
        let grant = grant_for(&payload, &details);
        // Mock transport with a full happy-path queue: if the gate
        // leaked, create would succeed — refusal proves it did not.
        let mut exec = executor(vec![scopes_json(), weaknesses_json(), created_json()]);
        let mut ledger = Ledger::default();
        let err = exec
            .execute(
                &request(&payload, &details, &grant, &candidate, policy, &trust),
                &mut ledger,
            )
            .unwrap_err();
        match err {
            ExecError::ValidationRefused(refusals) => assert!(
                refusals.contains(&expect),
                "expected {expect:?} in {refusals:?}"
            ),
            other => panic!("expected validation refusal, got {other:?}"),
        }
        assert!(exec.spent_token_ids().is_empty(), "grant not burned");
        assert!(ledger.entries.is_empty(), "no ledger intent written");
        assert!(
            exec.client().transport().requests().is_empty(),
            "no request sent"
        );
    }

    #[test]
    fn validation_gate_refuses_forged_suppression_and_tampered_provenance() {
        let (_p, _d, _c, mut policy, _t) = payload_and_details();
        policy.suppression_allowed = true;
        assert_validation_refused(&policy, ValidationRefusal::SuppressionNeverAllowed);

        let (_p, _d, _c, mut policy, _t) = payload_and_details();
        policy.provenance.privilege_evidence = "  ".into();
        assert_validation_refused(
            &policy,
            ValidationRefusal::MissingProvenance("privilege_evidence"),
        );
    }

    #[test]
    fn validation_gate_refuses_expired_admin_only_and_unproven_privilege() {
        // Expired policy: approval grant is valid and bound; expiry
        // still refuses — approval waives nothing.
        let expired = policy_with(
            Privilege::Unauthenticated,
            true,
            Execution::Functional,
            false,
            true,
            Detection::TruePositive,
            Some("2026-12-25T11:00:00Z".into()),
        );
        assert_validation_refused(&expired, ValidationRefusal::PolicyExpired);

        // Admin-only, no boundary crossed: settled security FP with
        // separate labels; never submittable as a vulnerability.
        let admin_only = policy_with(
            Privilege::Admin,
            true,
            Execution::Functional,
            false,
            false,
            Detection::FalsePositive,
            None,
        );
        assert_validation_refused(&admin_only, ValidationRefusal::SecurityFalsePositiveSettled);

        // Minimum privilege unproven: inconclusive, scoring blocked.
        let unproven = policy_with(
            Privilege::Unknown,
            false,
            Execution::Functional,
            false,
            true,
            Detection::Inconclusive,
            None,
        );
        assert_validation_refused(&unproven, ValidationRefusal::MinimumPrivilegeUnproven);
    }

    #[test]
    fn validation_gate_refuses_performance_without_server_completion() {
        // Performance claim, server completion unmeasured in
        // provenance: construction itself would refuse, so forge by
        // detaching provenance from a measured build.
        let mut policy = policy_with(
            Privilege::NonAdmin,
            true,
            Execution::Performance,
            true,
            true,
            Detection::TruePositive,
            None,
        );
        // Measured build needed measured provenance; policy_with
        // supplies unmeasured, so rebuild provenance honestly then
        // tamper it back to unmeasured to prove the executor re-check.
        policy.provenance.server_completion = ServerCompletion {
            client_timeout_ms: Some(15_000),
            server_completed: None,
            queue_drained: None,
            recovery_ms: None,
            evidence: "client timeout only".into(),
        };
        assert_validation_refused(&policy, ValidationRefusal::ServerCompletionUnmeasured);
    }

    #[test]
    fn validation_gate_refuses_candidate_payload_id_mismatch() {
        let (payload, details, mut candidate, policy, trust) = payload_and_details();
        candidate.id = "OTHER".into();
        let grant = grant_for(&payload, &details);
        let mut exec = executor(vec![scopes_json(), weaknesses_json(), created_json()]);
        let mut ledger = Ledger::default();
        let err = exec
            .execute(
                &request(&payload, &details, &grant, &candidate, &policy, &trust),
                &mut ledger,
            )
            .unwrap_err();
        assert_eq!(
            err,
            ExecError::ValidationRefused(vec![ValidationRefusal::IdMismatch])
        );
        assert!(exec.spent_token_ids().is_empty());
        assert!(exec.client().transport().requests().is_empty());
    }
}
