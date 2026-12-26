//! Ingress quarantine: the only place webhooks exist.
//!
//! GitHub (and peers) offer webhooks or polling — no SSE, no QUIC,
//! no GraphQL subscription to consume. So the edge is an isolated
//! receiver/poller, and everything past the edge speaks the
//! internal sequenced log. This module is the republisher interface
//! between the two:
//!
//! - The receiver validates signatures (mitred-live's
//!   `verify_signature` HMAC core) or the poller validates its
//!   fetch (ETag/conditional request, TLS) **before** anything here
//!   is constructed. [`ValidatedIngress`] takes an already-validated
//!   payload plus its [`Provenance`] attestation; there is no
//!   constructor for "unvalidated, trust me" — an empty verifier or
//!   an unknown algorithm is refused.
//! - [`Republisher::republish`] appends exactly one sequenced event
//!   per delivery id. Redelivery (GitHub retries, poller overlap)
//!   is a typed duplicate outcome, never a second event: downstream
//!   consumers see each delivery once, in log order.
//! - Provenance is recorded in the event payload (who verified,
//!   how, when) — but never the secret, the signature, or auth
//!   material. The log is evidence; secrets do not belong in it.

use crate::log::{LogError, SequencedEventLog};
use crate::validate_label;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fmt;

/// Signature algorithms the edge may attest. An allowlist, not a
/// free string: a typo'd or invented algorithm is refused rather
/// than recorded as if it meant something.
pub const ALLOWED_SIGNATURE_ALGORITHMS: [&str; 2] = ["hmac-sha256", "ed25519"];

const MAX_PROVIDER_LEN: usize = 64;
const MAX_EVENT_TYPE_LEN: usize = 128;
const MAX_DELIVERY_ID_LEN: usize = 256;

/// How this payload was validated at the edge. Recorded in the
/// republished event; contains no secret material.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "method", rename_all = "snake_case", deny_unknown_fields)]
pub enum Provenance {
    /// Signature verified by the named verifier component
    /// (e.g. `mitred-live` HMAC over the raw body).
    SignatureVerified {
        /// Component that verified (label, not a secret).
        verifier: String,
        /// One of [`ALLOWED_SIGNATURE_ALGORITHMS`].
        algorithm: String,
        /// Caller-supplied verification time.
        verified_at: String,
    },
    /// Fetched by polling a provider API (the no-webhook path).
    Polled {
        /// Poller component label.
        poller: String,
        /// Endpoint label (not a URL with credentials in it).
        endpoint: String,
        /// `ETag` observed, if the provider sent one.
        etag: Option<String>,
        /// Caller-supplied poll time.
        polled_at: String,
    },
    /// Produced inside the platform (no external edge involved).
    Internal {
        /// Producing component label.
        producer: String,
    },
}

impl Provenance {
    fn validate(&self) -> Result<(), IngressError> {
        match self {
            Self::SignatureVerified {
                verifier,
                algorithm,
                verified_at,
            } => {
                validate_label(verifier, "verifier", MAX_PROVIDER_LEN)
                    .map_err(|e| IngressError::Invalid(e.0))?;
                if !ALLOWED_SIGNATURE_ALGORITHMS.contains(&algorithm.as_str()) {
                    return Err(IngressError::Invalid(format!(
                        "signature algorithm {algorithm:?} is not in the allowlist {ALLOWED_SIGNATURE_ALGORITHMS:?}"
                    )));
                }
                validate_label(verified_at, "verified_at", 64)
                    .map_err(|e| IngressError::Invalid(e.0))?;
            }
            Self::Polled {
                poller,
                endpoint,
                etag,
                polled_at,
            } => {
                validate_label(poller, "poller", MAX_PROVIDER_LEN)
                    .map_err(|e| IngressError::Invalid(e.0))?;
                validate_label(endpoint, "endpoint", MAX_DELIVERY_ID_LEN)
                    .map_err(|e| IngressError::Invalid(e.0))?;
                if let Some(etag) = etag {
                    validate_label(etag, "etag", MAX_DELIVERY_ID_LEN)
                        .map_err(|e| IngressError::Invalid(e.0))?;
                }
                validate_label(polled_at, "polled_at", 64)
                    .map_err(|e| IngressError::Invalid(e.0))?;
            }
            Self::Internal { producer } => {
                validate_label(producer, "producer", MAX_PROVIDER_LEN)
                    .map_err(|e| IngressError::Invalid(e.0))?;
            }
        }
        Ok(())
    }
}

/// One already-validated delivery from the edge, ready to republish.
/// Construction validates shape; signature verification itself stays
/// with the receiver (mitred-live), attested via [`Provenance`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedIngress {
    /// Provider label, e.g. `github`. Lowercase label charset so it
    /// composes safely into stream/kind names.
    pub provider: String,
    /// Provider event type, e.g. `push`, `pull_request`.
    pub event_type: String,
    /// Provider delivery id (GitHub `X-GitHub-Delivery`), the
    /// deduplication key. Pollers synthesise a stable id per
    /// observed change.
    pub delivery_id: String,
    /// Caller-supplied receive/record time.
    pub recorded_at: String,
    /// Validated payload; must be a JSON object.
    pub payload: Value,
    /// How the edge validated this delivery.
    pub provenance: Provenance,
}

/// Label charset for `provider`/`event_type`: `[a-z0-9][a-z0-9_.-]*`.
/// These compose into `ingress/{provider}` streams and
/// `ingress.{provider}.{event_type}` kinds, and into SSE `event:`
/// lines downstream — no slashes, spaces or uppercase surprises.
fn validate_slug(value: &str, what: &str, max_len: usize) -> Result<(), IngressError> {
    validate_label(value, what, max_len).map_err(|e| IngressError::Invalid(e.0))?;
    let mut chars = value.chars();
    let first_ok = chars
        .next()
        .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit());
    let rest_ok =
        chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '.' | '-'));
    if !first_ok || !rest_ok {
        return Err(IngressError::Invalid(format!(
            "{what} {value:?} is not a lowercase slug ([a-z0-9][a-z0-9_.-]*)"
        )));
    }
    Ok(())
}

impl ValidatedIngress {
    /// Validate and construct. This does **not** verify a signature
    /// — the receiver already did, and attests it via `provenance`.
    ///
    /// # Errors
    /// [`IngressError::Invalid`] for slug/label violations, a
    /// non-object payload, or a provenance attestation that does
    /// not hold up (empty verifier, unlisted algorithm).
    pub fn new(
        provider: &str,
        event_type: &str,
        delivery_id: &str,
        recorded_at: &str,
        payload: Value,
        provenance: Provenance,
    ) -> Result<Self, IngressError> {
        validate_slug(provider, "provider", MAX_PROVIDER_LEN)?;
        validate_slug(event_type, "event_type", MAX_EVENT_TYPE_LEN)?;
        validate_label(delivery_id, "delivery_id", MAX_DELIVERY_ID_LEN)
            .map_err(|e| IngressError::Invalid(e.0))?;
        validate_label(recorded_at, "recorded_at", 64).map_err(|e| IngressError::Invalid(e.0))?;
        if !payload.is_object() {
            return Err(IngressError::Invalid(
                "ingress payload must be a JSON object".to_owned(),
            ));
        }
        provenance.validate()?;
        Ok(Self {
            provider: provider.to_owned(),
            event_type: event_type.to_owned(),
            delivery_id: delivery_id.to_owned(),
            recorded_at: recorded_at.to_owned(),
            payload,
            provenance,
        })
    }

    /// Internal stream this delivery republishes onto.
    #[must_use]
    pub fn stream(&self) -> String {
        format!("ingress/{}", self.provider)
    }

    /// Internal event kind for this delivery.
    #[must_use]
    pub fn kind(&self) -> String {
        format!("ingress.{}.{}", self.provider, self.event_type)
    }
}

/// Outcome of a republish attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RepublishOutcome {
    /// Appended; carries the assigned global seq.
    Appended { seq: u64 },
    /// This `(provider, delivery_id)` was already republished;
    /// nothing appended. Carries the original seq so the receiver
    /// can answer the redelivery idempotently.
    Duplicate { original_seq: u64 },
}

/// Republishes validated edge deliveries into the sequenced log,
/// deduplicating on `(provider, delivery_id)`.
///
/// The seen-set is in-memory here; wiring that needs dedupe across
/// restarts rebuilds it from the log (delivery ids are recorded in
/// every republished event) — see [`Republisher::rebuild_from_log`].
#[derive(Debug, Default)]
pub struct Republisher {
    seen: BTreeMap<(String, String), u64>,
}

impl Republisher {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Rebuild the dedupe set from a log's ingress events (restart
    /// path). Events without a recorded delivery id are skipped —
    /// they were not republished deliveries.
    #[must_use]
    pub fn rebuild_from_log(log: &SequencedEventLog) -> Self {
        let mut seen = BTreeMap::new();
        for event in log.events() {
            if let (Some(provider), Some(delivery_id)) = (
                event.payload.get("provider").and_then(Value::as_str),
                event.payload.get("delivery_id").and_then(Value::as_str),
            ) {
                seen.insert((provider.to_owned(), delivery_id.to_owned()), event.seq);
            }
        }
        Self { seen }
    }

    /// Append one validated delivery, or report it as a duplicate.
    /// The recorded payload wraps the provider payload with its
    /// provenance envelope; the provider payload itself is nested
    /// untouched under `payload`.
    ///
    /// # Errors
    /// [`IngressError::Log`] if the log refuses the append (nothing
    /// recorded, delivery not marked seen — a retry may succeed).
    pub fn republish(
        &mut self,
        log: &mut SequencedEventLog,
        delivery: &ValidatedIngress,
    ) -> Result<RepublishOutcome, IngressError> {
        let key = (delivery.provider.clone(), delivery.delivery_id.clone());
        if let Some(original_seq) = self.seen.get(&key) {
            return Ok(RepublishOutcome::Duplicate {
                original_seq: *original_seq,
            });
        }
        let provenance = serde_json::to_value(&delivery.provenance)
            .map_err(|e| IngressError::Invalid(format!("provenance serialise: {e}")))?;
        let payload = json!({
            "provider": delivery.provider,
            "event_type": delivery.event_type,
            "delivery_id": delivery.delivery_id,
            "provenance": provenance,
            "payload": delivery.payload,
        });
        let source = format!("ingress:{}", delivery.provider);
        let seq = log
            .append(
                &delivery.stream(),
                &delivery.kind(),
                &delivery.recorded_at,
                &source,
                payload,
            )
            .map_err(IngressError::Log)?
            .seq;
        self.seen.insert(key, seq);
        Ok(RepublishOutcome::Appended { seq })
    }

    /// Deliveries republished (or rebuilt) so far.
    #[must_use]
    pub fn seen_count(&self) -> usize {
        self.seen.len()
    }
}

/// Poller decision for one conditional fetch. Plain data: the
/// poller owns HTTP; this owns the "did anything change" ruling so
/// it is tested once, here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PollDecision {
    /// `ETag` matches the last observation: nothing changed, publish
    /// nothing. (Absence of change is recorded by the poller's own
    /// bookkeeping, not as a log event — the log carries changes.)
    NotModified,
    /// New or changed content: validate and republish it.
    Changed,
}

/// Decide from the previously observed `ETag` and the one just seen.
/// Missing `ETag`s never prove "unchanged": if either side has none,
/// the content is treated as changed and delivery-id dedupe is the
/// safety net.
#[must_use]
pub fn poll_decision(previous_etag: Option<&str>, observed_etag: Option<&str>) -> PollDecision {
    match (previous_etag, observed_etag) {
        (Some(prev), Some(observed)) if prev == observed => PollDecision::NotModified,
        _ => PollDecision::Changed,
    }
}

/// Ingress refusals. Nothing was appended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IngressError {
    /// Delivery or attestation failed validation.
    Invalid(String),
    /// The log refused the append.
    Log(LogError),
}

impl fmt::Display for IngressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(m) => write!(f, "invalid ingress delivery: {m}"),
            Self::Log(e) => write!(f, "ingress republish: {e}"),
        }
    }
}

impl std::error::Error for IngressError {}
