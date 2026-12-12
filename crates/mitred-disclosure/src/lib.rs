//! Disclosure — whitehat report delivery + coordinated disclosure.
//!
//! Purpose: get the report to the RIGHT recipient, under
//! coordinated disclosure, and track the payout. The module
//! covers: report templates, recipient config, coordinated
//! disclosure timelines (embargo, follow-ups), automated sending,
//! and payout tracking as a field — because proving a
//! vulnerability is only half the job; reporting it and getting
//! paid for it is the other half.
//!
//! Credentials (bounty platform API tokens, SMTP passwords) are
//! NEVER stored in config — they come from environment variables
//! at send time. Sending is never automatic without an explicit
//! recipient and channel in `[disclosure]`.
//!
//! Status: SCAFFOLD — not implemented. The shapes below are real
//! design (ported from the Python prototype's disclosure module);
//! sending is not.

#![forbid(unsafe_code)]

use mitred_core::MitredError;
use serde::{Deserialize, Serialize};

/// Coordinated-disclosure status of one report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DisclosureStatus {
    /// Drafted, not yet sent.
    Draft,
    /// Sent to the recipient; embargo clock running.
    Sent,
    /// Recipient acknowledged; fix in progress.
    Acknowledged,
    /// Embargo expired or lifted; public disclosure allowed.
    Disclosed,
    /// Closed without disclosure (e.g. out of scope, duplicate).
    Closed,
}

/// One disclosure: recipient, channel, timeline, payout.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Disclosure {
    /// Report / finding ids covered.
    pub finding_ids: Vec<String>,
    /// Recipient: vendor / program contact.
    pub recipient: String,
    /// Channel: `email` | `hackerone` | `bugcrowd` | `form`.
    pub channel: String,
    /// Current status.
    pub status: DisclosureStatus,
    /// Embargo in days from sending (default 90).
    pub embargo_days: u32,
    /// Follow-up schedule (days after sending).
    pub follow_up_days: Vec<u32>,
    /// Payout tracking: amount received, in the report currency.
    /// `None` means not paid / not yet known — never fabricated.
    pub payout: Option<f64>,
    /// Payout currency (default EUR).
    pub payout_currency: String,
}

/// Send a report to its recipient. Scaffold — not implemented.
///
/// Requires an explicit recipient and channel in `[disclosure]`;
/// credentials come from the environment, never from config.
/// The real sender records the send, starts the embargo clock,
/// and schedules the follow-ups.
pub fn send_report(
    _disclosure: &Disclosure,
    _config: &mitred_config::Config,
) -> Result<DisclosureStatus, MitredError> {
    Err(MitredError::Scaffold(
        "mitred_disclosure::send_report is scaffold-only: delivery not implemented yet",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payout_defaults_to_none_never_fabricated() {
        let disclosure = Disclosure {
            finding_ids: vec!["F-1".to_string()],
            recipient: "security@example.com".to_string(),
            channel: "email".to_string(),
            status: DisclosureStatus::Draft,
            embargo_days: 90,
            follow_up_days: vec![30, 60],
            payout: None,
            payout_currency: "EUR".to_string(),
        };
        assert_eq!(disclosure.status, DisclosureStatus::Draft);
        assert!(disclosure.payout.is_none());
    }

    #[test]
    fn send_report_is_scaffold() {
        let disclosure = Disclosure {
            finding_ids: vec![],
            recipient: String::new(),
            channel: String::new(),
            status: DisclosureStatus::Draft,
            embargo_days: 90,
            follow_up_days: vec![],
            payout: None,
            payout_currency: "EUR".to_string(),
        };
        let toml = "schema_version = 1\n[scope]\nowner = \"Leo\"\n[[scope.targets]]\nkind = \"repo\"\npath = \"/tmp/x\"\n";
        let config: mitred_config::Config = toml::from_str(toml).expect("parses");
        assert!(matches!(
            send_report(&disclosure, &config),
            Err(MitredError::Scaffold(_))
        ));
    }
}
