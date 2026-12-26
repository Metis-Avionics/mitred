//! Evasion surface as detection-gap analysis.
//!
//! OSCP AV evasion, inverted: never bypass tooling. Given a technique
//! and the defensive controls actually present, state what would and
//! would not be seen, D3FEND-mapped, with a calculable gap score.
//! Unknown controls are refused, never assumed present — a defence
//! nobody evidenced is a gap, not a comfort.

use crate::OscpError;

/// Defensive controls mitred can evidence. Closed set: anything else
/// is refused rather than silently scored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Control {
    Edr,
    AvSignature,
    NetworkIds,
    EgressFiltering,
    ApplicationAllowlisting,
    CentralisedLogging,
    Mfa,
    Segmentation,
}

impl Control {
    pub fn parse(name: &str) -> Result<Self, OscpError> {
        Ok(match name.trim().to_ascii_lowercase().as_str() {
            "edr" => Self::Edr,
            "av" | "antivirus" => Self::AvSignature,
            "ids" | "network-ids" => Self::NetworkIds,
            "egress-filtering" => Self::EgressFiltering,
            "allowlisting" => Self::ApplicationAllowlisting,
            "logging" | "siem" => Self::CentralisedLogging,
            "mfa" => Self::Mfa,
            "segmentation" => Self::Segmentation,
            other => {
                return Err(OscpError::Invalid(format!(
                    "unknown control {other:?}: refused, not assumed"
                )));
            }
        })
    }

    /// D3FEND technique this control implements (representative).
    #[must_use]
    pub fn d3fend(self) -> &'static str {
        match self {
            Self::Edr => "D3-PSA (Process Spawn Analysis)",
            Self::AvSignature => "D3-FHRA (File Hash Reputation Analysis)",
            Self::NetworkIds => "D3-NTA (Network Traffic Analysis)",
            Self::EgressFiltering => "D3-OTF (Outbound Traffic Filtering)",
            Self::ApplicationAllowlisting => "D3-EAL (Executable Allowlisting)",
            Self::CentralisedLogging => "D3-ML (Message Logging)",
            Self::Mfa => "D3-MFA (Multi-factor Authentication)",
            Self::Segmentation => "D3-NI (Network Isolation)",
        }
    }
}

/// One technique's detection expectation: which controls would see
/// it. `seen_by` empty means nothing evidenced would see it — the
/// gap is the finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetectionGap {
    pub technique: String,
    pub attack_id: &'static str,
    pub seen_by: Vec<Control>,
    pub missing: Vec<Control>,
    /// 0 (fully seen) .. 100 (invisible to evidenced controls).
    pub gap_score: u32,
}

/// Technique -> controls that would detect it. Small, explicit,
/// extensible; unknown technique refused.
fn expected_detectors(technique: &str) -> Result<(&'static str, &'static [Control]), OscpError> {
    use Control::*;
    Ok(match technique {
        "credential-proof" => ("T1078", &[CentralisedLogging, Mfa][..]),
        "service-discovery" => ("T1046", &[NetworkIds, CentralisedLogging][..]),
        "content-discovery" => ("T1083", &[NetworkIds, CentralisedLogging][..]),
        "identity-path-abuse" => ("T1078.002", &[CentralisedLogging, Mfa, Segmentation][..]),
        "pivot-reachability" => ("T1021", &[Segmentation, NetworkIds, EgressFiltering][..]),
        "web-exploitation" => ("T1190", &[NetworkIds, CentralisedLogging, Edr][..]),
        "payload-execution" => ("T1204", &[Edr, AvSignature, ApplicationAllowlisting][..]),
        other => {
            return Err(OscpError::Invalid(format!(
                "unknown technique {other:?}: refused, not scored"
            )));
        }
    })
}

/// Analyse detection gap for a technique given evidenced controls.
pub fn analyse(technique: &str, present: &[Control]) -> Result<DetectionGap, OscpError> {
    let (attack_id, expected) = expected_detectors(technique)?;
    let seen_by: Vec<Control> = expected
        .iter()
        .copied()
        .filter(|c| present.contains(c))
        .collect();
    let missing: Vec<Control> = expected
        .iter()
        .copied()
        .filter(|c| !present.contains(c))
        .collect();
    let gap_score = if expected.is_empty() {
        100
    } else {
        (missing.len() as u32 * 100) / expected.len() as u32
    };
    Ok(DetectionGap {
        technique: technique.to_string(),
        attack_id,
        seen_by,
        missing,
        gap_score,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gap_scored_from_evidenced_controls_only() {
        let gap = analyse("payload-execution", &[Control::AvSignature]).unwrap();
        assert_eq!(gap.seen_by, [Control::AvSignature]);
        assert_eq!(gap.missing.len(), 2);
        assert_eq!(gap.gap_score, 66);
        let blind = analyse("payload-execution", &[]).unwrap();
        assert_eq!(blind.gap_score, 100);
        let seen = analyse(
            "payload-execution",
            &[
                Control::Edr,
                Control::AvSignature,
                Control::ApplicationAllowlisting,
            ],
        )
        .unwrap();
        assert_eq!(seen.gap_score, 0);
    }

    #[test]
    fn unknown_control_and_technique_refused() {
        assert!(Control::parse("magic-waf").is_err());
        assert!(analyse("zero-day-magic", &[]).is_err());
    }

    #[test]
    fn every_control_d3fend_mapped() {
        for c in [
            Control::Edr,
            Control::AvSignature,
            Control::NetworkIds,
            Control::EgressFiltering,
            Control::ApplicationAllowlisting,
            Control::CentralisedLogging,
            Control::Mfa,
            Control::Segmentation,
        ] {
            assert!(c.d3fend().starts_with("D3-"), "{c:?} unmapped");
        }
    }
}
