//! Prior adjustment + probe selection for the Bayesian eval loop.
//!
//! A candidate finding is a hypothesis; known-vulnerability intel
//! is prior evidence about it. [`lookup`] answers one question —
//! "what does the intel snapshot say about this CVE / weakness
//! class / product?" — with a verdict, a structured
//! [`PriorAdjustment`], and a probe suggestion for the verification
//! layer.
//!
//! # Match basis: anchoring, or the verdict is capped
//!
//! The 2026-12-18 adversarial dogfood campaign ran this module over
//! live feeds and found the false-positive shapes that corrupt
//! priors if matching is a naive OR across terms
//! (`CAMPAIGN-INTEL-2026-12-18.md` §4): a CWE-only query returned
//! `KnownExploited` from *unrelated products'* KEV entries carrying
//! that CWE, and a product-substring query returned
//! `KnownExploited` from a namesake/version-blind hit (Heartbleed
//! for a modern vendored OpenSSL). The semantics here are therefore
//! anchored per record — evidence from different records never
//! combines to manufacture an anchor:
//!
//! | Basis ([`MatchBasis`]) | Same-record evidence | Verdict ceiling |
//! |---|---|---|
//! | `ExactCve` | record CVE id == query CVE id | uncapped |
//! | `ProductAndClass` | product token match **and** CWE on the same record | uncapped, delta halved (version-blind) |
//! | `ProductOnly` | product token match, no CWE anchor on that record | capped at `KnownVuln` |
//! | `ClassOnly` | CWE on the record, no product/CVE anchor | capped at `KnownVuln`, weakest delta |
//!
//! Consequences, deliberately:
//! - A CWE-only match can never yield `KnownExploited` /
//!   `ExploitAvailable` precedence or a known-exploit probe: other
//!   products being exploited via this weakness class is weak
//!   class-prevalence evidence, not evidence about this candidate.
//! - A product match alone can never yield `KnownExploited` /
//!   `ExploitAvailable`: product labels are namesake-prone and the
//!   snapshot carries no affected-version ranges, so applicability
//!   to the candidate's version is unverified. Product + CWE on the
//!   *same* record anchors the class to the product and may carry
//!   full precedence, still halved and labelled version-blind.
//! - An exact CVE match retains full precedence and full delta.
//! - Records whose raw KEV/exploit status was capped are named in
//!   [`IntelAssessment::capped_record_ids`] so the suppression is
//!   auditable, never silent.
//!
//! Product matching is token-anchored, not arbitrary substring: the
//! needle must start a token in the affected-product label (start
//! of label or after a non-alphanumeric) and end at a token end, a
//! separator, or a version-digit suffix (`log4j` matches `Log4j2`;
//! `axum` does not match `Maxum`, `sqlx` does not match `SQLXML`).
//!
//! Every rationale names the match basis/scope and the snapshot's
//! provenance/scope (sources, origins, recorded-at, feed versions,
//! input hashes where available), because a merged snapshot is only
//! as broad as its ingests: absence from a Directus-scoped NVD/OSV
//! slice plus complete KEV/Exploit-DB catalogues is not full-feed
//! absence, and the rationale must say so before a `NoMatch` delta
//! is trusted automatically.
//!
//! **`NoMatch` is explicit evidence, not an error and not a
//! clearance.** Absence from the snapshot's ingests lowers the
//! known-exploit prior and raises novelty weight: the candidate
//! stays an unverified node in the graph, unknown labelled unknown,
//! and the eval loop should spend exploration budget on it rather
//! than treating silence as safety. The one exception is an empty
//! snapshot: absence from an empty evidence base is not evidence,
//! so the adjustment is zero and the rationale says so.
//!
//! All constants are **UNCALIBRATED**: conservative, documented
//! placeholders chosen so ordering is sane (KEV > exploit-indexed >
//! known-vuln > no-match; exact > anchored > product-only >
//! class-only) and magnitudes are modest in log-odds terms. They
//! must be calibrated against verification outcomes (Brier/log-loss
//! over the loop's own history) before any number here is quoted as
//! a probability. Nothing in this module turns a candidate into a
//! verified finding; only the verification layer does that.

use std::collections::BTreeMap;

use crate::error::IntelError;
use crate::record::{Snapshot, normalize_cve_id, normalize_cwe_id};

/// UNCALIBRATED log-odds delta for a KEV-listed (known-exploited)
/// match. Strongest intel signal available. Reachable only via an
/// anchored match (exact CVE, or product+CWE on the same record).
pub const LOG_ODDS_KNOWN_EXPLOITED: f64 = 2.0;
/// UNCALIBRATED log-odds delta when a public exploit is indexed
/// but in-the-wild use is not confirmed. Anchored matches only.
pub const LOG_ODDS_EXPLOIT_AVAILABLE: f64 = 1.2;
/// UNCALIBRATED log-odds delta for a known vulnerability with no
/// indexed exploit; also the ceiling base for unanchored matches.
pub const LOG_ODDS_KNOWN_VULN: f64 = 0.6;
/// UNCALIBRATED log-odds delta for `NoMatch` against a non-empty
/// snapshot: absence lowers the known-exploit prior.
pub const LOG_ODDS_NO_MATCH: f64 = -0.7;
/// UNCALIBRATED factor applied when the match is anchored by
/// product+CWE rather than exact CVE id, and for product-only
/// matches (against the capped `KnownVuln` base): product evidence
/// is version-blind, so it is weaker than identity evidence.
pub const CLASS_MATCH_FACTOR: f64 = 0.5;
/// UNCALIBRATED factor for class-only (CWE, cross-product,
/// unanchored) matches, against the capped `KnownVuln` base: the
/// weakest positive signal this module emits.
pub const UNANCHORED_CLASS_FACTOR: f64 = 0.25;

/// What the intel snapshot says about a candidate, after anchoring
/// caps (see module docs). Precedence when several records match:
/// `KnownExploited` > `ExploitAvailable` > `KnownVuln` > `NoMatch`,
/// where unanchored records contribute at most `KnownVuln`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum IntelVerdict {
    /// No matching record. Explicit evidence (see module docs):
    /// lower known-exploit prior, higher novelty, candidate remains
    /// unverified — unknown labelled unknown.
    NoMatch,
    /// A matching vulnerability is known; no indexed exploit and
    /// no confirmed in-the-wild exploitation — or an unanchored
    /// match capped to this level (see `match_basis`).
    KnownVuln,
    /// A public exploit is indexed for an anchored matching
    /// vulnerability.
    ExploitAvailable,
    /// CISA KEV lists an anchored matching vulnerability:
    /// exploitation in the wild is confirmed for that record.
    KnownExploited,
}

/// How the records that determined the verdict matched the query.
/// Ordered weakest → strongest. `ExactCve` and `ProductAndClass`
/// are *anchored* (full verdict precedence); `ProductOnly` and
/// `ClassOnly` are *unanchored* (capped at `KnownVuln`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum MatchBasis {
    /// CWE matched on records with no product/CVE anchor:
    /// cross-product class prevalence only.
    ClassOnly,
    /// Product token matched with no CWE anchor on that record:
    /// namesake-prone and version-blind.
    ProductOnly,
    /// Product token and CWE matched on the same record: the
    /// weakness class is anchored to the product (still
    /// version-blind; no affected-range check exists).
    ProductAndClass,
    /// Record CVE id equals the query CVE id: identity evidence.
    ExactCve,
}

impl MatchBasis {
    /// Stable kebab-case label for artifacts and rationales.
    pub fn as_str(self) -> &'static str {
        match self {
            MatchBasis::ClassOnly => "class-only",
            MatchBasis::ProductOnly => "product-only",
            MatchBasis::ProductAndClass => "product+cwe-anchored",
            MatchBasis::ExactCve => "exact-cve",
        }
    }

    /// True when this basis may carry `KnownExploited` /
    /// `ExploitAvailable` precedence and known-exploit probes.
    pub fn is_anchored(self) -> bool {
        matches!(self, MatchBasis::ProductAndClass | MatchBasis::ExactCve)
    }
}

/// Structured prior adjustment for the eval loop. All values
/// UNCALIBRATED (see module docs).
#[derive(Debug, Clone, PartialEq)]
pub struct PriorAdjustment {
    /// Additive delta in log-odds space for the hypothesis
    /// "this candidate is a real, exploitable vulnerability".
    pub known_exploit_log_odds_delta: f64,
    /// 0.0..=1.0 weight for exploration/novelty budgeting: high
    /// when intel is silent (the candidate may be genuinely new),
    /// low when intel already explains it.
    pub novelty_weight: f64,
    /// Human-readable justification naming the verdict, match
    /// basis/scope, any capped records, and the snapshot
    /// provenance/scope. Suitable for the readout; never a
    /// probability.
    pub rationale: String,
}

/// Suggested next probe for the verification layer. Derived from
/// the *capped* verdict, so unanchored matches never suggest a
/// known-exploit probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeSuggestion {
    /// Anchored KEV match: prioritise differential verification
    /// against the oracle; treat as regression-gate material.
    KnownExploitRegression,
    /// Anchored exploit-indexed match: verify exploitability
    /// preconditions (version/config reachability) against the
    /// oracle. Proof, not harm: no exploit execution against
    /// anything but loopback fixtures.
    ExploitPreconditionCheck,
    /// Known vuln (or capped unanchored signal), no anchored
    /// exploit: standard candidate verification.
    KnownVulnVerification,
    /// No intel match: novelty exploration — the candidate is
    /// unverified and unknown; spend differential-testing budget.
    NoveltyExploration,
}

/// Query terms for [`lookup`]. At least one must be present.
/// Supplying product **and** CWE is how a caller anchors a class
/// signal to a product; supplying CWE alone is explicitly a
/// cross-product class query and is capped accordingly.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IntelQuery {
    /// Exact CVE id.
    pub cve_id: Option<String>,
    /// Weakness class, `CWE-<n>`.
    pub cwe_id: Option<String>,
    /// Product string, matched case-insensitively as a
    /// token-anchored term in affected-product labels (see module
    /// docs; matched record ids are returned so the caller can
    /// judge namesakes).
    pub product: Option<String>,
}

impl IntelQuery {
    /// Query by exact CVE id.
    pub fn by_cve(cve_id: &str) -> Self {
        IntelQuery {
            cve_id: Some(cve_id.to_string()),
            ..Default::default()
        }
    }

    /// Query by weakness class (cross-product; capped — see module
    /// docs). Prefer also setting `product` to anchor the class.
    pub fn by_cwe(cwe_id: &str) -> Self {
        IntelQuery {
            cwe_id: Some(cwe_id.to_string()),
            ..Default::default()
        }
    }

    /// Query by product token (unanchored alone; capped — see
    /// module docs). Prefer also setting `cwe_id` to anchor.
    pub fn by_product(product: &str) -> Self {
        IntelQuery {
            product: Some(product.to_string()),
            ..Default::default()
        }
    }
}

/// Full answer to an intel lookup.
#[derive(Debug, Clone, PartialEq)]
pub struct IntelAssessment {
    /// Verdict after anchoring caps (precedence-ordered, see
    /// [`IntelVerdict`]).
    pub verdict: IntelVerdict,
    /// Primary ids of every matching record, sorted. Empty iff
    /// `NoMatch`. Includes capped records; see
    /// `capped_record_ids`.
    pub matched_record_ids: Vec<String>,
    /// Basis of the records that determined the verdict and delta
    /// (strongest basis among records attaining the verdict).
    /// `None` iff `NoMatch`.
    pub match_basis: Option<MatchBasis>,
    /// Primary ids of the records that determined the verdict at
    /// `match_basis`, sorted. Empty iff `NoMatch`.
    pub basis_record_ids: Vec<String>,
    /// Matching records whose raw KEV/exploit status was capped to
    /// `KnownVuln` because the match was unanchored (class-only or
    /// product-only). Their presence does **not** establish known
    /// exploitation or exploit availability for this candidate.
    pub capped_record_ids: Vec<String>,
    /// True when an exact CVE-id match contributed. Retained for
    /// API compatibility; `match_basis` is the precise signal (an
    /// exact match can coexist with a stronger anchored verdict
    /// from another record).
    pub exact_cve_match: bool,
    /// Prior adjustment for the eval loop (UNCALIBRATED).
    pub prior: PriorAdjustment,
    /// Suggested probe for the verification layer.
    pub probe: ProbeSuggestion,
}

/// Token-anchored product match: `needle` (already lowercased)
/// must occur in `label` starting a token (label start or after a
/// non-alphanumeric) and ending at the label end, before a
/// non-alphanumeric, or before a version-digit suffix. This keeps
/// `log4j` → `Apache Log4j2` and `directus` → `@directus/api`
/// while refusing namesake substrings (`axum` in `Maxum`, `sqlx`
/// in `SQLXML`, `deno` in `phpDenora`).
fn product_label_matches(label: &str, needle: &str) -> bool {
    let label = label.to_ascii_lowercase();
    let bytes = label.as_bytes();
    let mut start = 0;
    while let Some(rel) = label[start..].find(needle) {
        let i = start + rel;
        let j = i + needle.len();
        let before_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
        let after_ok =
            j == bytes.len() || !bytes[j].is_ascii_alphanumeric() || bytes[j].is_ascii_digit();
        if before_ok && after_ok {
            return true;
        }
        start = i + 1;
    }
    false
}

/// Raw (pre-cap) verdict a record carries on its own flags.
fn record_verdict(known_exploited: bool, exploit_available: bool) -> IntelVerdict {
    if known_exploited {
        IntelVerdict::KnownExploited
    } else if exploit_available {
        IntelVerdict::ExploitAvailable
    } else {
        IntelVerdict::KnownVuln
    }
}

/// UNCALIBRATED (delta, novelty, probe) for an effective verdict
/// at a given basis. Unanchored bases only ever reach `KnownVuln`
/// here (capped in [`lookup`]).
fn adjustment_for(
    verdict: IntelVerdict,
    basis: MatchBasis,
) -> (f64, f64, ProbeSuggestion, &'static str) {
    match (verdict, basis) {
        (IntelVerdict::KnownExploited, MatchBasis::ExactCve) => (
            LOG_ODDS_KNOWN_EXPLOITED,
            0.1,
            ProbeSuggestion::KnownExploitRegression,
            "KnownExploited (CISA KEV: in-the-wild exploitation confirmed for this CVE)",
        ),
        (IntelVerdict::KnownExploited, MatchBasis::ProductAndClass) => (
            LOG_ODDS_KNOWN_EXPLOITED * CLASS_MATCH_FACTOR,
            0.2,
            ProbeSuggestion::KnownExploitRegression,
            "KnownExploited (CISA KEV record anchored by product+CWE on the same record; \
             version applicability unverified, delta halved)",
        ),
        (IntelVerdict::ExploitAvailable, MatchBasis::ExactCve) => (
            LOG_ODDS_EXPLOIT_AVAILABLE,
            0.25,
            ProbeSuggestion::ExploitPreconditionCheck,
            "ExploitAvailable (public exploit indexed for this CVE; in-the-wild use not confirmed)",
        ),
        (IntelVerdict::ExploitAvailable, MatchBasis::ProductAndClass) => (
            LOG_ODDS_EXPLOIT_AVAILABLE * CLASS_MATCH_FACTOR,
            0.35,
            ProbeSuggestion::ExploitPreconditionCheck,
            "ExploitAvailable (exploit-indexed record anchored by product+CWE on the same \
             record; version applicability unverified, delta halved)",
        ),
        (IntelVerdict::KnownVuln, MatchBasis::ExactCve) => (
            LOG_ODDS_KNOWN_VULN,
            0.4,
            ProbeSuggestion::KnownVulnVerification,
            "KnownVuln (known vulnerability for this CVE; no indexed exploit)",
        ),
        (IntelVerdict::KnownVuln, MatchBasis::ProductAndClass) => (
            LOG_ODDS_KNOWN_VULN * CLASS_MATCH_FACTOR,
            0.45,
            ProbeSuggestion::KnownVulnVerification,
            "KnownVuln (record anchored by product+CWE on the same record; version \
             applicability unverified, delta halved)",
        ),
        (IntelVerdict::KnownVuln, MatchBasis::ProductOnly) => (
            LOG_ODDS_KNOWN_VULN * CLASS_MATCH_FACTOR,
            0.55,
            ProbeSuggestion::KnownVulnVerification,
            "KnownVuln (product-only match, unanchored and version-blind: capped below \
             known-exploit precedence, delta halved)",
        ),
        (IntelVerdict::KnownVuln, MatchBasis::ClassOnly) => (
            LOG_ODDS_KNOWN_VULN * UNANCHORED_CLASS_FACTOR,
            0.7,
            ProbeSuggestion::KnownVulnVerification,
            "KnownVuln (class-only match, cross-product and unanchored: weakest signal, \
             capped below known-exploit precedence)",
        ),
        // Unreachable by construction: unanchored records are capped
        // to KnownVuln in lookup, and NoMatch is handled there.
        _ => (0.0, 1.0, ProbeSuggestion::NoveltyExploration, "NoMatch"),
    }
}

/// Snapshot provenance/scope summary for rationales. Lists source
/// counts plus up to eight ingests verbatim (source, origin,
/// recorded-at, feed version, short input hash); beyond that the
/// remainder is counted, not silently dropped.
fn snapshot_scope(snapshot: &Snapshot) -> String {
    if snapshot.records.is_empty() && snapshot.provenances.is_empty() {
        return "snapshot scope: EMPTY (0 records, 0 ingests)".to_string();
    }
    if snapshot.provenances.is_empty() {
        return format!(
            "snapshot scope: {} record(s), provenance UNAVAILABLE (hand-built snapshot; \
             ingest scope unknown, treat absence/match scope as unknown)",
            snapshot.records.len()
        );
    }
    let mut by_source: BTreeMap<&str, usize> = BTreeMap::new();
    for p in &snapshot.provenances {
        *by_source.entry(p.source.as_str()).or_default() += 1;
    }
    let sources = by_source
        .iter()
        .map(|(s, n)| format!("{s}×{n}"))
        .collect::<Vec<_>>()
        .join(", ");
    let listed = snapshot
        .provenances
        .iter()
        .take(8)
        .map(|p| {
            let feed = p
                .feed_version
                .as_deref()
                .map(|v| format!(", feed_version={v}"))
                .unwrap_or_default();
            let sha: String = p.sha256_hex.chars().take(12).collect();
            format!(
                "[{} origin={} recorded_at={}{} sha256={}…]",
                p.source.as_str(),
                p.origin_label,
                p.recorded_at,
                feed,
                sha
            )
        })
        .collect::<Vec<_>>()
        .join(" ");
    let remainder = if snapshot.provenances.len() > 8 {
        format!(
            " (+{} more ingest(s) not listed)",
            snapshot.provenances.len() - 8
        )
    } else {
        String::new()
    };
    format!(
        "snapshot scope: {} record(s) from {} ingest(s) ({sources}) {listed}{remainder}; \
         match/absence is only within these ingests — a scoped ingest (e.g. a \
         product-scoped NVD/OSV query) is not full-catalogue coverage",
        snapshot.records.len(),
        snapshot.provenances.len()
    )
}

/// Look a candidate up in the snapshot.
///
/// Each record's basis is computed from the terms it matches
/// (module docs): exact CVE and same-record product+CWE are
/// anchored and carry full verdict precedence; product-only and
/// class-only records are capped at `KnownVuln` and can never
/// suggest a known-exploit probe. Evidence split across records
/// (product on one, CWE on another) does not anchor. Malformed
/// CVE/CWE terms and empty queries are typed errors, never silent
/// `NoMatch` — a typo must not masquerade as absence of evidence.
pub fn lookup(snapshot: &Snapshot, query: &IntelQuery) -> Result<IntelAssessment, IntelError> {
    let cve = match &query.cve_id {
        Some(raw) => Some(
            normalize_cve_id(raw)
                .ok_or_else(|| IntelError::InvalidQuery(format!("malformed CVE id {raw:?}")))?,
        ),
        None => None,
    };
    let cwe = match &query.cwe_id {
        Some(raw) => Some(
            normalize_cwe_id(raw)
                .ok_or_else(|| IntelError::InvalidQuery(format!("malformed CWE id {raw:?}")))?,
        ),
        None => None,
    };
    let product = match &query.product {
        Some(raw) if !raw.trim().is_empty() => Some(raw.trim().to_ascii_lowercase()),
        Some(_) => {
            return Err(IntelError::InvalidQuery(
                "product term is empty".to_string(),
            ));
        }
        None => None,
    };
    if cve.is_none() && cwe.is_none() && product.is_none() {
        return Err(IntelError::EmptyQuery);
    }
    let query_scope = format!(
        "query scope: cve={} cwe={} product={}",
        cve.as_deref().unwrap_or("<none>"),
        cwe.as_deref().unwrap_or("<none>"),
        product.as_deref().unwrap_or("<none>")
    );
    let scope = snapshot_scope(snapshot);

    // Per matched record: (effective verdict after cap, basis, id).
    let mut matched: Vec<(IntelVerdict, MatchBasis, String)> = Vec::new();
    let mut capped_record_ids: Vec<String> = Vec::new();
    let mut exact_cve_match = false;
    for record in &snapshot.records {
        let cve_hit = cve.is_some() && record.cve_id == cve;
        let cwe_hit = cwe.as_ref().is_some_and(|cwe| record.cwe_ids.contains(cwe));
        let product_hit = product.as_ref().is_some_and(|needle| {
            record
                .affected_products
                .iter()
                .any(|label| product_label_matches(label, needle))
        });
        if !(cve_hit || cwe_hit || product_hit) {
            continue;
        }
        exact_cve_match |= cve_hit;
        let basis = if cve_hit {
            MatchBasis::ExactCve
        } else if product_hit && cwe_hit {
            MatchBasis::ProductAndClass
        } else if product_hit {
            MatchBasis::ProductOnly
        } else {
            MatchBasis::ClassOnly
        };
        let raw = record_verdict(record.known_exploited, record.exploit_available);
        let effective = if basis.is_anchored() {
            raw
        } else {
            raw.min(IntelVerdict::KnownVuln)
        };
        if effective < raw {
            capped_record_ids.push(record.primary_id.clone());
        }
        matched.push((effective, basis, record.primary_id.clone()));
    }
    let mut matched_record_ids: Vec<String> = matched.iter().map(|(_, _, id)| id.clone()).collect();
    matched_record_ids.sort();
    capped_record_ids.sort();
    capped_record_ids.dedup();

    if matched.is_empty() {
        let (delta, novelty, rationale) = if snapshot.records.is_empty() {
            (
                0.0,
                1.0,
                format!(
                    "NoMatch against an EMPTY intel snapshot: absence from an empty \
                     evidence base is not evidence; prior unchanged, candidate remains \
                     unverified (unknown labelled unknown). {query_scope}; {scope}. \
                     UNCALIBRATED."
                ),
            )
        } else {
            (
                LOG_ODDS_NO_MATCH,
                0.8,
                format!(
                    "NoMatch: no record matched on any basis (exact-cve / \
                     product+cwe-anchored / product-only / class-only); \
                     known-exploit prior lowered and novelty raised within the \
                     snapshot scope below; candidate stays an unverified node — \
                     unknown labelled unknown, not cleared. {query_scope}; {scope}. \
                     UNCALIBRATED."
                ),
            )
        };
        return Ok(IntelAssessment {
            verdict: IntelVerdict::NoMatch,
            matched_record_ids,
            match_basis: None,
            basis_record_ids: Vec::new(),
            capped_record_ids,
            exact_cve_match,
            prior: PriorAdjustment {
                known_exploit_log_odds_delta: delta,
                novelty_weight: novelty,
                rationale,
            },
            probe: ProbeSuggestion::NoveltyExploration,
        });
    }

    let verdict = matched.iter().map(|(v, _, _)| *v).max().expect("non-empty");
    // Strongest basis among records attaining the verdict decides
    // delta/novelty/probe; weaker-basis records at the same verdict
    // are matched evidence, not the basis.
    let basis = matched
        .iter()
        .filter(|(v, _, _)| *v == verdict)
        .map(|(_, b, _)| *b)
        .max()
        .expect("verdict attained");
    let mut basis_record_ids: Vec<String> = matched
        .iter()
        .filter(|(v, b, _)| *v == verdict && *b == basis)
        .map(|(_, _, id)| id.clone())
        .collect();
    basis_record_ids.sort();
    basis_record_ids.dedup();

    let (delta, novelty, probe, label) = adjustment_for(verdict, basis);
    let capped_note = if capped_record_ids.is_empty() {
        String::new()
    } else {
        format!(
            " {} matched record(s) carry KEV/exploit status but were CAPPED to KnownVuln \
             because their match was unanchored ({}); they do not establish known \
             exploitation or exploit availability for this candidate.",
            capped_record_ids.len(),
            capped_record_ids.join(", ")
        )
    };
    let cve_note = if cve.is_some() && !exact_cve_match {
        " The supplied CVE id had NO exact match; this verdict is not evidence about \
         that CVE."
    } else {
        ""
    };
    let rationale = format!(
        "{label}; match basis={} ({} basis record(s): {}; {} matched record(s) total).\
         {capped_note}{cve_note} {query_scope}; {scope}. UNCALIBRATED.",
        basis.as_str(),
        basis_record_ids.len(),
        basis_record_ids.join(", "),
        matched_record_ids.len(),
    );
    Ok(IntelAssessment {
        verdict,
        matched_record_ids,
        match_basis: Some(basis),
        basis_record_ids,
        capped_record_ids,
        exact_cve_match,
        prior: PriorAdjustment {
            known_exploit_log_odds_delta: delta,
            novelty_weight: novelty,
            rationale,
        },
        probe,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kev::parse_kev;
    use crate::record::{Ingest, IntelRecord, Provenance, Source};
    use std::collections::BTreeSet;

    const AT: &str = "2026-12-18T00:56:14Z";

    fn kev_snapshot() -> Snapshot {
        let ingest = parse_kev(
            include_bytes!("../fixtures/kev-excerpt.json"),
            "fixture:excerpt of live KEV feed fetched 2026-12-18",
            AT,
        )
        .expect("fixture parses");
        Snapshot::from_ingests(vec![ingest])
    }

    /// Synthetic record for precise false-positive shapes.
    fn record(
        id: &str,
        product: &str,
        cwes: &[&str],
        known_exploited: bool,
        exploit_available: bool,
    ) -> IntelRecord {
        let mut r = IntelRecord::new(id.to_string(), normalize_cve_id(id), Source::CisaKev);
        r.affected_products = BTreeSet::from([product.to_string()]);
        r.cwe_ids = cwes.iter().map(|c| c.to_string()).collect();
        r.known_exploited = known_exploited;
        r.exploit_available = exploit_available;
        r
    }

    fn synthetic(records: Vec<IntelRecord>) -> Snapshot {
        Snapshot {
            records,
            provenances: vec![
                Provenance::new(
                    Source::CisaKev,
                    "fixture:SAMPLE synthetic campaign-shape snapshot",
                    AT,
                    Some("2026.12.17".to_string()),
                    b"synthetic",
                )
                .expect("provenance"),
            ],
            ..Default::default()
        }
    }

    #[test]
    fn kev_verdict_known_exploited_exact_cve() {
        let snapshot = kev_snapshot();
        let assessment =
            lookup(&snapshot, &IntelQuery::by_cve("CVE-2021-44228")).expect("lookup succeeds");
        assert_eq!(assessment.verdict, IntelVerdict::KnownExploited);
        assert_eq!(assessment.match_basis, Some(MatchBasis::ExactCve));
        assert!(assessment.exact_cve_match);
        assert!(assessment.capped_record_ids.is_empty());
        assert_eq!(
            assessment.prior.known_exploit_log_odds_delta,
            LOG_ODDS_KNOWN_EXPLOITED
        );
        assert_eq!(assessment.probe, ProbeSuggestion::KnownExploitRegression);
        assert!(assessment.prior.rationale.contains("UNCALIBRATED"));
        assert!(assessment.prior.rationale.contains("match basis=exact-cve"));
    }

    #[test]
    fn nomatch_verdict_is_explicit_evidence_with_scope() {
        let snapshot = kev_snapshot();
        let assessment =
            lookup(&snapshot, &IntelQuery::by_cve("CVE-1999-0001")).expect("lookup succeeds");
        assert_eq!(assessment.verdict, IntelVerdict::NoMatch);
        assert_eq!(assessment.match_basis, None);
        assert!(assessment.matched_record_ids.is_empty());
        // Absence lowers the known-exploit prior and raises novelty;
        // the candidate is NOT cleared.
        assert!(assessment.prior.known_exploit_log_odds_delta < 0.0);
        assert!(assessment.prior.novelty_weight >= 0.8);
        let r = &assessment.prior.rationale;
        assert!(r.contains("unknown labelled unknown"), "{r}");
        assert!(r.contains("not cleared"), "{r}");
        // Provenance/scope travels with the NoMatch (campaign §4.5).
        assert!(r.contains("cisa-kev"), "{r}");
        assert!(r.contains("fixture:excerpt of live KEV feed"), "{r}");
        assert!(r.contains("feed_version=2026.12.17"), "{r}");
        assert!(r.contains("not full-catalogue coverage"), "{r}");
        assert_eq!(assessment.probe, ProbeSuggestion::NoveltyExploration);
    }

    #[test]
    fn empty_snapshot_nomatch_is_not_evidence() {
        let snapshot = Snapshot::default();
        let assessment =
            lookup(&snapshot, &IntelQuery::by_cwe("CWE-862")).expect("lookup succeeds");
        assert_eq!(assessment.verdict, IntelVerdict::NoMatch);
        assert_eq!(assessment.prior.known_exploit_log_odds_delta, 0.0);
        assert_eq!(assessment.prior.novelty_weight, 1.0);
        assert!(assessment.prior.rationale.contains("EMPTY"));
    }

    /// Campaign §4.1 shape: CWE-502 sits on the Log4Shell KEV entry.
    /// A CWE-only query must NOT inherit KnownExploited or the
    /// known-exploit probe from that unrelated product.
    #[test]
    fn cwe_only_kev_match_is_capped_cross_product() {
        let snapshot = kev_snapshot();
        let assessment =
            lookup(&snapshot, &IntelQuery::by_cwe("CWE-502")).expect("lookup succeeds");
        assert_eq!(assessment.verdict, IntelVerdict::KnownVuln);
        assert_eq!(assessment.match_basis, Some(MatchBasis::ClassOnly));
        assert!(!assessment.exact_cve_match);
        assert_eq!(
            assessment.capped_record_ids,
            vec!["CVE-2021-44228".to_string()]
        );
        assert_eq!(
            assessment.prior.known_exploit_log_odds_delta,
            LOG_ODDS_KNOWN_VULN * UNANCHORED_CLASS_FACTOR
        );
        assert_eq!(assessment.probe, ProbeSuggestion::KnownVulnVerification);
        let r = &assessment.prior.rationale;
        assert!(r.contains("class-only"), "{r}");
        assert!(r.contains("CAPPED"), "{r}");
        assert!(r.contains("do not establish known exploitation"), "{r}");
    }

    /// CWE-only over an exploit-indexed record: capped below
    /// ExploitAvailable too, no exploit-precondition probe.
    #[test]
    fn cwe_only_exploit_available_match_is_capped() {
        let snapshot = synthetic(vec![record(
            "CVE-2020-11111",
            "OtherVendor OtherProduct",
            &["CWE-862"],
            false,
            true,
        )]);
        let assessment =
            lookup(&snapshot, &IntelQuery::by_cwe("CWE-862")).expect("lookup succeeds");
        assert_eq!(assessment.verdict, IntelVerdict::KnownVuln);
        assert_eq!(assessment.match_basis, Some(MatchBasis::ClassOnly));
        assert_eq!(assessment.probe, ProbeSuggestion::KnownVulnVerification);
        assert_eq!(assessment.capped_record_ids.len(), 1);
    }

    /// Campaign §4.2 shape: product-only "openssl" hitting a
    /// Heartbleed-shaped KEV record must not yield KnownExploited
    /// for a modern vendored OpenSSL candidate.
    #[test]
    fn product_only_known_exploited_namesake_is_capped() {
        let snapshot = synthetic(vec![record(
            "CVE-2014-0160",
            "OpenSSL OpenSSL",
            &["CWE-125"],
            true,
            true,
        )]);
        let assessment =
            lookup(&snapshot, &IntelQuery::by_product("openssl")).expect("lookup succeeds");
        assert_eq!(assessment.verdict, IntelVerdict::KnownVuln);
        assert_eq!(assessment.match_basis, Some(MatchBasis::ProductOnly));
        assert_eq!(
            assessment.prior.known_exploit_log_odds_delta,
            LOG_ODDS_KNOWN_VULN * CLASS_MATCH_FACTOR
        );
        assert_eq!(assessment.probe, ProbeSuggestion::KnownVulnVerification);
        assert_eq!(
            assessment.capped_record_ids,
            vec!["CVE-2014-0160".to_string()]
        );
        assert!(assessment.prior.rationale.contains("version-blind"));
    }

    /// Product+CWE on the same record anchors: full precedence,
    /// halved delta, known-exploit probe — labelled version-blind.
    #[test]
    fn product_plus_cwe_same_record_anchors_known_exploited() {
        let snapshot = kev_snapshot();
        let query = IntelQuery {
            cve_id: None,
            cwe_id: Some("CWE-502".into()),
            product: Some("log4j".into()),
        };
        let assessment = lookup(&snapshot, &query).expect("lookup succeeds");
        assert_eq!(assessment.verdict, IntelVerdict::KnownExploited);
        assert_eq!(assessment.match_basis, Some(MatchBasis::ProductAndClass));
        assert_eq!(
            assessment.basis_record_ids,
            vec!["CVE-2021-44228".to_string()]
        );
        assert!(assessment.capped_record_ids.is_empty());
        assert_eq!(
            assessment.prior.known_exploit_log_odds_delta,
            LOG_ODDS_KNOWN_EXPLOITED * CLASS_MATCH_FACTOR
        );
        assert_eq!(assessment.probe, ProbeSuggestion::KnownExploitRegression);
        assert!(
            assessment
                .prior
                .rationale
                .contains("version applicability unverified")
        );
    }

    /// Anchored exploit-available retains its probe (product+CWE).
    #[test]
    fn product_plus_cwe_anchors_exploit_available() {
        let snapshot = synthetic(vec![record(
            "CVE-2020-22222",
            "Directus Directus",
            &["CWE-863"],
            false,
            true,
        )]);
        let query = IntelQuery {
            cve_id: None,
            cwe_id: Some("CWE-863".into()),
            product: Some("directus".into()),
        };
        let assessment = lookup(&snapshot, &query).expect("lookup succeeds");
        assert_eq!(assessment.verdict, IntelVerdict::ExploitAvailable);
        assert_eq!(assessment.probe, ProbeSuggestion::ExploitPreconditionCheck);
    }

    /// Split evidence never anchors: product on one KEV record,
    /// CWE on another KEV record ⇒ both capped, no precedence.
    #[test]
    fn product_and_cwe_on_different_records_do_not_anchor() {
        let snapshot = synthetic(vec![
            record(
                "CVE-2020-33333",
                "Directus Directus",
                &["CWE-79"],
                true,
                false,
            ),
            record(
                "CVE-2020-44444",
                "OtherVendor OtherProduct",
                &["CWE-862"],
                true,
                false,
            ),
        ]);
        let query = IntelQuery {
            cve_id: None,
            cwe_id: Some("CWE-862".into()),
            product: Some("directus".into()),
        };
        let assessment = lookup(&snapshot, &query).expect("lookup succeeds");
        assert_eq!(assessment.verdict, IntelVerdict::KnownVuln);
        // Product-only is the stronger of the two unanchored bases.
        assert_eq!(assessment.match_basis, Some(MatchBasis::ProductOnly));
        assert_eq!(assessment.capped_record_ids.len(), 2);
        assert_eq!(assessment.probe, ProbeSuggestion::KnownVulnVerification);
    }

    /// Exact CVE retains precedence and full delta even when an
    /// unanchored KEV record also matches the CWE term; and an
    /// exact KnownVuln is not upgraded by cross-product KEV noise.
    #[test]
    fn exact_cve_retains_precedence_over_unanchored_noise() {
        let snapshot = synthetic(vec![
            record(
                "CVE-2020-55555",
                "Directus Directus",
                &["CWE-862"],
                false,
                false,
            ),
            record(
                "CVE-2020-66666",
                "OtherVendor OtherProduct",
                &["CWE-862"],
                true,
                false,
            ),
        ]);
        let query = IntelQuery {
            cve_id: Some("CVE-2020-55555".into()),
            cwe_id: Some("CWE-862".into()),
            product: None,
        };
        let assessment = lookup(&snapshot, &query).expect("lookup succeeds");
        assert_eq!(assessment.verdict, IntelVerdict::KnownVuln);
        assert_eq!(assessment.match_basis, Some(MatchBasis::ExactCve));
        assert_eq!(
            assessment.prior.known_exploit_log_odds_delta,
            LOG_ODDS_KNOWN_VULN
        );
        assert_eq!(
            assessment.capped_record_ids,
            vec!["CVE-2020-66666".to_string()]
        );
    }

    /// A supplied CVE with no exact match must not be upgraded by
    /// class evidence; the rationale says so explicitly.
    #[test]
    fn supplied_cve_without_exact_match_not_upgraded_by_class() {
        let snapshot = kev_snapshot();
        let query = IntelQuery {
            cve_id: Some("CVE-1999-0001".into()),
            cwe_id: Some("CWE-502".into()),
            product: None,
        };
        let assessment = lookup(&snapshot, &query).expect("lookup succeeds");
        assert_eq!(assessment.verdict, IntelVerdict::KnownVuln);
        assert_eq!(assessment.match_basis, Some(MatchBasis::ClassOnly));
        assert!(!assessment.exact_cve_match);
        assert!(
            assessment
                .prior
                .rationale
                .contains("NO exact match; this verdict is not evidence about that CVE")
        );
    }

    /// Token anchoring refuses namesake substrings (campaign §3.1:
    /// axum/Maxum, sqlx/SQLXML, deno/phpDenora) while keeping
    /// token-prefix version suffixes (log4j → Log4j2, capped).
    #[test]
    fn product_namesake_substring_inside_token_does_not_match() {
        let snapshot = synthetic(vec![
            record("CVE-2020-77777", "Maxum Saxum", &["CWE-79"], true, false),
            record("CVE-2020-88888", "Vendor SQLXML", &["CWE-89"], true, false),
            record(
                "CVE-2020-99999",
                "Vendor phpDenora",
                &["CWE-79"],
                true,
                false,
            ),
        ]);
        for product in ["axum", "sqlx", "deno"] {
            let assessment =
                lookup(&snapshot, &IntelQuery::by_product(product)).expect("lookup succeeds");
            assert_eq!(
                assessment.verdict,
                IntelVerdict::NoMatch,
                "{product} must not namesake-match"
            );
        }
        let snapshot = kev_snapshot();
        let assessment =
            lookup(&snapshot, &IntelQuery::by_product("log4j")).expect("lookup succeeds");
        assert_eq!(assessment.verdict, IntelVerdict::KnownVuln);
        assert_eq!(assessment.match_basis, Some(MatchBasis::ProductOnly));
        assert!(
            assessment
                .matched_record_ids
                .contains(&"CVE-2021-44228".to_string())
        );
    }

    /// Rationale names basis + snapshot provenance/scope on a
    /// positive verdict too, not only NoMatch.
    #[test]
    fn rationale_names_basis_and_snapshot_provenance() {
        let snapshot = synthetic(vec![record(
            "CVE-2020-11111",
            "OtherVendor OtherProduct",
            &["CWE-862"],
            true,
            false,
        )]);
        let assessment =
            lookup(&snapshot, &IntelQuery::by_cwe("CWE-862")).expect("lookup succeeds");
        let r = &assessment.prior.rationale;
        assert!(r.contains("match basis=class-only"), "{r}");
        assert!(r.contains("query scope: cve=<none> cwe=CWE-862"), "{r}");
        assert!(r.contains("fixture:SAMPLE synthetic"), "{r}");
        assert!(r.contains("recorded_at=2026-12-18T00:56:14Z"), "{r}");
        assert!(r.contains("sha256="), "{r}");
    }

    #[test]
    fn malformed_query_is_typed_error_not_nomatch() {
        let snapshot = kev_snapshot();
        assert!(matches!(
            lookup(&snapshot, &IntelQuery::by_cve("log4shell")),
            Err(IntelError::InvalidQuery(_))
        ));
        assert!(matches!(
            lookup(&snapshot, &IntelQuery::default()),
            Err(IntelError::EmptyQuery)
        ));
    }

    #[test]
    fn exploit_available_verdict_from_exploitdb_exact_cve() {
        let ingest: Ingest = crate::exploitdb::parse_exploitdb(
            include_bytes!("../fixtures/exploitdb-excerpt.csv"),
            "fixture:excerpt of live Exploit-DB csv fetched 2026-12-18",
            AT,
        )
        .expect("fixture parses");
        let snapshot = Snapshot::from_ingests(vec![ingest]);
        let assessment =
            lookup(&snapshot, &IntelQuery::by_cve("CVE-2009-3699")).expect("lookup succeeds");
        assert_eq!(assessment.verdict, IntelVerdict::ExploitAvailable);
        assert_eq!(assessment.match_basis, Some(MatchBasis::ExactCve));
        assert_eq!(assessment.probe, ProbeSuggestion::ExploitPreconditionCheck);
    }
}
