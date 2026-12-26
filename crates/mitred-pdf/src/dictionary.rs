//! The validated dictionary: mitred's controlled vocabulary.
//!
//! Every technical term a client report uses is defined here once, in
//! plain language that crosses departments (executive, finance,
//! engineering, legal). Report text references terms as `[[term-id]]`;
//! the builder refuses — with a typed error — any reference that is not
//! in this dictionary, and the glossary appendix is rendered from the
//! terms actually used. A term cannot drift into a report undefined,
//! and a definition cannot be quietly reworded per report: the
//! dictionary is versioned data, validated by [`validate_dictionary`]
//! and pinned by [`DICTIONARY_VERSION`].

use crate::ReportError;
use std::collections::BTreeSet;

/// Version of the controlled vocabulary below. Bump on any definition
/// change; reports record the version they were rendered against.
pub const DICTIONARY_VERSION: &str = "1.3.0";

/// One controlled-vocabulary entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Term {
    /// Stable kebab-case id used in `[[id]]` references.
    pub id: &'static str,
    /// Display form as printed in the report and glossary.
    pub term: &'static str,
    /// Plain-language definition, readable outside engineering.
    pub plain: &'static str,
}

/// The dictionary. Order is editorial (grouped by theme); rendering
/// sorts by display term. Keep definitions short, concrete, and free
/// of other undefined jargon — where a definition needs another
/// controlled term, it names it in words the reader can look up.
pub static DICTIONARY: &[Term] = &[
    // --- What we look for -------------------------------------------------
    Term {
        id: "finding",
        term: "Finding",
        plain: "A recorded observation about the system that matters for security: what was seen, where, and what evidence backs it. A finding is not automatically a confirmed flaw; its status says how far the evidence goes.",
    },
    Term {
        id: "candidate",
        term: "Candidate (unverified)",
        plain: "A possible flaw that has been recorded but not yet proven. Treat it as a well-formed suspicion with evidence attached, not as a confirmed problem and not as a false alarm.",
    },
    Term {
        id: "verified",
        term: "Verified",
        plain: "Proven by a direct check: the behaviour was reproduced or measured against a known-good reference, and the evidence is named. Only verified findings should be quoted as confirmed flaws.",
    },
    Term {
        id: "inconclusive",
        term: "Inconclusive",
        plain: "The check ran (or was attempted) and could not settle the question either way. Inconclusive is a result in its own right; it is never rounded up to a pass or down to a failure.",
    },
    Term {
        id: "privilege-escalation",
        term: "Privilege escalation",
        plain: "A flaw that lets a user do things their account should not allow — for example, a read-only user granting themselves write access. It matters because it breaks the boundary every other control relies on.",
    },
    Term {
        id: "authorisation",
        term: "Authorisation (permissions)",
        plain: "The rules deciding who may do what: which accounts can read, create, change or delete which records. Distinct from authentication, which only checks who you are.",
    },
    Term {
        id: "attack-surface",
        term: "Attack surface",
        plain: "Everything an attacker could reach or interact with: routes, forms, interfaces, data stores and the permissions guarding them. A smaller, well-understood surface is easier to defend.",
    },
    Term {
        id: "severity",
        term: "Severity",
        plain: "How bad a finding would be if it is real and exploited, judged before considering how likely that is. Severity and likelihood are kept separate so neither hides the other.",
    },
    Term {
        id: "residual",
        term: "Residual (open item)",
        plain: "A known gap that remains open after the work described: documented, not hidden, and carried forward until it is fixed or formally accepted.",
    },
    Term {
        id: "regression-gate",
        term: "Regression gate",
        plain: "An automated test that must keep passing so a fixed flaw cannot silently return. A fix without a gate is a claim; a fix with one is evidence.",
    },
    // --- Frameworks: the shared maps --------------------------------------
    Term {
        id: "mitre-attack",
        term: "MITRE ATT&CK",
        plain: "A public catalogue of tactics and techniques real attackers use (for example T1068, exploitation for privilege escalation). Mapping a finding to ATT&CK lets any security team place it in a shared picture of attacker behaviour.",
    },
    Term {
        id: "mitre-d3fend",
        term: "MITRE D3FEND",
        plain: "The defensive counterpart to ATT&CK: a public catalogue of countermeasures. It answers 'what would stop or detect this?' in the same shared language.",
    },
    Term {
        id: "mitre-atlas",
        term: "MITRE ATLAS",
        plain: "MITRE's catalogue of attacks against AI systems, structured like ATT&CK. Recorded in every report — including 'none recorded' where a system has no AI surface — so absence is explicit, never implied.",
    },
    Term {
        id: "capec",
        term: "CAPEC",
        plain: "A public catalogue of attack patterns: the reusable shapes attacks take (for example CAPEC-1, accessing functionality not properly constrained by access controls).",
    },
    Term {
        id: "cwe",
        term: "CWE",
        plain: "A public catalogue of software weakness types (for example CWE-862, missing authorisation). CWE names the class of mistake in the code, which is what engineers fix and auditors track.",
    },
    Term {
        id: "framework-id",
        term: "Framework ID",
        plain: "The catalogue number of a technique, pattern or weakness (T1068, CAPEC-1, CWE-862). IDs are printed verbatim so any reader can look the entry up in the public catalogue.",
    },
    Term {
        id: "known-vulnerability",
        term: "Known vulnerability (CVE / KEV)",
        plain: "A publicly recorded flaw in a named product (a CVE entry), or one known to be exploited in the wild (CISA's KEV list). Finding no match is evidence recorded in the report; it is not proof of safety.",
    },
    // --- How sure are we: evidence and probability -------------------------
    Term {
        id: "posterior",
        term: "Posterior (probability after evidence)",
        plain: "Our updated probability that a candidate is real, after weighing the evidence collected so far. 0.72 means 'about a 72% chance on current evidence' — it moves as evidence arrives, and it is never 0% or 100%.",
    },
    Term {
        id: "prior",
        term: "Prior (starting probability)",
        plain: "The probability assigned before the specific evidence in this engagement is weighed, based on how often similar candidates turn out real. The posterior is the prior updated by evidence.",
    },
    Term {
        id: "bayesian-eval-loop",
        term: "Bayesian eval loop",
        plain: "The bookkeeping that updates each candidate's probability as evidence arrives, using Bayes' rule. It keeps 'how sure are we?' as an explicit number with a history, instead of a feeling.",
    },
    Term {
        id: "oracle",
        term: "Oracle (reference system)",
        plain: "The known-good original a replacement is checked against. In a migration, the old system is the oracle: if the new one answers differently, that difference is a finding until explained.",
    },
    Term {
        id: "golden-parity",
        term: "Golden parity",
        plain: "Byte-for-byte agreement with recorded reference answers ('goldens') captured from the oracle. Parity on a fixture proves the fixture, the capture and the new code agree — not that every real-world case is covered.",
    },
    Term {
        id: "fixture",
        term: "Fixture",
        plain: "A small, fixed, seeded test setup (sample data, sample users) that makes a check repeatable. Results on a fixture are real but scoped: the report says what the fixture did and did not contain.",
    },
    Term {
        id: "evidence-reference",
        term: "Evidence reference",
        plain: "A named pointer to the underlying proof — a capture file, a test, a commit, a readout — so any claim in the report can be checked rather than trusted.",
    },
    Term {
        id: "provenance",
        term: "Provenance",
        plain: "Where the report's facts came from: which system, which commit, which tool versions, and when. Provenance is what makes a report reproducible instead of anecdotal.",
    },
    // --- Money: exposure and calibration -----------------------------------
    Term {
        id: "exposure",
        term: "Exposure",
        plain: "What is at stake if a flaw is exploited: the records, downtime, recovery cost and liability in reach. Exposure is about the size of the loss, not its likelihood.",
    },
    Term {
        id: "expected-loss",
        term: "Expected loss",
        plain: "Probability multiplied by exposure: a 72% chance of a EUR 120,000 loss is an expected loss of EUR 86,400. It is the standard way to compare risks of different shapes on one scale.",
    },
    Term {
        id: "calibration",
        term: "Calibration",
        plain: "Whether a number has been checked against real outcomes. A calibrated figure was fitted or validated on named evidence; an uncalibrated figure is a placeholder with the right shape, useful for ranking, not for quoting.",
    },
    Term {
        id: "uncalibrated",
        term: "UNCALIBRATED",
        plain: "The label carried by every figure that has not yet been validated against real loss data. Uncalibrated figures order the work queue; they must not be presented to a board, insurer or regulator as loss estimates.",
    },
    Term {
        id: "company-size-scaling",
        term: "Company-size scaling",
        plain: "Adjusting an exposure figure for organisation size: incident cost grows with headcount and revenue, but slower than either. The multipliers used today are placeholders and every scaled figure is labelled UNCALIBRATED.",
    },
    Term {
        id: "quantified-risk",
        term: "Quantified risk",
        plain: "Risk expressed as money and probability rather than colours (red/amber/green), so security decisions can be weighed against other uses of the same budget.",
    },
    // --- How the system is understood --------------------------------------
    Term {
        id: "knowledge-ontology",
        term: "Knowledge ontology",
        plain: "The structured map of the system — its components, data, permissions and known weaknesses — held as connected facts rather than prose, so questions like 'what can reach this record?' can be answered by query.",
    },
    Term {
        id: "named-graph",
        term: "Named graph",
        plain: "A labelled compartment inside the knowledge map, one per source (code, scans, vulnerability intelligence). Labels preserve provenance: every fact says which source asserted it.",
    },
    Term {
        id: "live-graph",
        term: "Live graph",
        plain: "The knowledge map kept current as the system changes: code changes and new vulnerability disclosures update it in near-real time, so the report describes the system as it is, not as it was.",
    },
    Term {
        id: "strangler-fig",
        term: "Strangler fig (migration pattern)",
        plain: "Replacing a system gradually, route by route, while the old system keeps running as the reference — named after the tree that grows around its host. Each replaced piece is checked against the original before it takes over.",
    },
    Term {
        id: "mitred-watch",
        term: "mitred-watch (rolling readout)",
        plain: "The automated loop that re-examines the system on every change and commits a dated readout of the attack surface. It turns 'we scanned once' into a continuous, auditable record.",
    },
    Term {
        id: "readout",
        term: "Readout",
        plain: "The dated, committed summary a watch loop produces: findings, framework coverage and provenance for one run. Empty sections are printed as 'none recorded', never omitted.",
    },
    Term {
        id: "gnn",
        term: "GNN (graph neural network)",
        plain: "A machine-learning model that proposes where to look first by learning patterns over the knowledge map. It proposes candidates; it never verifies them — verification is a separate, evidence-based step.",
    },
    Term {
        id: "capability-seam",
        term: "Capability seam (default-deny)",
        plain: "The boundary where extensions or plug-ins ask for abilities (network, files, environment). Default-deny means anything not explicitly granted is refused, so new code starts with no power and earns each permission.",
    },
    Term {
        id: "fail-closed",
        term: "Fail-closed",
        plain: "When something cannot be proven or checked, the system says no and closes the surface, rather than proceeding on assumption. The closure itself is recorded in the report.",
    },
    Term {
        id: "grc-register",
        term: "GRC register",
        plain: "The governance/risk/compliance record of control findings: each row a tested control, its framework mapping, and whether it is fixed or still open. The register is the auditable list behind the narrative.",
    },
    Term {
        id: "control-objective",
        term: "Control objective",
        plain: "One testable promise about the system's behaviour — for example 'no non-entitled user can create a permission row' — with a named test that checks it.",
    },
    // --- Worked example: payments, half-open failure, board timeline -----
    // Board-timeline terms (execute-by-date, cost-of-delay,
    // mitigation-trajectory, disruption-cost, volatility, hazard-rate,
    // risk-aversion) adopt the definitions proposed by mitred-board
    // (PROPOSED_DICTIONARY_TERMS, read 2026-12-18) so both artefacts
    // speak one vocabulary. Added in dictionary v1.1.0 with the
    // payment half-open worked example; no v1.0.0 definition changed.
    Term {
        id: "worked-example",
        term: "Worked example (illustrative)",
        plain: "A hypothetical scenario worked through with stated assumptions to show how the analysis behaves. It is not a client finding, not evidence about any real system, and its figures must never be quoted as measured risk.",
    },
    Term {
        id: "half-open-failure",
        term: "Half-open failure",
        plain: "A failure in which a control neither cleanly refuses nor cleanly allows: enforcement is degraded and different parts of the system hold inconsistent beliefs about what happened. It is worse than a clean outage because nobody can say which state is true.",
    },
    Term {
        id: "policy-engine",
        term: "Policy engine",
        plain: "The component that decides whether an action is allowed under the rules — for example whether a payment may proceed, be held, or be refused. If it fails half-open, some actions are judged by the rules and some are not, with no reliable record of which.",
    },
    Term {
        id: "payment-processor",
        term: "Payment processor",
        plain: "The external service that takes a card payment from the customer and settles it through the banking system. Its record, the bank's record and the merchant's own record are three separate accounts of the same payment that must agree.",
    },
    Term {
        id: "reconciliation",
        term: "Reconciliation",
        plain: "Checking that independent records of the same transactions agree — processor, bank and internal ledger — and investigating every line that does not. Unreconciled differences are money whose state nobody can prove.",
    },
    Term {
        id: "replay",
        term: "Replay",
        plain: "Sending the same instruction again — a retried payment request, a re-delivered message, a re-run batch. Replay is normal in payment systems; it is only safe when the system can recognise the repeat and refuse to act on it twice.",
    },
    Term {
        id: "double-processing",
        term: "Double-processing",
        plain: "Acting on the same instruction twice: charging a customer twice, shipping twice, or crediting twice. It is the classic consequence of replay meeting a system that has lost track of what it already did.",
    },
    Term {
        id: "idempotency",
        term: "Idempotency",
        plain: "The property that repeating an instruction has the same effect as doing it once, usually by attaching a unique key to each instruction and refusing to act on a key already seen. Idempotency is what makes retries and replay safe.",
    },
    Term {
        id: "almgren-chriss",
        term: "Almgren-Chriss (execution timeline)",
        plain: "A model from trading for the best pace to work through a large position, balancing the cost of moving fast against the risk of staying exposed. Here it is repurposed for mitigation: how fast to close an exposure, balancing disruption against the loss that can arrive while it stays open.",
    },
    Term {
        id: "execute-by-date",
        term: "Execute-by date",
        plain: "The last date the board can choose to start mitigating an exposure without the expected cost of delay crossing the threshold the board itself set, or missing a stated deadline. It is derived from stated inputs, never picked.",
    },
    Term {
        id: "cost-of-delay",
        term: "Cost of delay",
        plain: "What waiting costs: the expected loss while the exposure stays fully open, plus the extra disruption of doing the same mitigation work in fewer days. Shown as a curve so the board can see the price of each week of deferral.",
    },
    Term {
        id: "mitigation-trajectory",
        term: "Mitigation trajectory",
        plain: "The planned pace of closing an exposure: how much is mitigated by each date. Fast closure means rushed-change disruption; slow closure means longer exposure. The trajectory is the pace that balances the two on stated assumptions.",
    },
    Term {
        id: "disruption-cost",
        term: "Disruption cost (market impact)",
        plain: "The operational cost of changing a system quickly: rushed releases, downtime windows, regression risk. It grows faster than the pace — doubling the speed more than doubles the disruption — which is why 'fix everything tomorrow' is rarely the cheapest safe option.",
    },
    Term {
        id: "volatility",
        term: "Volatility (threat dynamics)",
        plain: "How violently loss can arrive while an exposure is open, as opposed to its average rate. High volatility means a bad week can be far worse than the average week, which argues for closing exposure earlier even when the average looks tolerable.",
    },
    Term {
        id: "hazard-rate",
        term: "Hazard rate",
        plain: "The rate at which an open exposure turns into an incident, per day. A hazard rate of 0.01 per day means roughly a 26% chance of an incident over 30 days if nothing is done.",
    },
    Term {
        id: "risk-aversion",
        term: "Risk aversion",
        plain: "How much the board is willing to pay, in disruption and effort, to reduce the chance of a bad outcome rather than merely its average cost. It is a board preference, stated explicitly, not a measurement.",
    },
    Term {
        id: "consequences-of-inaction",
        term: "Consequences of inaction",
        plain: "What happens if a finding is left alone: the operational, financial, regulatory and trust consequences that accumulate while the exposure stays open. Stated explicitly so deferral is a decision with a price, not a default.",
    },
    Term {
        id: "pci-dss",
        term: "PCI DSS",
        plain: "The Payment Card Industry Data Security Standard: the card schemes' security requirements for any organisation that stores, processes or transmits cardholder data, including a tested incident-response plan and prompt notification through the acquiring bank if compromise is suspected.",
    },
    Term {
        id: "nis2",
        term: "NIS2",
        plain: "The EU network and information security directive. In-scope essential and important entities must report significant incidents in stages — early warning within 24 hours, notification within 72 hours, final report within one month — so the reporting clock can expire long before a month of inaction does.",
    },
    // --- Board layer (v1.2.0): decisions before method -------------------
    Term {
        id: "recommended-action",
        term: "Recommended action",
        plain: "A decision the report asks the board or owner to take, stated solution-first with an accountable owner and an execute-by date. Actions are ranked by expected loss where money is defensibly quantified, and by stated basis where it is not.",
    },
    Term {
        id: "sample",
        term: "SAMPLE",
        plain: "This document demonstrates the report format on the author's own system. Figures marked illustrative or UNCALIBRATED show the shape of the analysis, not a client's measured risk.",
    },
    // --- BSM leg (v1.3.0): the option to wait, priced --------------------
    Term {
        id: "black-scholes-merton",
        term: "Black-Scholes-Merton (value of waiting)",
        plain: "A pricing model from options markets, used here as an analogy: it prices the value of delaying a mitigation decision, treating the open exposure as the underlying asset and the mitigation cost as the strike price. It is a decision lens with stated assumptions, never a hedge or a market price for cyber risk.",
    },
    Term {
        id: "greeks",
        term: "Greeks (decision sensitivities)",
        plain: "Named sensitivities of the value of waiting: delta is how much that value moves when the exposure grows, vega when threat volatility rises, theta how fast waiting value decays each day. Each answers a board question in money: what changes if we wait, if the threat worsens, if the exposure grows.",
    },
];

/// Look up a term by id.
pub fn lookup(id: &str) -> Option<&'static Term> {
    DICTIONARY.iter().find(|t| t.id == id)
}

/// Validate the dictionary itself: no duplicates (id or display term),
/// no empty fields, ids are kebab-case, definitions are substantive.
/// Runs in tests and at report-build time (cheap; ~45 entries).
pub fn validate_dictionary() -> Result<(), ReportError> {
    validate_terms(DICTIONARY)
}

/// [`validate_dictionary`] over an arbitrary slice, so tests can feed
/// broken dictionaries and assert the typed refusals.
pub fn validate_terms(terms: &[Term]) -> Result<(), ReportError> {
    if terms.is_empty() {
        return Err(ReportError::DictionaryInvalid {
            reason: "dictionary is empty".to_string(),
        });
    }
    let mut ids = BTreeSet::new();
    let mut names = BTreeSet::new();
    for t in terms {
        if t.id.is_empty()
            || !t
                .id
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
            || t.id.starts_with('-')
            || t.id.ends_with('-')
        {
            return Err(ReportError::DictionaryInvalid {
                reason: format!("term id {:?} is not kebab-case", t.id),
            });
        }
        if t.term.trim().is_empty() {
            return Err(ReportError::DictionaryInvalid {
                reason: format!("term {:?} has an empty display name", t.id),
            });
        }
        if t.plain.trim().len() < 40 {
            return Err(ReportError::DictionaryInvalid {
                reason: format!("term {:?} has an empty or insubstantial definition", t.id),
            });
        }
        if !ids.insert(t.id) {
            return Err(ReportError::DictionaryInvalid {
                reason: format!("duplicate term id {:?}", t.id),
            });
        }
        if !names.insert(t.term) {
            return Err(ReportError::DictionaryInvalid {
                reason: format!("duplicate display term {:?}", t.term),
            });
        }
    }
    Ok(())
}

/// Extract `[[term-id]]` references from report text, in order.
/// A malformed `[[` without a closing `]]` is a typed refusal, not
/// silently printed.
pub fn extract_references(text: &str) -> Result<Vec<String>, ReportError> {
    let mut refs = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find("[[") {
        let after = &rest[start + 2..];
        let Some(end) = after.find("]]") else {
            return Err(ReportError::MalformedTermReference {
                text: text.chars().take(80).collect(),
            });
        };
        let id = &after[..end];
        if id.is_empty() || id.contains(char::is_whitespace) {
            return Err(ReportError::MalformedTermReference {
                text: text.chars().take(80).collect(),
            });
        }
        refs.push(id.to_string());
        rest = &after[end + 2..];
    }
    Ok(refs)
}

/// Resolve `[[term-id]]` references to display terms for printing,
/// refusing any id not in the dictionary. Returns the printed text and
/// the set of term ids used (for the glossary appendix).
pub fn resolve_references(text: &str) -> Result<(String, BTreeSet<String>), ReportError> {
    let mut used = BTreeSet::new();
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find("[[") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let Some(end) = after.find("]]") else {
            return Err(ReportError::MalformedTermReference {
                text: text.chars().take(80).collect(),
            });
        };
        let id = &after[..end];
        let term = lookup(id).ok_or_else(|| ReportError::UnknownTerm { id: id.to_string() })?;
        // Print the display term. Mid-sentence (preceded by a lowercase
        // word or comma) the leading capital is lowered, unless the
        // term is an acronym form (second letter uppercase, e.g.
        // UNCALIBRATED, SAMPLE, CWE) which keeps its case.
        let mid_sentence = out
            .trim_end()
            .chars()
            .last()
            .is_some_and(|c| !matches!(c, '.' | '!' | '?' | ':'))
            && !term.term.starts_with("Bayesian")
            && !term.term.starts_with("Almgren");
        let mut chars = term.term.chars();
        match (mid_sentence, chars.next()) {
            (true, Some(first)) if !chars.clone().next().is_some_and(|c| c.is_uppercase()) => {
                out.extend(first.to_lowercase());
                out.push_str(chars.as_str());
            }
            (_, Some(first)) => {
                out.push(first);
                out.push_str(chars.as_str());
            }
            (_, None) => {}
        }
        used.insert(id.to_string());
        rest = &after[end + 2..];
    }
    out.push_str(rest);
    Ok((out, used))
}
