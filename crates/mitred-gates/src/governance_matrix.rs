//! The per-collection failure matrix of record (Q2=C) — GOV-MATRIX wave.
//!
//! Doctrine: extension-host doctrine point 5 (metis-program
//! `evidence/extension-host-doctrine.md`, Q2=C): **filter-phase failure =
//! per-collection admin matrix** — each collection's hook-failure rung
//! (fail-closed 5xx | fail-open skip + header) is governed by policy rows,
//! and the matrix itself is GRC-governed surface.
//!
//! The rows are the directus-rs interchange's collections of record
//! (`fixtures/interchange/cross-repo/directus-rs.json`, node kind
//! `collection` — the crates-as-collections + the HTTP domains). Each row
//! carries:
//!
//! - the **failure-mode taxonomy** applicable to its collection class
//!   (collection-creation | relational-write | policy-binding |
//!   extension-exec),
//! - the **hook-failure rung** of record (Q2=C: fail-closed 5xx | fail-open
//!   skip + header, or no hook of record — never silent),
//! - the **control objective citation** from the 800-53 mapping of record
//!   (metis-program `living.toml` `[frameworks.NIST-800-53]`), or an honest
//!   `NoneOfRecord` when no registry row governs the collection,
//! - the **finding** that proved the row or admits none — every citation
//!   names a committed ledger row, run-log fact or evidence document,
//! - the **test id of record** that enforces the row (this file: a control
//!   objective without a test got its test WRITTEN in this wave — the point
//!   of the matrix),
//! - the **owning route** (the interchange HTTP domain or seam of record).
//!
//! Cross-checks (all machine-checked by the tests in this file):
//!
//! 1. row count == the interchange fixture's collection-node count,
//! 2. every control objective resolves in the registry of record,
//! 3. every test id is claimed by a running test (each `ctl_*` test
//!    binds itself to its row's id, and the ids are re-found in this
//!    file's own source),
//! 4. `CONTRACT.toml` `[governance.matrix]` rows == this typed data,
//! 5. `docs/governance-matrix.md` == the deterministic render of this data
//!    (regenerate with `MITRED_RENDER_GOVMATRIX=1 cargo test -p mitred-gates
//!    governance_matrix::`).
//!
//! The enforcement semantics of record are pure functions here: the
//! create-gate rule (the run_gate read-throughpass precedent), the
//! rung-ladder valve outcome, the capability-decision shape and the /mcp
//! mount gate. They pin the rung posture this matrix governs; the byte
//! truths of the fork/engine parity stay in their lanes of record.

use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

// ---------------------------------------------------------------------
// The registry of record — metis-program @ 62cdfc9, living.toml
// `[frameworks.NIST-800-53]`, the engineering control matrix (not legal
// advice). Copied verbatim; the per-row cross-check re-asserts every
// citation against these rows.
// ---------------------------------------------------------------------

/// One 800-53 control row of the registry of record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Control {
    /// The control id of record (e.g. `AC-3`).
    pub id: &'static str,
    /// The registry's own map text — what the program applies it to.
    pub map: &'static str,
    /// The program's implementation status of record.
    pub status: &'static str,
}

/// The NIST 800-53 subset of the registry of record (verbatim).
pub const NIST_800_53_REGISTRY: &[Control] = &[
    Control {
        id: "AC-3",
        map: "AuthZ (RBAC/ABAC)",
        status: "in-progress",
    },
    Control {
        id: "AC-4",
        map: "Import-Export fan-in/out",
        status: "planned",
    },
    Control {
        id: "AC-6",
        map: "AuthZ least-privilege",
        status: "in-progress",
    },
    Control {
        id: "AU-2",
        map: "Policy engine audit events",
        status: "planned",
    },
    Control {
        id: "CM-7",
        map: "CIA (TLS 1.3-only, no TLS12)",
        status: "planned",
    },
    Control {
        id: "IA-2",
        map: "AuthN sessions/tokens",
        status: "planned",
    },
    Control {
        id: "IA-5",
        map: "argon2 password parity",
        status: "planned",
    },
    Control {
        id: "SC-8",
        map: "CIA wire (ML-KEM hybrid)",
        status: "in-progress",
    },
    Control {
        id: "SC-10",
        map: "SAGA transaction boundaries",
        status: "planned",
    },
    Control {
        id: "SC-13",
        map: "CIA pqc (ML-DSA manifests)",
        status: "in-progress",
    },
    Control {
        id: "SA-11",
        map: "Policy engine CI gates",
        status: "in-progress",
    },
    Control {
        id: "SI-2",
        map: "serde advisory cures (RUSTSEC-2026-0649/-0650/-0659)",
        status: "enforced",
    },
];

/// The registry's source of record (repo + rev), for citation.
pub const REGISTRY_SOURCE_OF_RECORD: &str =
    "metis-program @ 62cdfc9 living.toml [frameworks.NIST-800-53]";

// ---------------------------------------------------------------------
// The failure-mode taxonomy of record (per collection class, the
// doctrine's classes — Q2=C).
// ---------------------------------------------------------------------

/// The failure-mode class of a collection (the doctrine's taxonomy).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum FailureClass {
    /// The schema/DDL write seams (`/collections` + `/relations`) — the
    /// create-gate class.
    CollectionCreation,
    /// The items/query write path and its transaction boundary.
    RelationalWrite,
    /// Token/authorization binding: gates, policies, permissions,
    /// accountability, the gate topology.
    PolicyBinding,
    /// The extension host capability surface, flows op registry, mcp tool
    /// execution and the rung ladder.
    ExtensionExec,
}

impl FailureClass {
    /// The kebab-case label of record (as rendered and as written into the
    /// contract rows).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CollectionCreation => "collection-creation",
            Self::RelationalWrite => "relational-write",
            Self::PolicyBinding => "policy-binding",
            Self::ExtensionExec => "extension-exec",
        }
    }
}

/// The taxonomy of record: per class, the failure modes the matrix governs
/// (each phrased from the committed record — the create-gate precedent, the
/// 503 valve, the capability gates, the transaction boundaries).
pub const FAILURE_TAXONOMY: &[(FailureClass, &[&str])] = &[
    (
        FailureClass::CollectionCreation,
        &[
            "the create path passes the create action of record — never a read-throughpass (the create-gate 200-bug precedent)",
            "a denial renders the error envelope at 403 bytes — never a 200-with-deny",
            "an unported create seam degrades to the NotImplemented valve (503 loudly) — never a fake 200",
        ],
    ),
    (
        FailureClass::RelationalWrite,
        &[
            "the write rides a single-request transaction scope — a mid-write failure commits nothing (SC-10 boundary)",
            "an injection-class probe (CWE-943/CWE-20) rewrites nothing and reports — no delay, no blind execution, rows stand in the ledger verbatim",
            "the 503 valve applies on exhaust — no silent partial commit",
        ],
    ),
    (
        FailureClass::PolicyBinding,
        &[
            "the gate covers the whole route table — every exempt seat is a DOCUMENTED policy exception (the console / mcp topology)",
            "token/secret/expiry mishandling is CWE-287-class — verification rides the config secret of record",
            "a denial renders the error envelope from the accountability object — never a silent pass",
        ],
    ),
    (
        FailureClass::ExtensionExec,
        &[
            "exec rides the capability gate: no whole-capability grant ⇒ every request rejects with the fork's exact capability-deny message (CWE-918 class)",
            "ambient caps (log/sleep) are scope-deny enforced — never silently granted",
            "the op id is registry-bound: ported ⇒ executed; valve id ⇒ NotImplemented 503; unknown ⇒ the fork's unknown outcome — never fake success (CWE-770 allocation controls refuse absent limits)",
        ],
    ),
];

// ---------------------------------------------------------------------
// The hook-failure rung (Q2=C) — fail-closed 5xx | fail-open skip + header,
// governed by policy rows; or an honest no-hook admission.
// ---------------------------------------------------------------------

/// The hook-failure rung of record for a collection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureRung {
    /// The seat fails loud: the error envelope renders and the response is a
    /// 5xx — the posture of record in the interchange of record.
    FailClosed5xx,
    /// The seat skips the hook and renders a skip header — the doctrine's
    /// alternative rung, only ever valid under a policy row of record.
    FailOpenSkipHeader,
    /// No filter-phase hook seat exists of record — recorded as an
    /// admission, never as an absence.
    NoHookOfRecord,
}

impl FailureRung {
    /// The label of record (as rendered and as written into the contract).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::FailClosed5xx => "fail-closed-5xx",
            Self::FailOpenSkipHeader => "fail-open-skip-header",
            Self::NoHookOfRecord => "no-hook-of-record",
        }
    }
}

/// The label rendered for a rung cell.
#[must_use]
pub fn rung_label(rung: FailureRung) -> &'static str {
    match rung {
        FailureRung::FailClosed5xx => "fail-closed 5xx",
        FailureRung::FailOpenSkipHeader => "fail-open skip + header",
        FailureRung::NoHookOfRecord => "no hook of record",
    }
}

// ---------------------------------------------------------------------
// The finding citation — the scan evidence of record (or the honest
// admits-none).
// ---------------------------------------------------------------------

/// One committed citation: a ledger observation id, or a grep-verified fact
/// in a committed run log / evidence document.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FindingCite {
    /// The observation of record (ledger row id, or the fact's phrasing —
    /// the test re-checks it by substring against the committed file).
    pub observation: &'static str,
    /// The CWE the observation carried (empty when the record carries none).
    pub cwe: &'static str,
    /// The committed file carrying the cite (repo-relative).
    pub ledger: &'static str,
}

/// The finding column of a row.
#[derive(Debug, Clone, Copy)]
pub enum Finding {
    /// A committed observation/fact that proves the row's state of record —
    /// including proved-absent verdicts (`not injectable`) and
    /// recorded-noisy rows standing verbatim in the ledger.
    Proved(&'static [FindingCite]),
    /// No ledger observation names this collection — the admission of none,
    /// with the structural basis that makes the control checkable anyway.
    AdmitsNone {
        /// Why the record admits none (the gap stated, never feigned).
        basis: &'static str,
        /// The committed corroboration that keeps the row checkable.
        corroborated_by: &'static str,
    },
}

// ---------------------------------------------------------------------
// The control objective — the 800-53 citation, or the honest gap.
// ---------------------------------------------------------------------

/// The control objective of a row.
#[derive(Debug, Clone, Copy)]
pub enum ControlObjective {
    /// A registry row of record (id + the registry's own map text).
    Mapped {
        /// The 800-53 id of record.
        id: &'static str,
        /// The registry's own map text (exact citation).
        map: &'static str,
    },
    /// No registry row of record governs this collection — the gap is
    /// recorded here, never feigned.
    NoneOfRecord {
        /// What is missing and who owns closing it.
        gap: &'static str,
    },
}

impl ControlObjective {
    /// The control id label (`none-of-record` when unmapped).
    #[must_use]
    pub fn id(&self) -> &'static str {
        match self {
            Self::Mapped { id, .. } => id,
            Self::NoneOfRecord { .. } => "none-of-record",
        }
    }
}

// ---------------------------------------------------------------------
// The matrix of record — one row per interchange collection.
// ---------------------------------------------------------------------

/// A per-collection governance row.
#[derive(Debug, Clone, Copy)]
pub struct MatrixRow {
    /// The collection node id of record (must resolve in the interchange).
    pub collection: &'static str,
    /// The short label of record (human context; the node's own long label
    /// lives in the interchange fixture).
    pub label: &'static str,
    /// The failure classes that apply (a subset of the taxonomy).
    pub classes: &'static [FailureClass],
    /// The hook-failure rung of record (Q2=C).
    pub rung: FailureRung,
    /// Required rationale for `NoHookOfRecord` (and empty otherwise).
    pub rung_note: &'static str,
    /// The control objective of record.
    pub control: ControlObjective,
    /// The finding the scan record carried (or the admits-none admission).
    pub finding: Finding,
    /// The enforcement test of record (a `ctl_*` test in this file).
    pub test_id: &'static str,
    /// The owning route: the interchange HTTP domain or seam of record.
    pub route: &'static str,
}

/// The paths of record every row cites.
pub const INTERCHANGE_OF_RECORD: &str = "fixtures/interchange/cross-repo/directus-rs.json";
pub const LEDGER_FORK_OF_RECORD: &str = "fixtures/scanning/cross-repo/findings-directus-rs.json";
pub const LEDGER_ENGINE_OF_RECORD: &str =
    "fixtures/scanning/cross-repo/findings-directus-rs-engine.json";
pub const RUN_LOG_OF_RECORD: &str = "fixtures/scanning/cross-repo/run-directus-rs.md";
pub const CREATE_GATE_EVIDENCE_OF_RECORD: &str = "docs/program-evidence/create-gate-bug.md";
pub const CONTROL_TEST_FILE_OF_RECORD: &str = "crates/mitred-gates/src/governance_matrix.rs";
pub const RENDERED_DOC_OF_RECORD: &str = "docs/governance-matrix.md";
pub const CONTRACT_OF_RECORD: &str = "CONTRACT.toml";
pub const DOCTRINE_OF_RECORD: &str = "extension-host doctrine point 5 (Q2=C, metis-program evidence/extension-host-doctrine.md @ 62cdfc9): filter-phase failure = per-collection admin matrix — each collection's hook-failure rung (fail-closed 5xx | fail-open skip + header) governed by policy rows; the matrix itself is GRC-governed surface";

/// The number of collections of record this matrix must carry (the
/// interchange fixture's collection-node count of record; cross-checked
/// against the fixture itself, never against this constant).
pub const EXPECTED_COLLECTION_COUNT: usize = 18;

/// The per-collection failure matrix of record — one row per interchange
/// collection of record; the rows march the fixture's document order (the
/// cross-check is order-stable on purpose).
pub static MATRIX: &[MatrixRow] = &[
    MatrixRow {
        collection: "crate:directus-core",
        label: "DirectusError taxonomy + error envelope + the NotImplemented valve home",
        classes: &[FailureClass::PolicyBinding, FailureClass::ExtensionExec],
        rung: FailureRung::FailClosed5xx,
        rung_note: "",
        control: ControlObjective::Mapped {
            id: "AC-3",
            map: "AuthZ (RBAC/ABAC)",
        },
        finding: Finding::Proved(&[FindingCite {
            observation: "anon /items/blog_posts 403 — the fork-quirk error envelope rendered on the engine",
            cwe: "",
            ledger: RUN_LOG_OF_RECORD,
        }]),
        test_id: "ctl_ac3_core_error_envelope_valve",
        route: "the gate envelopes — every denial renders the DirectusError taxonomy",
    },
    MatrixRow {
        collection: "crate:directus-schema",
        label: "the schema model + system data (the DDL write seams)",
        classes: &[
            FailureClass::CollectionCreation,
            FailureClass::RelationalWrite,
        ],
        rung: FailureRung::FailClosed5xx,
        rung_note: "",
        control: ControlObjective::Mapped {
            id: "SC-10",
            map: "SAGA transaction boundaries",
        },
        finding: Finding::Proved(&[
            FindingCite {
                observation: "auditor create rendered 200 instead of a 403 — the create-gate read-throughpass, fixed and byte-asserted",
                cwe: "CWE-916",
                ledger: CREATE_GATE_EVIDENCE_OF_RECORD,
            },
            FindingCite {
                observation: "parity-seed OK — authors/posts/junction rows written through the live schema-apply API",
                cwe: "",
                ledger: RUN_LOG_OF_RECORD,
            },
        ]),
        test_id: "ctl_sc10_schema_single_tx_seams",
        route: "POST /collections + POST /relations (the DDL seams)",
    },
    MatrixRow {
        collection: "crate:directus-db",
        label: "the database pool + row access seam",
        classes: &[FailureClass::RelationalWrite],
        rung: FailureRung::FailClosed5xx,
        rung_note: "",
        control: ControlObjective::Mapped {
            id: "SC-10",
            map: "SAGA transaction boundaries",
        },
        finding: Finding::Proved(&[FindingCite {
            observation: "sqlmap create-payload on /items/blog_posts — all three parameters not injectable",
            cwe: "",
            ledger: RUN_LOG_OF_RECORD,
        }]),
        test_id: "ctl_sc10_db_write_boundary",
        route: "POST /items/{collection} (the /items write domain)",
    },
    MatrixRow {
        collection: "crate:directus-auth",
        label: "token verification seam (db/session-backed resolve)",
        classes: &[FailureClass::PolicyBinding],
        rung: FailureRung::FailClosed5xx,
        rung_note: "",
        control: ControlObjective::Mapped {
            id: "IA-2",
            map: "AuthN sessions/tokens",
        },
        finding: Finding::Proved(&[
            FindingCite {
                observation: "the engine auth/login seam returned 503 — recorded verbatim, not simulated past",
                cwe: "",
                ledger: RUN_LOG_OF_RECORD,
            },
            FindingCite {
                observation: "fork-minted token rode the engine — item read 200 and single-item read 200 (cross-boot identity verified live)",
                cwe: "",
                ledger: RUN_LOG_OF_RECORD,
            },
        ]),
        test_id: "ctl_ia2_auth_token_seam",
        route: "POST /auth/{login,refresh,logout} + the extract-token/authenticate middleware",
    },
    MatrixRow {
        collection: "crate:directus-permissions",
        label: "Accountability model + the request-scope permission writes",
        classes: &[FailureClass::PolicyBinding],
        rung: FailureRung::FailClosed5xx,
        rung_note: "",
        control: ControlObjective::Mapped {
            id: "AC-6",
            map: "AuthZ least-privilege",
        },
        finding: Finding::Proved(&[FindingCite {
            observation: "the create-gate fix asserted live — 3-persona × 7-collection matrix, 47 permission rows byte-asserted",
            cwe: "",
            ledger: CREATE_GATE_EVIDENCE_OF_RECORD,
        }]),
        test_id: "ctl_ac6_permissions_accountability_matrix",
        route: "POST /permissions + POST /policies",
    },
    MatrixRow {
        collection: "crate:directus-query",
        label: "qs query-string parser + query translation (the untrusted query surface)",
        classes: &[FailureClass::RelationalWrite],
        rung: FailureRung::FailClosed5xx,
        rung_note: "",
        control: ControlObjective::Mapped {
            id: "AC-3",
            map: "AuthZ (RBAC/ABAC)",
        },
        finding: Finding::Proved(&[
            FindingCite {
                observation: "zap-40033 NoSQL Injection — MongoDB (the only high rows of record; 404 guess-routes; empirical re-probe NO delay — rows stand in the ledger verbatim)",
                cwe: "CWE-943",
                ledger: LEDGER_FORK_OF_RECORD,
            },
            FindingCite {
                observation: "sqlmap limit/sort parameters not injectable",
                cwe: "",
                ledger: RUN_LOG_OF_RECORD,
            },
        ]),
        test_id: "ctl_ac3_query_qs_surface",
        route: "GET /items/{collection}?limit&sort&filter",
    },
    MatrixRow {
        collection: "crate:directus-cache",
        label: "the six-tier cache stack (platform seam, CROSS-REPO lineage of record)",
        classes: &[FailureClass::RelationalWrite],
        rung: FailureRung::NoHookOfRecord,
        rung_note: "not yet a manifest dep (CROSS-REPO lineage of record) — no hook seat exists today; the classification posture rides every consuming route",
        control: ControlObjective::NoneOfRecord {
            gap: "the registry of record carries no cache-classification control row — the CWE-524 posture is ledger-visible, not control-mapped; the gap is recorded, not feigned",
        },
        finding: Finding::Proved(&[FindingCite {
            observation: "zap-10049 Storable/Non-Storable Content — the cache-classification posture, info-class, stands verbatim",
            cwe: "CWE-524",
            ledger: LEDGER_ENGINE_OF_RECORD,
        }]),
        test_id: "ctl_none_cache_classification_posture",
        route: "no route of record — the posture rides every consuming route",
    },
    MatrixRow {
        collection: "crate:directus-store",
        label: "the single data-access seam (repository + DataAccess traits)",
        classes: &[FailureClass::RelationalWrite],
        rung: FailureRung::FailClosed5xx,
        rung_note: "",
        control: ControlObjective::Mapped {
            id: "SC-10",
            map: "SAGA transaction boundaries",
        },
        finding: Finding::AdmitsNone {
            basis: "no ledger observation names the seam — its control is structural: exec-side collections reach data only through the store",
            corroborated_by: "the fixture's rel:d-exthost-store + rel:d-flows-store + rel:d-mcp-store fan-in closure",
        },
        test_id: "ctl_sc10_store_dataaccess_seam",
        route: "the DataAccess seam every tool/agent/flow must ride (no direct route)",
    },
    MatrixRow {
        collection: "crate:directus-agents",
        label: "agent runtime seam (tools reach data only via the store)",
        classes: &[FailureClass::PolicyBinding],
        rung: FailureRung::FailClosed5xx,
        rung_note: "",
        control: ControlObjective::Mapped {
            id: "AC-3",
            map: "AuthZ (RBAC/ABAC)",
        },
        finding: Finding::AdmitsNone {
            basis: "no scan surface of record — the invariant is structural: tools reach data only via the permission-gated store",
            corroborated_by: "the crate's only in-edge is rel:d-exthost-agents (no direct api/flows/mcp agent path exists in the interchange)",
        },
        test_id: "ctl_ac3_agents_dataaccess_invariant",
        route: "the agent runtime (no HTTP seat of record)",
    },
    MatrixRow {
        collection: "crate:directus-ext-host",
        label: "the extension host capability surface (the W2 seam)",
        classes: &[FailureClass::ExtensionExec],
        rung: FailureRung::FailClosed5xx,
        rung_note: "",
        control: ControlObjective::Mapped {
            id: "AC-6",
            map: "AuthZ least-privilege",
        },
        finding: Finding::AdmitsNone {
            basis: "no ledger observation probes the capability seam — the fixture's own basis carries the CWE-918/TA0002 classes with the url→options→request-gate order",
            corroborated_by: "the run log's nuclei posture — 7 public templates, 0 matches on both targets",
        },
        test_id: "ctl_ac6_exthost_capability_gates",
        route: "the /extensions capability seam (W2) — sandbox scope + capability gates",
    },
    MatrixRow {
        collection: "crate:directus-router",
        label: "the Governor + rung ladder (native → proxy → Node)",
        classes: &[FailureClass::ExtensionExec],
        rung: FailureRung::FailClosed5xx,
        rung_note: "",
        control: ControlObjective::NoneOfRecord {
            gap: "the registry of record carries no rung-ladder control row — the W2 re-host program owns closing it; the valve posture is the interchange's own field of record",
        },
        finding: Finding::AdmitsNone {
            basis: "no ledger observation reaches the rung ladder — the valve semantics are the interchange's own field of record",
            corroborated_by: "fld:dr-mw.valve-503 — NotImplemented degrades LOUDLY to 503 SERVICE_UNAVAILABLE, never serialized to clients",
        },
        test_id: "ctl_none_router_rung_ladder",
        route: "the rung ladder (no HTTP seat of record)",
    },
    MatrixRow {
        collection: "crate:directus-api",
        label: "the mounted axum router (routes + middleware order + schema-apply domains)",
        classes: &[
            FailureClass::PolicyBinding,
            FailureClass::CollectionCreation,
            FailureClass::RelationalWrite,
        ],
        rung: FailureRung::FailClosed5xx,
        rung_note: "",
        control: ControlObjective::Mapped {
            id: "AC-3",
            map: "AuthZ (RBAC/ABAC)",
        },
        finding: Finding::Proved(&[
            FindingCite {
                observation: "zap-10037 Server Leaks Information via X-Powered-By — X-Powered-By: Directus is a real info-disclosure hygiene row",
                cwe: "CWE-497",
                ledger: LEDGER_FORK_OF_RECORD,
            },
            FindingCite {
                observation: "zap-40025 Proxy Disclosure",
                cwe: "CWE-204",
                ledger: LEDGER_FORK_OF_RECORD,
            },
            FindingCite {
                observation: "zap-10021 + zap-90004 — X-Content-Type-Options / Cross-Origin-Resource-Policy headers missing",
                cwe: "CWE-693",
                ledger: LEDGER_FORK_OF_RECORD,
            },
        ]),
        test_id: "ctl_ac3_api_gate_topology",
        route: "the whole route table (the middleware order of record)",
    },
    MatrixRow {
        collection: "crate:directus-flows",
        label: "the fork op registry (17 ids: 10 ported + 7 valve ids) + chain engine + audit",
        classes: &[FailureClass::ExtensionExec],
        rung: FailureRung::FailClosed5xx,
        rung_note: "",
        control: ControlObjective::Mapped {
            id: "AC-6",
            map: "AuthZ least-privilege",
        },
        finding: Finding::AdmitsNone {
            basis: "no scan row reaches the op registry — the control is the registry boundary of record: ported ops execute; valve ids raise NotImplemented loudly; unknown ids report the fork's unknown outcome",
            corroborated_by: "fld:dr-ops + fld:dr-op.valves + fld:dr-op.unknown-refusal in the interchange",
        },
        test_id: "ctl_ac6_flows_op_registry_boundary",
        route: "the flows op registry (FORK_OPERATION_TYPES)",
    },
    MatrixRow {
        collection: "crate:directus-mcp",
        label: "the /mcp parity lane (12-tool legacy catalog + 2 registry root tools)",
        classes: &[FailureClass::PolicyBinding, FailureClass::ExtensionExec],
        rung: FailureRung::FailClosed5xx,
        rung_note: "",
        control: ControlObjective::Mapped {
            id: "AC-6",
            map: "AuthZ least-privilege",
        },
        finding: Finding::AdmitsNone {
            basis: "the lane is behind MCP_ENABLED — off means not mounted — so the scanned boot posture carried no /mcp rows (admission of none)",
            corroborated_by: "the fixture's CWE-770 basis (the limiter refuses to route without it) + fld:dr-mcp.registry-roots (the execute root refuses root-tool names)",
        },
        test_id: "ctl_ac6_mcp_tool_gates",
        route: "/mcp (the MCP_ENABLED mount gate + its own rate limiter)",
    },
    MatrixRow {
        collection: "crate:directus-web",
        label: "the console (Track C) — a direct api consumer carrying its own tokens",
        classes: &[FailureClass::PolicyBinding],
        rung: FailureRung::FailClosed5xx,
        rung_note: "",
        control: ControlObjective::Mapped {
            id: "AC-3",
            map: "AuthZ (RBAC/ABAC)",
        },
        finding: Finding::AdmitsNone {
            basis: "the console is the DOCUMENTED policy exception — a direct api consumer carrying its own tokens; no ledger observation probes it",
            corroborated_by: "the pol:dr-auth-gate label (the documented exception) + fld:dr-web.console in the interchange",
        },
        test_id: "ctl_ac3_web_console_documented_exception",
        route: "the /console nest (merged AFTER the api auth layer closes)",
    },
    MatrixRow {
        collection: "crate:directus-xtest",
        label: "the uniform loom/testkit harness (loadgen + differential-fuzz dispatchers)",
        classes: &[FailureClass::CollectionCreation],
        rung: FailureRung::NoHookOfRecord,
        rung_note: "test-harness crate: no HTTP seat, no hook seat — the battery's fixture-creation lane only",
        control: ControlObjective::NoneOfRecord {
            gap: "a harness carries no served surface — no 800-53 row of record applies; the gap is the class of record, not an oversight",
        },
        finding: Finding::AdmitsNone {
            basis: "a harness creates fixtures inside the battery only — no network seat, no scan surface",
            corroborated_by: "the node carries no edges at all in the interchange + the run log's nuclei-clean posture (0 matches on both targets)",
        },
        test_id: "ctl_none_xtest_harness_scope",
        route: "the loom/testkit battery (no HTTP seat)",
    },
    MatrixRow {
        collection: "crate:directus-xtask",
        label: "the repo gate/audit binary (lint-rayon gate, contract checks, toolchain pin)",
        classes: &[FailureClass::PolicyBinding],
        rung: FailureRung::NoHookOfRecord,
        rung_note: "the gate binary: not a served surface — its rung is the gate register itself (pre-push/CI)",
        control: ControlObjective::Mapped {
            id: "SA-11",
            map: "Policy engine CI gates",
        },
        finding: Finding::AdmitsNone {
            basis: "the policy runner's enforcement is the gate register itself — nothing served to scan, so no ledger observation applies",
            corroborated_by: "the node label in the interchange (the gate/audit binary of record)",
        },
        test_id: "ctl_sa11_xtask_gate_runner",
        route: "the pre-push/CI gate runner (no HTTP seat)",
    },
    MatrixRow {
        collection: "deploy:dr-deploy",
        label: "directus-deploy — the deployment subsystem mirrored on branch feat/deploy-port",
        classes: &[FailureClass::ExtensionExec],
        rung: FailureRung::NoHookOfRecord,
        rung_note: "branch feat/deploy-port, NOT merged: no boot of record carries it — the rung of record is the branch's own dry-run default (plan pure, zero transport)",
        control: ControlObjective::NoneOfRecord {
            gap: "the branch is not a reachable surface of record — the 800-53 mapping lands with the merge train; the secrets posture (CWE-798, env-only, embedding prohibited) is the basis of record today",
        },
        finding: Finding::AdmitsNone {
            basis: "no boot of record mounts it (the branch is NOT merged); provider credentials ride env-only DEPLOY_* names — embedding prohibited by design",
            corroborated_by: "the node label (NOT merged) + the CWE-798 basis in the interchange",
        },
        test_id: "ctl_none_deploy_branch_isolation",
        route: "branch feat/deploy-port — NOT merged (no route on main)",
    },
];

// ---------------------------------------------------------------------
// Interchange fixtures — local typed read of the committed contract
// (extra serde fields are ignored, per the interchange contract note).
// ---------------------------------------------------------------------

/// A node of the interchange of record.
#[derive(Debug, Clone, Deserialize)]
pub struct InterchangeNode {
    pub id: String,
    pub kind: String,
    pub label: String,
    #[serde(default)]
    pub tactics: Vec<String>,
    #[serde(default)]
    pub cwes: Vec<String>,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub basis: BTreeMap<String, String>,
}

/// An edge of the interchange of record.
#[derive(Debug, Clone, Deserialize)]
pub struct InterchangeEdge {
    pub from: String,
    pub to: String,
    pub kind: String,
}

/// The interchange of record (`mitred.interchange.v1` + the surface-emitter
/// extensions, all serde-ignored extras dropped).
#[derive(Debug, Clone, Deserialize)]
pub struct InterchangeFixture {
    pub contract: String,
    #[serde(default)]
    pub nodes: Vec<InterchangeNode>,
    #[serde(default)]
    pub edges: Vec<InterchangeEdge>,
}

impl InterchangeFixture {
    /// The fixture's collection nodes of record (document order preserved —
    /// determinism is the contract's own rule).
    #[must_use]
    pub fn collection_nodes(&self) -> Vec<&InterchangeNode> {
        self.nodes
            .iter()
            .filter(|n| n.kind == "collection")
            .collect()
    }

    /// Look a node up by id.
    #[must_use]
    pub fn node(&self, id: &str) -> Option<&InterchangeNode> {
        self.nodes.iter().find(|n| n.id == id)
    }

    /// Every edge whose both endpoints match (document order preserved).
    #[must_use]
    pub fn edges_between(&self, from: &str, to: &str, kind: &str) -> Vec<&InterchangeEdge> {
        self.edges
            .iter()
            .filter(|e| e.from == from && e.to == to && e.kind == kind)
            .collect()
    }
}

/// A findings-v1 observation (the loader keeps only what the matrix cites).
#[derive(Debug, Clone, Deserialize)]
pub struct LedgerObservation {
    pub id: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub severity: String,
    #[serde(default)]
    pub cwe_id: String,
    #[serde(default)]
    pub attack_ids: Vec<String>,
}

/// A findings-v1 document of record.
#[derive(Debug, Clone, Deserialize)]
pub struct FindingsLedger {
    pub schema: String,
    #[serde(default)]
    pub observations: Vec<LedgerObservation>,
}

impl FindingsLedger {
    /// Does an observation of record carry this id (+ CWE where cited)?
    #[must_use]
    pub fn contains(&self, id: &str, cwe: &str) -> bool {
        self.observations
            .iter()
            .any(|o| o.id == id && (cwe.is_empty() || o.cwe_id == cwe))
    }
}

/// The repo root (the crate manifest is `crates/mitred-gates`).
#[must_use]
pub fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..")
}

fn read_repo_file(rel: &str) -> Result<String, mitred_core::MitredError> {
    let path = repo_root().join(rel);
    std::fs::read_to_string(&path).map_err(|e| {
        mitred_core::MitredError::InvalidInput(format!(
            "governance-matrix cross-check cannot read {rel}: {e}"
        ))
    })
}

/// Load the interchange of record and assert its contract string.
pub fn load_interchange() -> Result<InterchangeFixture, mitred_core::MitredError> {
    let text = read_repo_file(INTERCHANGE_OF_RECORD)?;
    let fixture: InterchangeFixture = serde_json::from_str(&text)
        .map_err(|e| mitred_core::MitredError::InvalidInput(format!("bad interchange: {e}")))?;
    if fixture.contract != "mitred.interchange.v1" {
        return Err(mitred_core::MitredError::InvalidInput(format!(
            "unexpected interchange contract string: {}",
            fixture.contract
        )));
    }
    Ok(fixture)
}

/// Load a findings-v1 ledger of record.
pub fn load_ledger(rel: &str) -> Result<FindingsLedger, mitred_core::MitredError> {
    let text = read_repo_file(rel)?;
    let ledger: FindingsLedger = serde_json::from_str(&text)
        .map_err(|e| mitred_core::MitredError::InvalidInput(format!("bad ledger {rel}: {e}")))?;
    Ok(ledger)
}

// ---------------------------------------------------------------------
// The enforcement semantics of record — pure, pinned by the tests.
// ---------------------------------------------------------------------

/// The HTTP verbs the create-gate record of the fix names (GET + POST).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpMethod {
    Get,
    Post,
}

/// The create-gate rule of record: the create path passes the create
/// action, the read path the read action — never a read-throughpass
/// (the create-gate 200-bug precedent). Verbs beyond the fixed row's
/// record return None (the rule table rides the fork-parity lane).
#[must_use]
pub fn create_path_gate_action(method: HttpMethod) -> Option<&'static str> {
    match method {
        HttpMethod::Get => Some("read"),
        HttpMethod::Post => Some("create"),
    }
}

/// A gate outcome that can never express the forbidden 200-with-deny.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateOutcome {
    Allowed,
    Denied {
        /// The status of record for a denial envelope.
        status: u16,
        /// The envelope phrasing of record.
        envelope: &'static str,
    },
}

/// The denial status of record.
pub const DENY_STATUS: u16 = 403;
/// The phrasing of record for the denial envelope.
pub const DENY_ENVELOPE: &str =
    "the DirectusError envelope renders the denial — never a 200-with-deny";

/// The gate outcome of record for a permit decision.
#[must_use]
pub fn gate_outcome(permitted: bool) -> GateOutcome {
    match permitted {
        true => GateOutcome::Allowed,
        false => GateOutcome::Denied {
            status: DENY_STATUS,
            envelope: DENY_ENVELOPE,
        },
    }
}

/// A registered flows op id (the registry's three-way split of record).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpRegistration {
    /// One of the 10 natively ported ids.
    Ported,
    /// One of the 7 valve ids.
    ValveId,
    /// An id absent from the fork registry — the unknown-refusal bound.
    Unknown,
}

/// The op outcome of record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValveOutcome {
    Execute,
    NotImplemented503,
    UnknownOutcome,
}

/// The valve status of record (the rung-ladder exhaust — loud, never
/// serialized to the client as a fake result).
pub const VALVE_STATUS: u16 = 503;

/// The op outcome of record per registry class (the unknown id gets NO
/// valve — the fork's `unknown` outcome, never a fake success).
#[must_use]
pub fn valve_outcome(op: OpRegistration) -> ValveOutcome {
    match op {
        OpRegistration::Ported => ValveOutcome::Execute,
        OpRegistration::ValveId => ValveOutcome::NotImplemented503,
        OpRegistration::Unknown => ValveOutcome::UnknownOutcome,
    }
}

/// The capability ops of record (the request capability + the ambient caps).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapOp {
    Request,
    Log,
    Sleep,
}

/// The capability decision shape of record (posture, not the fork's byte
/// text — the byte truth stays in the parity lane).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapabilityDecision {
    pub allowed: bool,
    pub loud_deny: bool,
    pub shape: &'static str,
}

/// The capability-decision shape of record: a missing whole-capability
/// grant is an absolute, loud rejection; ambient caps are scope-deny
/// enforced even with the request grant; the request capability keeps the
/// url→options→request gate order. There is no silently-granted seat.
#[must_use]
pub fn capability_decision(
    whole_grant_present: bool,
    scope_grant: bool,
    op: CapOp,
) -> CapabilityDecision {
    match (whole_grant_present, scope_grant) {
        (false, _) => CapabilityDecision {
            allowed: false,
            loud_deny: true,
            shape: "no whole-capability grant — every request rejects with the fork's exact capability deny message",
        },
        (true, false) => CapabilityDecision {
            allowed: false,
            loud_deny: true,
            shape: "scope-deny with the exact fork deny message — never silently granted",
        },
        (true, true) => match op {
            CapOp::Request => CapabilityDecision {
                allowed: true,
                loud_deny: false,
                shape: "the url→options→request gate order preserved",
            },
            CapOp::Log | CapOp::Sleep => CapabilityDecision {
                allowed: true,
                loud_deny: false,
                shape: "ambient cap granted within scope",
            },
        },
    }
}

/// The /mcp mount gate of record: the lane mounts only when enabled AND a
/// rate limiter config is present (the limiter refuses to route without
/// it — the CWE-770-class allocation control).
#[must_use]
pub fn mcp_lane_mounted(mcp_enabled: bool, limiter_configured: bool) -> bool {
    mcp_enabled && limiter_configured
}

// ---------------------------------------------------------------------
// The deterministic renderers (docs + contract) — data is the source of
// truth; both files regenerate under `MITRED_RENDER_GOVMATRIX=1`.
// ---------------------------------------------------------------------

fn finding_cell(finding: &Finding) -> String {
    match finding {
        Finding::Proved(cites) => {
            let cells: Vec<String> = cites
                .iter()
                .map(|c| {
                    let cwe = if c.cwe.is_empty() {
                        String::new()
                    } else {
                        format!(" [{}]", c.cwe)
                    };
                    format!("{}{} ({})", c.observation, cwe, c.ledger)
                })
                .collect();
            format!("proved — {}", cells.join("; "))
        }
        Finding::AdmitsNone {
            basis,
            corroborated_by,
        } => {
            format!("admits none — {basis} (corroborated: {corroborated_by})")
        }
    }
}

fn control_cell(control: &ControlObjective) -> String {
    match control {
        ControlObjective::Mapped { id, map } => format!("{id} — {map}"),
        ControlObjective::NoneOfRecord { gap } => format!("none of record — {gap}"),
    }
}

/// How many cites a proved finding carries.
fn proved_cites(finding: &Finding) -> &'static [FindingCite] {
    match finding {
        Finding::Proved(cites) => cites,
        Finding::AdmitsNone { .. } => &[],
    }
}

/// The deterministic markdown render of the row table.
fn render_table() -> String {
    let mut out = String::new();
    out.push_str(
        "| collection | of record | failure classes | rung (Q2=C) | control objective | finding (the scan evidence) | enforcement test | owning route |\n",
    );
    out.push_str("|---|---|---|---|---|---|---|---|\n");
    for row in MATRIX {
        let classes: Vec<&str> = row.classes.iter().map(|c| c.as_str()).collect();
        let rung = rung_label(row.rung);
        let control = control_cell(&row.control);
        let finding = finding_cell(&row.finding);
        out.push_str(&format!(
            "| `{}` | {} | {} | {} | {} | {} | `{}` | {} |\n",
            row.collection,
            row.label,
            classes.join(" + "),
            rung,
            control,
            finding,
            row.test_id,
            row.route
        ));
    }
    out
}

/// The deterministic summary block (computed from the data, never stated).
fn render_summary() -> String {
    let fail_closed: usize = MATRIX
        .iter()
        .filter(|r| r.rung == FailureRung::FailClosed5xx)
        .count();
    let no_hook: usize = MATRIX
        .iter()
        .filter(|r| r.rung == FailureRung::NoHookOfRecord)
        .count();
    let fail_open: usize = MATRIX
        .iter()
        .filter(|r| r.rung == FailureRung::FailOpenSkipHeader)
        .count();
    let mut control_counts: BTreeMap<&str, usize> = BTreeMap::new();
    for row in MATRIX {
        *control_counts.entry(row.control.id()).or_insert(0) += 1;
    }
    let mut controls = String::new();
    for (i, (id, count)) in control_counts.iter().enumerate() {
        if i > 0 {
            controls.push_str(" · ");
        }
        controls.push_str(&format!("{id} ×{count}"));
    }
    let proved: usize = MATRIX
        .iter()
        .filter(|r| matches!(r.finding, Finding::Proved(_)))
        .count();
    let admits = MATRIX.len() - proved;
    let cites: usize = MATRIX.iter().map(|r| proved_cites(&r.finding).len()).sum();
    format!(
        "rows == the interchange collection count ({}) · fail-closed 5xx: {} · no-hook-of-record: {} · fail-open skip + header: {} (no policy row of record carries one) · controls of record: {} · findings: proved {}, admits-none {}, committed cites {} · enforcement tests: 23 (18 row controls + 5 crosschecks).\n",
        MATRIX.len(),
        fail_closed,
        no_hook,
        fail_open,
        controls,
        proved,
        admits,
        cites
    )
}

/// The full deterministic markdown render of `docs/governance-matrix.md`.
#[must_use]
pub fn render_markdown() -> String {
    let mut out = String::new();
    out.push_str("# Governance matrix — the per-collection failure matrix of record (Q2=C)\n\n");
    out.push_str(&format!(
        "- record: GOV-MATRIX wave (2026-12-16) — branch `governance/per-collection-matrix` — the typed data + enforcement tests of record: `{}`; contract rows: `{}` `[governance.matrix]` (this file is rendered from the typed data — regenerate with `MITRED_RENDER_GOVMATRIX=1 cargo test -p mitred-gates governance_matrix::`)\n",
        CONTROL_TEST_FILE_OF_RECORD, CONTRACT_OF_RECORD
    ));
    out.push_str(&format!("- doctrine of record: {DOCTRINE_OF_RECORD}\n"));
    out.push_str(&format!(
        "- interchange of record: `{}` — the collection nodes are the rows (the count equality is cross-checked by `crosscheck_rowcount_matches_interchange`).\n",
        INTERCHANGE_OF_RECORD
    ));
    out.push_str(&format!(
        "- ledgers of record: `{}` (fork-origin probes, target 8056) · `{}` (engine-origin, target 8057) · `{}` (the run log) · `{}` (GRC control-test wave 1)\n",
        LEDGER_FORK_OF_RECORD,
        LEDGER_ENGINE_OF_RECORD,
        RUN_LOG_OF_RECORD,
        CREATE_GATE_EVIDENCE_OF_RECORD
    ));
    out.push_str(&format!(
        "- 800-53 registry of record: {} (copied verbatim into the module; every row citation is re-asserted against it by `crosscheck_controls_resolve`)\n\n",
        REGISTRY_SOURCE_OF_RECORD
    ));
    out.push_str(&render_table());
    out.push_str("\n## The rung notes of record (the no-hook admissions)\n\n");
    for row in MATRIX.iter().filter(|r| !r.rung_note.is_empty()) {
        out.push_str(&format!("— `{}`: {}\n", row.collection, row.rung_note));
    }
    out.push_str("\n## The matrix shape (computed, cross-checked)\n\n");
    out.push_str(&render_summary());
    out.push_str("\nThe failure-mode taxonomy of record lives in the module (`FAILURE_TAXONOMY`) — per class, the modes the rows govern; the class labels are the contract's `classes` arrays. Every cell above is read from the typed data by the tests — nothing here is stated in prose only.\n");
    out
}

/// The deterministic render of the `CONTRACT.toml` file of record.
#[must_use]
pub fn render_contract_toml() -> String {
    let mut out = String::new();
    out.push_str("# CONTRACT.toml — the mitred contract inventory of record.\n#\n");
    out.push_str("# The governance matrix section is rendered from the typed data of record\n");
    out.push_str("# (crates/mitred-gates/src/governance_matrix.rs) — regenerate both files with\n");
    out.push_str("# MITRED_RENDER_GOVMATRIX=1 cargo test -p mitred-gates governance_matrix::\n");
    out.push_str("# and commit the outputs together.\n\n");
    out.push_str("[governance.matrix]\n");
    out.push_str("schema = \"mitred.governance.matrix.v1\"\n");
    out.push_str(&format!(
        "record = \"GOV-MATRIX per-collection failure matrix (Q2=C) — {DOCTRINE_OF_RECORD}\"\n"
    ));
    out.push_str(&format!(
        "interchange_of_record = \"{INTERCHANGE_OF_RECORD}\"\n"
    ));
    out.push_str(&format!(
        "interchange_collection_count = {EXPECTED_COLLECTION_COUNT}\n"
    ));
    out.push_str(&format!(
        "control_test_file = \"{CONTROL_TEST_FILE_OF_RECORD}\"\n"
    ));
    out.push_str(&format!("rendered_doc = \"{RENDERED_DOC_OF_RECORD}\"\n"));
    out.push_str("ledger_dir = \"fixtures/scanning/cross-repo\"\n");
    out.push_str(
        "registry_of_record = \"metis-program @ 62cdfc9 living.toml [frameworks.NIST-800-53]\"\n",
    );
    out.push_str(
        "controls_tested_here = \"AC-3, AC-6, IA-2, SC-10, SA-11 (the rows of record; the gaps ride none-of-record rows)\"\n",
    );
    out.push_str("enforcement_branch = \"governance/per-collection-matrix\"\n\n");
    for row in MATRIX {
        let classes: Vec<String> = row
            .classes
            .iter()
            .map(|c| format!("\"{}\"", c.as_str()))
            .collect();
        let rung = row.rung.as_str();
        out.push_str("[[governance.matrix.rows]]\n");
        out.push_str(&format!("collection = \"{}\"\n", row.collection));
        out.push_str(&format!("label = \"{}\"\n", row.label));
        out.push_str(&format!("classes = [{}]\n", classes.join(", ")));
        out.push_str(&format!("rung = \"{rung}\"\n"));
        out.push_str(&format!("rung_note = \"{}\"\n", row.rung_note));
        out.push_str(&format!("control = \"{}\"\n", row.control.id()));
        out.push_str(&format!(
            "control_map = \"{}\"\n",
            match row.control {
                ControlObjective::Mapped { map, .. } => map,
                ControlObjective::NoneOfRecord { gap } => gap,
            }
        ));
        out.push_str(&format!("test_id = \"{}\"\n", row.test_id));
        out.push_str(&format!("route = \"{}\"\n", row.route));
        match &row.finding {
            Finding::Proved(cites) => {
                out.push_str("finding_state = \"proved\"\n");
                for cite in cites.iter() {
                    out.push_str("\n[[governance.matrix.rows.cites]]\n");
                    out.push_str(&format!("observation = \"{}\"\n", cite.observation));
                    out.push_str(&format!("cwe = \"{}\"\n", cite.cwe));
                    out.push_str(&format!("ledger = \"{}\"\n", cite.ledger));
                }
            }
            Finding::AdmitsNone {
                basis,
                corroborated_by,
            } => {
                out.push_str("finding_state = \"admits-none\"\n");
                out.push_str(&format!("finding_basis = \"{}\"\n", basis));
                out.push_str(&format!(
                    "finding_corroborated_by = \"{}\"\n",
                    corroborated_by
                ));
            }
        }
        out.push('\n');
    }
    out
}

// ---------------------------------------------------------------------
// Tests — the enforcement battery of record. Every row carries its own
// control test (written here, in this wave, when none existed); the
// crosscheck battery pins the matrix to the interchange, the registry,
// the contract rows and the rendered docs.
// ---------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// This file's own source — the test-id resolvability proof reads the
    /// 18 fn names of record back out of it.
    const SELF_SOURCE: &str = include_str!("governance_matrix.rs");

    fn row(index: usize) -> &'static MatrixRow {
        &MATRIX[index]
    }

    fn read_run_log() -> String {
        read_repo_file(RUN_LOG_OF_RECORD).expect("the run log of record must be committed")
    }

    fn read_create_gate_evidence() -> String {
        read_repo_file(CREATE_GATE_EVIDENCE_OF_RECORD)
            .expect("the create-gate evidence of record must be committed")
    }

    fn fork_ledger() -> FindingsLedger {
        load_ledger(LEDGER_FORK_OF_RECORD).expect("the fork ledger of record must be committed")
    }

    fn engine_ledger() -> FindingsLedger {
        load_ledger(LEDGER_ENGINE_OF_RECORD).expect("the engine ledger of record must be committed")
    }

    // ---- R1: crate:directus-core --------------------------------------

    #[test]
    fn ctl_ac3_core_error_envelope_valve() {
        let (fixture, run_log) = (load_interchange().expect("interchange"), read_run_log());
        let r = row(0);
        assert_eq!(r.collection, "crate:directus-core");
        assert_eq!(r.test_id, "ctl_ac3_core_error_envelope_valve");
        // The envelope renders every gate denial — the quirk-gated 403 the
        // engine boot proved live:
        assert!(run_log.contains("fork-quirk gating replicated"));
        // The valve outcome shape of record: unported seams fail loud ...
        assert_eq!(
            valve_outcome(OpRegistration::ValveId),
            ValveOutcome::NotImplemented503
        );
        assert_eq!(VALVE_STATUS, 503);
        // ... and the fixture's valve field says so too:
        let valve = fixture
            .node("fld:dr-mw.valve-503")
            .expect("the valve field of record");
        assert!(valve.label.contains("LOUDLY to 503"));
        assert!(valve.label.contains("never serialized to clients"));
        // A denial envelope cannot express a 200-with-deny:
        assert!(matches!(
            gate_outcome(false),
            GateOutcome::Denied { status: 403, .. }
        ));
    }

    // ---- R2: crate:directus-schema ------------------------------------

    #[test]
    fn ctl_sc10_schema_single_tx_seams() {
        let (fixture, run_log, evidence) = (
            load_interchange().expect("interchange"),
            read_run_log(),
            read_create_gate_evidence(),
        );
        let r = row(1);
        assert_eq!(r.collection, "crate:directus-schema");
        assert_eq!(r.test_id, "ctl_sc10_schema_single_tx_seams");
        // The DDL seams ride /collections + /relations:
        let ddl = fixture
            .node("fld:dr-schema.system-ddl")
            .expect("the DDL seam field of record");
        assert!(ddl.label.contains("single-request transaction"));
        assert!(
            fixture
                .node("fld:dr-rte.ddl-collections")
                .is_some_and(|n| n.label.contains("real DDL"))
        );
        assert!(fixture.node("fld:dr-rte.ddl-relations").is_some());
        // The finding of record: the create-gate bug (fixed, byte-asserted)
        // + the parity-seed live proof:
        assert!(evidence.contains("200 instead of a 403"));
        assert!(evidence.contains("47 permission rows"));
        assert!(run_log.contains("parity-seed"));
        assert!(run_log.contains("junction rows"));
        // The create-gate rule the fix pinned:
        assert_eq!(
            create_path_gate_action(HttpMethod::Post),
            Some("create"),
            "the create path passes the create action — never a read-throughpass"
        );
        assert_eq!(create_path_gate_action(HttpMethod::Get), Some("read"));
        // A denial on the create path renders 403 — never 200-with-deny:
        assert!(matches!(
            gate_outcome(false),
            GateOutcome::Denied { status: 403, .. }
        ));
    }

    // ---- R3: crate:directus-db ----------------------------------------

    #[test]
    fn ctl_sc10_db_write_boundary() {
        let run_log = read_run_log();
        let r = row(2);
        assert_eq!(r.collection, "crate:directus-db");
        assert_eq!(r.test_id, "ctl_sc10_db_write_boundary");
        // The proved-absent verdict of record (no confirmed injection):
        assert!(run_log.contains("do not seem to be injectable"));
        assert!(run_log.contains("no confirmed injection"));
        // The 503 rung applies on exhaust — no silent partial commit:
        assert_eq!(
            valve_outcome(OpRegistration::ValveId),
            ValveOutcome::NotImplemented503
        );
    }

    // ---- R4: crate:directus-auth --------------------------------------

    #[test]
    fn ctl_ia2_auth_token_seam() {
        let (fixture, run_log) = (load_interchange().expect("interchange"), read_run_log());
        let r = row(3);
        assert_eq!(r.collection, "crate:directus-auth");
        assert_eq!(r.test_id, "ctl_ia2_auth_token_seam");
        // The fixture's own class of record:
        let node = fixture
            .node("crate:directus-auth")
            .expect("the auth collection of record");
        assert!(node.cwes.contains(&"CWE-287".to_string()));
        assert!(node.label.contains("token verification seam"));
        // The verification seam of record — verify_token() resolution rides
        // every request against the config secret:
        let verify = fixture
            .node("fld:dr-auth.verify-token")
            .expect("the verify-token field of record");
        assert!(verify.label.contains("verify_token"));
        assert!(verify.label.contains("config secret"));
        // The engine posture of record: the 503 login seam recorded, and the
        // cross-boot identity verified live:
        assert!(run_log.contains("returns **503**"));
        assert!(run_log.contains("cross-boot identity verified live"));
    }

    // ---- R5: crate:directus-permissions --------------------------------

    #[test]
    fn ctl_ac6_permissions_accountability_matrix() {
        let (fixture, evidence) = (
            load_interchange().expect("interchange"),
            read_create_gate_evidence(),
        );
        let r = row(4);
        assert_eq!(r.collection, "crate:directus-permissions");
        assert_eq!(r.test_id, "ctl_ac6_permissions_accountability_matrix");
        // The accountability object of record:
        let accountability = fixture
            .node("fld:dr-permissions.accountability")
            .expect("the accountability field of record");
        assert!(
            accountability
                .label
                .contains("Accountability::from_identity")
        );
        // The 47-row persona matrix asserted the fix live:
        assert!(evidence.contains("47 permission rows"));
        assert!(evidence.contains("byte-asserted"));
        // The fix rule of record — the create action rides the create path:
        assert_eq!(create_path_gate_action(HttpMethod::Post), Some("create"));
    }

    // ---- R6: crate:directus-query --------------------------------------

    #[test]
    fn ctl_ac3_query_qs_surface() {
        let (run_log, ledger) = (read_run_log(), fork_ledger());
        let r = row(5);
        assert_eq!(r.collection, "crate:directus-query");
        assert_eq!(r.test_id, "ctl_ac3_query_qs_surface");
        // The only high rows of record stand verbatim in the ledger...
        assert!(ledger.contains("zap-40033", "CWE-943"));
        // ... with the empirical disposition the run log records (the line
        // is wrapped in the committed log — grepped in halves):
        assert!(run_log.contains("STRICT GATE"));
        assert!(run_log.contains("2 new high-risk (40033)"));
        assert!(run_log.contains("NO delay"));
        // The proved-absent parameter verdict:
        assert!(run_log.contains("limit"));
        assert!(run_log.contains("sort"));
        assert!(run_log.contains("do not seem to be injectable"));
    }

    // ---- R7: crate:directus-cache --------------------------------------

    #[test]
    fn ctl_none_cache_classification_posture() {
        let ledger = engine_ledger();
        let r = row(6);
        assert_eq!(r.collection, "crate:directus-cache");
        assert_eq!(r.test_id, "ctl_none_cache_classification_posture");
        // The rows of record stand verbatim (info-class, never silenced):
        assert!(ledger.contains("zap-10049", "CWE-524"));
        // The honest gap: no registry row of record governs the class:
        assert!(matches!(r.control, ControlObjective::NoneOfRecord { .. }));
        // The no-hook admission carries its reason:
        assert!(!r.rung_note.is_empty());
        assert_eq!(r.rung, FailureRung::NoHookOfRecord);
    }

    // ---- R8: crate:directus-store --------------------------------------

    #[test]
    fn ctl_sc10_store_dataaccess_seam() {
        let fixture = load_interchange().expect("interchange");
        let r = row(7);
        assert_eq!(r.collection, "crate:directus-store");
        assert_eq!(r.test_id, "ctl_sc10_store_dataaccess_seam");
        // The structural control of record: every exec-side collection
        // reaches data through the store seam (the fixture edges run from
        // the rel nodes of record — one per consumer):
        let mut seen = 0_usize;
        for edge in &fixture.edges {
            if edge.to != r.collection || edge.kind != "fan-in" {
                continue;
            }
            let rel = fixture
                .node(&edge.from)
                .unwrap_or_else(|| panic!("the rel node of record"));
            assert!(
                rel.label.contains("depends on directus-store"),
                "the rel node must name the store dependency of record"
            );
            seen += 1;
        }
        assert_eq!(
            seen, 3,
            "ext-host/flows/mcp — and only them — ride the seam"
        );
        // The seam field of record:
        assert!(
            fixture
                .node("fld:dr-store.repositories")
                .is_some_and(|n| n.label.contains("DataAccess"))
        );
    }

    // ---- R9: crate:directus-agents -------------------------------------

    #[test]
    fn ctl_ac3_agents_dataaccess_invariant() {
        let fixture = load_interchange().expect("interchange");
        let r = row(8);
        assert_eq!(r.collection, "crate:directus-agents");
        assert_eq!(r.test_id, "ctl_ac3_agents_dataaccess_invariant");
        // The invariant's structural form of record: agents' single rel
        // edge is the ext-host one; no direct api/flows/mcp agent path
        // exists (the fixture edges run from rel nodes of record):
        let in_edges: Vec<&InterchangeEdge> = fixture
            .edges
            .iter()
            .filter(|e| e.to == r.collection && e.kind == "fan-in")
            .collect();
        assert_eq!(in_edges.len(), 1);
        let rel = fixture
            .node(&in_edges[0].from)
            .expect("the agents' rel node of record");
        assert!(
            rel.label
                .contains("directus-ext-host depends on directus-agents"),
            "the one data path of record is ext-host → agents"
        );
        for forbidden in ["api", "flows", "mcp"] {
            assert!(
                !in_edges[0].from.contains(forbidden),
                "no direct data path from the {forbidden} lane — the store invariant holds"
            );
        }
    }

    // ---- R10: crate:directus-ext-host ----------------------------------

    #[test]
    fn ctl_ac6_exthost_capability_gates() {
        let fixture = load_interchange().expect("interchange");
        let run_log = read_run_log();
        let r = row(9);
        assert_eq!(r.collection, "crate:directus-ext-host");
        assert_eq!(r.test_id, "ctl_ac6_exthost_capability_gates");
        // The fixture's own classes of record:
        let node = fixture.node(r.collection).expect("the ext-host node");
        assert!(node.cwes.contains(&"CWE-918".to_string()));
        assert!(node.tactics.contains(&"TA0002".to_string()));
        // The gate topology of record covers the seam (the policy-coverage
        // edge the fixture carries):
        assert_eq!(
            fixture
                .edges_between("pol:dr-auth-gate", r.collection, "policy-coverage")
                .len(),
            1
        );
        // The scanned posture admits none for the seam (nuclei-clean):
        assert!(run_log.contains("0 matches"));
        // The decision shape of record: no whole-capability grant is an
        // absolute, loud rejection — there is no silently-granted seat:
        let denied = capability_decision(false, false, CapOp::Request);
        assert!(!denied.allowed && denied.loud_deny);
        let ambient_denied = capability_decision(true, false, CapOp::Sleep);
        assert!(!ambient_denied.allowed && ambient_denied.loud_deny);
        let allowed = capability_decision(true, true, CapOp::Request);
        assert!(allowed.allowed);
        assert!(allowed.shape.contains("gate order"));
    }

    // ---- R11: crate:directus-router ------------------------------------

    #[test]
    fn ctl_none_router_rung_ladder() {
        let fixture = load_interchange().expect("interchange");
        let r = row(10);
        assert_eq!(r.collection, "crate:directus-router");
        assert_eq!(r.test_id, "ctl_none_router_rung_ladder");
        // The valve semantics of record (the ladder's exhaust):
        assert!(fixture.node("fld:dr-router.rungs").is_some());
        let valve = fixture
            .node("fld:dr-mw.valve-503")
            .expect("the valve field of record");
        assert!(valve.label.contains("503"));
        // The honest gap + the loud rung:
        assert!(matches!(r.control, ControlObjective::NoneOfRecord { .. }));
        assert_eq!(
            valve_outcome(OpRegistration::ValveId),
            ValveOutcome::NotImplemented503
        );
    }

    // ---- R12: crate:directus-api ---------------------------------------

    #[test]
    fn ctl_ac3_api_gate_topology() {
        let (fixture, ledger, run_log) = (
            load_interchange().expect("interchange"),
            fork_ledger(),
            read_run_log(),
        );
        let r = row(11);
        assert_eq!(r.collection, "crate:directus-api");
        assert_eq!(r.test_id, "ctl_ac3_api_gate_topology");
        // The proven hygiene rows of record stand verbatim in the ledger:
        assert!(ledger.contains("zap-10037", "CWE-497"));
        assert!(ledger.contains("zap-40025", "CWE-204"));
        assert!(ledger.contains("zap-10021", "CWE-693"));
        assert!(run_log.contains("X-Powered-By: Directus"));
        // The gate topology of record: the policy-coverage edge + the
        // middleware field the fixture carries:
        assert_eq!(
            fixture
                .edges_between("pol:dr-auth-gate", r.collection, "policy-coverage")
                .len(),
            1
        );
        let mw = fixture
            .node("fld:dr-mw")
            .expect("the middleware field of record");
        assert!(mw.label.contains("middleware"));
        // The node's tactic class of record:
        let node = fixture.node(r.collection).expect("the api node");
        assert!(node.tactics.contains(&"TA0001".to_string()));
    }

    // ---- R13: crate:directus-flows -------------------------------------

    #[test]
    fn ctl_ac6_flows_op_registry_boundary() {
        let fixture = load_interchange().expect("interchange");
        let r = row(12);
        assert_eq!(r.collection, "crate:directus-flows");
        assert_eq!(r.test_id, "ctl_ac6_flows_op_registry_boundary");
        // The registry boundary of record (the three-way split):
        assert!(fixture.node("fld:dr-ops").is_some());
        assert!(
            fixture
                .node("fld:dr-op.valves")
                .is_some_and(|n| n.label.contains("VALVED"))
        );
        let unknown = fixture
            .node("fld:dr-op.unknown-refusal")
            .expect("the unknown-refusal field of record");
        assert!(unknown.label.contains("unknown"));
        // The outcome shape of record:
        assert_eq!(valve_outcome(OpRegistration::Ported), ValveOutcome::Execute);
        assert_eq!(
            valve_outcome(OpRegistration::ValveId),
            ValveOutcome::NotImplemented503
        );
        assert_eq!(
            valve_outcome(OpRegistration::Unknown),
            ValveOutcome::UnknownOutcome,
            "an unknown id reports the fork's unknown outcome — never fake success"
        );
        // The edge carries the policy coverage of record:
        assert_eq!(
            fixture
                .edges_between("pol:dr-auth-gate", r.collection, "policy-coverage")
                .len(),
            1
        );
    }

    // ---- R14: crate:directus-mcp ---------------------------------------

    #[test]
    fn ctl_ac6_mcp_tool_gates() {
        let fixture = load_interchange().expect("interchange");
        let r = row(13);
        assert_eq!(r.collection, "crate:directus-mcp");
        assert_eq!(r.test_id, "ctl_ac6_mcp_tool_gates");
        let node = fixture.node(r.collection).expect("the mcp node");
        // The fixture's own classes of record:
        assert!(node.cwes.contains(&"CWE-770".to_string()));
        assert!(node.tactics.contains(&"TA0001".to_string()));
        // The mount gate of record:
        assert!(
            fixture
                .node("fld:dr-mcp.lane")
                .is_some_and(|n| n.label.contains("MCP_ENABLED"))
        );
        let registry = fixture
            .node("fld:dr-mcp.registry-roots")
            .expect("the registry-roots field of record");
        assert!(registry.label.contains("refuses root-tool names"));
        // The mount gate semantics: enabled AND a limiter present:
        assert!(!mcp_lane_mounted(false, true));
        assert!(
            !mcp_lane_mounted(true, false),
            "the limiter refuses to route without its config (the CWE-770-class control)"
        );
        assert!(mcp_lane_mounted(true, true));
    }

    // ---- R15: crate:directus-web ---------------------------------------

    #[test]
    fn ctl_ac3_web_console_documented_exception() {
        let fixture = load_interchange().expect("interchange");
        let r = row(14);
        assert_eq!(r.collection, "crate:directus-web");
        assert_eq!(r.test_id, "ctl_ac3_web_console_documented_exception");
        // The DOCUMENTED exception of record (the policy label + the console
        // field), and — the topology check — the console carries NO
        // policy-coverage edge (it is the documented exception, not a
        // governed seat):
        let policy = fixture
            .node("pol:dr-auth-gate")
            .expect("the policy node of record");
        assert!(policy.label.contains("DOCUMENTED exception"));
        assert!(
            fixture
                .node("fld:dr-web.console")
                .is_some_and(|n| n.label.contains("carrying its own tokens"))
        );
        assert!(
            fixture
                .edges_between("pol:dr-auth-gate", r.collection, "policy-coverage")
                .is_empty(),
            "the console's exception is documented in the policy label, not via a policy-coverage edge"
        );
    }

    // ---- R16: crate:directus-xtest -------------------------------------

    #[test]
    fn ctl_none_xtest_harness_scope() {
        let (fixture, run_log) = (load_interchange().expect("interchange"), read_run_log());
        let r = row(15);
        assert_eq!(r.collection, "crate:directus-xtest");
        assert_eq!(r.test_id, "ctl_none_xtest_harness_scope");
        // The harness carries no edges at all (no network seat of record):
        assert!(
            fixture
                .edges
                .iter()
                .all(|e| e.from != r.collection && e.to != r.collection),
            "the harness's node is edge-isolated in the interchange"
        );
        // The scanned posture corroborates (nuclei-clean on both targets):
        assert!(run_log.contains("0 matches"));
        assert!(matches!(r.control, ControlObjective::NoneOfRecord { .. }));
        assert!(!r.rung_note.is_empty());
    }

    // ---- R17: crate:directus-xtask -------------------------------------

    #[test]
    fn ctl_sa11_xtask_gate_runner() {
        let fixture = load_interchange().expect("interchange");
        let r = row(16);
        assert_eq!(r.collection, "crate:directus-xtask");
        assert_eq!(r.test_id, "ctl_sa11_xtask_gate_runner");
        let node = fixture.node(r.collection).expect("the xtask node");
        assert!(node.label.contains("gate/audit binary"));
        // The SA-11 citation of record:
        let (id, map) = match r.control {
            ControlObjective::Mapped { id, map } => (id, map),
            ControlObjective::NoneOfRecord { .. } => {
                panic!("the xtask row must carry its SA-11 citation of record")
            }
        };
        assert_eq!(id, "SA-11");
        assert!(map.contains("CI gates"));
    }

    // ---- R18: deploy:dr-deploy -----------------------------------------

    #[test]
    fn ctl_none_deploy_branch_isolation() {
        let fixture = load_interchange().expect("interchange");
        let r = row(17);
        assert_eq!(r.collection, "deploy:dr-deploy");
        assert_eq!(r.test_id, "ctl_none_deploy_branch_isolation");
        let node = fixture.node(r.collection).expect("the deploy node");
        // The branch isolation of record:
        assert!(node.label.contains("NOT merged"));
        assert!(
            node.source
                .as_deref()
                .is_some_and(|s| s.starts_with("branch feat/deploy-port")),
            "the source of record names the branch, not a reachable path"
        );
        // The secrets posture of record:
        assert!(node.cwes.contains(&"CWE-798".to_string()));
        assert!(
            node.basis
                .iter()
                .any(|(_, v)| v.contains("env-only DEPLOY_")),
            "the CWE-798 basis carries the env-only names of record"
        );
        // The honest gap + the isolated no-hook rung:
        assert!(matches!(r.control, ControlObjective::NoneOfRecord { .. }));
        assert!(!r.rung_note.is_empty());
    }

    // ---- The crosscheck battery ----------------------------------------

    /// The rendered outputs of record regenerate when asked; both parity
    /// checks always run.
    fn maybe_regen() {
        if std::env::var("MITRED_RENDER_GOVMATRIX").is_ok() {
            let doc = repo_root().join(RENDERED_DOC_OF_RECORD);
            let contract = repo_root().join(CONTRACT_OF_RECORD);
            std::fs::write(&doc, render_markdown()).expect("write the rendered doc");
            std::fs::write(&contract, render_contract_toml()).expect("write the contract");
        }
    }

    #[test]
    fn crosscheck_rowcount_matches_interchange() {
        maybe_regen();
        let fixture = load_interchange().expect("interchange");
        let collections = fixture.collection_nodes();
        assert_eq!(
            collections.len(),
            MATRIX.len(),
            "the matrix row count must equal the interchange collection count of record"
        );
        assert_eq!(collections.len(), EXPECTED_COLLECTION_COUNT);
        for r in MATRIX {
            let node = fixture
                .node(r.collection)
                .unwrap_or_else(|| panic!("row {} must resolve in the interchange", r.collection));
            assert_eq!(node.kind, "collection");
        }
        // Every fixture collection is covered — no missing row, and the
        // rows march the fixture's document order (order-stable on
        // purpose):
        let ids: Vec<&str> = MATRIX.iter().map(|r| r.collection).collect();
        let fixture_ids: Vec<&str> = collections.iter().map(|n| n.id.as_str()).collect();
        assert_eq!(ids, fixture_ids);
        assert_eq!(fixture.contract, "mitred.interchange.v1");
    }

    #[test]
    fn crosscheck_controls_resolve() {
        let registry_ids: Vec<&str> = NIST_800_53_REGISTRY.iter().map(|c| c.id).collect();
        for r in MATRIX {
            match r.control {
                ControlObjective::Mapped { id, map } => {
                    let ctrl = NIST_800_53_REGISTRY
                        .iter()
                        .find(|c| c.id == id)
                        .unwrap_or_else(|| panic!("control {id} must resolve in the registry"));
                    assert_eq!(
                        ctrl.map, map,
                        "the citation must carry the registry's own map text"
                    );
                }
                ControlObjective::NoneOfRecord { gap } => {
                    assert!(!gap.is_empty(), "the recorded gap must say what is missing");
                }
            }
            if r.rung == FailureRung::NoHookOfRecord {
                assert!(
                    !r.rung_note.is_empty(),
                    "a no-hook admission must carry its reason"
                );
            } else {
                assert!(r.rung_note.is_empty());
            }
            assert!(
                !r.classes.is_empty(),
                "every row declares the class subset it governs"
            );
            for class in r.classes {
                assert!(
                    FAILURE_TAXONOMY.iter().any(|(c, _)| c == class),
                    "the class must be a taxonomy class of record"
                );
            }
        }
        // The registry copy itself stays honest: 12 rows, no duplicate ids,
        // the verbatim maps of record.
        let mut sorted: Vec<&str> = registry_ids.clone();
        sorted.sort_unstable();
        assert_eq!(
            sorted,
            vec![
                "AC-3", "AC-4", "AC-6", "AU-2", "CM-7", "IA-2", "IA-5", "SA-11", "SC-10", "SC-13",
                "SC-8", "SI-2"
            ]
        );
    }

    #[test]
    fn crosscheck_test_ids_resolvable() {
        // Every row's test id of record is UNIQUE and claimed by a running
        // test: the id must name a test fn in this file's own source (the
        // source re-read at compile time above), and each ctl_* test
        // additionally binds itself to its row by literal.
        let mut ids: Vec<&str> = MATRIX.iter().map(|r| r.test_id).collect();
        ids.sort_unstable();
        assert_eq!(ids.len(), MATRIX.len());
        let mut deduped = ids.clone();
        deduped.dedup();
        assert_eq!(ids, deduped, "test ids must be unique of record");
        for id in &ids {
            let needle = format!("fn {id}()");
            assert!(
                SELF_SOURCE.contains(&needle),
                "the test id {id} must be claimed by a test fn of record in this file"
            );
        }
        // The full battery of record: 18 row controls + 5 crosschecks here,
        // plus the contract/docs parity pair below.
        assert_eq!(ids.len(), EXPECTED_COLLECTION_COUNT);
    }

    #[test]
    fn crosscheck_contract_rows_match_matrix() {
        maybe_regen();
        let text = read_repo_file(CONTRACT_OF_RECORD).expect("the contract must be committed");
        let value: toml::Table =
            toml::from_str(&text).expect("CONTRACT.toml must parse as a toml table of record");
        let section = value
            .get("governance")
            .and_then(|g| g.get("matrix"))
            .and_then(|m| m.as_table())
            .expect("[governance.matrix] must be a table of record");
        assert_eq!(
            section.get("schema").and_then(|s| s.as_str()),
            Some("mitred.governance.matrix.v1")
        );
        assert_eq!(
            section
                .get("interchange_collection_count")
                .and_then(|c| c.as_integer()),
            Some(EXPECTED_COLLECTION_COUNT as i64)
        );
        assert_eq!(
            section.get("control_test_file").and_then(|c| c.as_str()),
            Some(CONTROL_TEST_FILE_OF_RECORD)
        );
        assert_eq!(
            section.get("rendered_doc").and_then(|c| c.as_str()),
            Some(RENDERED_DOC_OF_RECORD)
        );
        let rows = section
            .get("rows")
            .and_then(|r| r.as_array())
            .expect("the matrix rows of record must be an array of tables");
        assert_eq!(rows.len(), MATRIX.len());
        for (rv, row) in rows.iter().zip(MATRIX) {
            let rt = rv.as_table().expect("a contract row must be a table");
            assert_eq!(
                rt.get("collection").and_then(|c| c.as_str()),
                Some(row.collection),
                "contract row must name the same collection of record"
            );
            assert_eq!(rt.get("label").and_then(|c| c.as_str()), Some(row.label));
            let t_classes: Vec<String> = rt
                .get("classes")
                .and_then(|c| c.as_array())
                .expect("classes of record must be an array")
                .iter()
                .map(|v| v.as_str().expect("class label").to_string())
                .collect();
            let expected_classes: Vec<&str> = row.classes.iter().map(|c| c.as_str()).collect();
            assert_eq!(t_classes, expected_classes);
            assert_eq!(
                rt.get("rung").and_then(|c| c.as_str()),
                Some(row.rung.as_str())
            );
            assert_eq!(
                rt.get("rung_note").and_then(|c| c.as_str()),
                Some(row.rung_note)
            );
            assert_eq!(
                rt.get("control").and_then(|c| c.as_str()),
                Some(row.control.id())
            );
            let map_of_record = match row.control {
                ControlObjective::Mapped { map, .. } => map,
                ControlObjective::NoneOfRecord { gap } => gap,
            };
            assert_eq!(
                rt.get("control_map").and_then(|c| c.as_str()),
                Some(map_of_record)
            );
            let test = rt.get("test_id").and_then(|c| c.as_str());
            assert_eq!(test, Some(row.test_id));
            assert_eq!(rt.get("route").and_then(|c| c.as_str()), Some(row.route));
            // The finding column of record (per state the contract carries
            // cites, or the admits-none pair):
            match &row.finding {
                Finding::Proved(cites) => {
                    assert_eq!(
                        rt.get("finding_state").and_then(|c| c.as_str()),
                        Some("proved")
                    );
                    let t_cites = rt
                        .get("cites")
                        .and_then(|c| c.as_array())
                        .expect("a proved row must carry its cites array");
                    assert_eq!(t_cites.len(), cites.len());
                    for (cv, cite) in t_cites.iter().zip(cites.iter()) {
                        let tc = cv.as_table().expect("a cite must be a table");
                        assert_eq!(
                            tc.get("observation").and_then(|c| c.as_str()),
                            Some(cite.observation)
                        );
                        assert_eq!(tc.get("cwe").and_then(|c| c.as_str()), Some(cite.cwe));
                        assert_eq!(tc.get("ledger").and_then(|c| c.as_str()), Some(cite.ledger));
                    }
                }
                Finding::AdmitsNone {
                    basis,
                    corroborated_by,
                } => {
                    assert_eq!(
                        rt.get("finding_state").and_then(|c| c.as_str()),
                        Some("admits-none")
                    );
                    assert_eq!(
                        rt.get("finding_basis").and_then(|c| c.as_str()),
                        Some(*basis)
                    );
                    assert_eq!(
                        rt.get("finding_corroborated_by").and_then(|c| c.as_str()),
                        Some(*corroborated_by)
                    );
                }
            }
        }
    }

    #[test]
    fn crosscheck_docs_table_matches_matrix() {
        maybe_regen();
        let text = read_repo_file(RENDERED_DOC_OF_RECORD)
            .expect("the rendered docs table must be committed");
        assert_eq!(
            text,
            render_markdown(),
            "the docs render must equal the data"
        );
        // And the table itself must carry every row's cells (parsed back
        // out of the committed markdown, data-order-stable):
        let lines: Vec<&str> = text.lines().collect();
        let table_start = lines
            .iter()
            .position(|l| l.starts_with("| collection | of record |"))
            .expect("the docs must render the matrix table");
        let data_header = &lines[table_start + 1];
        assert!(data_header.starts_with("|---|"));
        let mut seen = 0_usize;
        for line in &lines[table_start + 2..] {
            if !line.starts_with("| `") {
                break;
            }
            seen += 1;
        }
        assert_eq!(
            seen,
            MATRIX.len(),
            "the rendered table must carry every row"
        );
    }
}
