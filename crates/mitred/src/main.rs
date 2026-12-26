//! mitred — high-performance pentesting and automated security reporting.
//!
//! The CLI pipeline, in order (Leo's operating model, 2026-12-10):
//!
//! ```text
//! enumerate (feroxbuster/native lane, campaign repo walk)
//!   → assess (analyse) → pentest (scan, prove)
//!   → report (quantify, economics, report)
//! ```
//!
//! Disposition 2026-12-19 (docs/disposition-2026-12-19.md): the
//! `enumerate`/`graph`/`teams`/`disclose` scaffold subcommands and
//! their crates were discarded — enumeration is the adopted
//! feroxbuster lane (`mitred-native`) plus the campaign walk, the
//! real graph is `mitred-live`, and disclosure/team synthesis had
//! no consumer. Remaining scaffold subcommands load the config
//! (fail-closed), call their crate, print the scaffold notice and
//! exit non-zero.
//!
//! Exit codes: 0 = done (including all gates passing), 1 =
//! config/scope/usage error or a failed regression gate, 2 =
//! scaffold (the command is designed, not implemented).

#![forbid(unsafe_code)]

use clap::{Args, Parser, Subcommand};
use mitred_config::load_config;
use mitred_core::{MitredError, Operation};
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "mitred",
    version,
    about = "mitred — high-performance pentesting and automated security reporting (MITRE + Maître d')"
)]
struct Cli {
    /// Path to mitred.toml.
    #[arg(long, global = true, default_value = "mitred.toml")]
    config: String,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// OSINT candidate entities — feeds enumerate (see `mitred osint --help`).
    Osint {
        #[command(subcommand)]
        command: OsintCommands,
    },
    /// Fetch + normalize the pinned MITRE datasets (assess prerequisite).
    /// No path args: the fetch half (still scaffold). With `--attack`:
    /// the full-bundle load half — the committed pinned files (data/,
    /// the graduation data commit; data/README.md) load into one
    /// catalog snapshot `mitred report attack-surface --catalog`
    /// renders.
    Ingest {
        /// Path to the fetched ATT&CK enterprise STIX bundle
        /// (data/enterprise-attack.json, the version pin in
        /// docs/sources.md). Carries the M-id / `x_mitre_deprecated`
        /// invariant: 20.1 proves 268 courses-of-action = 44 M-id
        /// mitigations + 224 deprecated stubs (skip accounting).
        #[arg(long)]
        attack: Option<String>,
        /// Path to the D3FEND published counter mappings
        /// (data/d3fend-counters.json, the
        /// tools/build_d3fend_counters.py merge) — resolved against
        /// the ATT&CK catalog; skip classes recorded, never silent.
        /// Requires --attack (the resolutions run against it).
        #[arg(long)]
        counters: Option<String>,
        /// Snapshot output path — deterministic JSON (the
        /// OntologyCatalog the report's --catalog mode takes).
        #[arg(long)]
        catalog_out: Option<String>,
    },
    /// Ingest scanner findings v1 (mitred.findings/v1 — the directus-rs
    /// scanning contract) into the ontology: TESTED_BY scan-ran edges
    /// (surface/tool/posture/timestamp), EXPLOITS anchors behind the
    /// active/high/high-confidence gate, catalog cross-references, and
    /// the consumer mitred.findings.v1 document that
    /// `mitred report attack-surface` renders — the loop
    /// security CI → findings v1 → ontology edges → report.
    IngestFindings {
        /// Path to the findings artifact (mitred.findings/v1).
        #[arg(long)]
        findings: String,
        /// Path to the interchange hypergraph (mitred.interchange.v1);
        /// when given, the emitted tested-by rows resolve against its
        /// surfaces and the skipped rows are recorded.
        #[arg(long)]
        interchange: Option<String>,
        /// Output path for the graph emission (nodes + edges in the
        /// mitred_core graph vocabulary). Omit to print the summary only.
        #[arg(long)]
        graph_out: Option<String>,
        /// Output path for the consumer findings document
        /// (mitred.findings.v1). Omit to print the summary only.
        #[arg(long)]
        out: Option<String>,
    },
    /// AST hypergraph, fan-in/fan-out, clusters, DB schemas (stage 2: assess).
    Analyse,
    /// Scanner gates: sqlmap, OWASP ZAP, Nuclei (stage 3: pentest).
    Scan {
        /// Testing type pursued (required under an active bounty
        /// program so allowed_types is enforced; None is no wildcard).
        #[arg(long)]
        testing_type: Option<String>,
    },
    /// Run the regression gates (G1-G6) — the CI gate. Exits 0 when
    /// all gates pass, 1 when any gate fails. Reads the pipeline
    /// artifacts, compares with gates/baseline.json, writes
    /// gates/last-run.json. `mitred gate economic` runs the
    /// ECONOMIC-GATES wave's gates against the GRC tenant fixture
    /// instead (convergence, monotonicity, deadline feasibility, ALE
    /// sanity, control coverage, registry markets, cost sum).
    Gate {
        /// The gate section: omit for the regression gates (G1-G6);
        /// `economic` runs the wave's economic gates.
        #[command(subcommand)]
        section: Option<GateSection>,
        /// Directory with the pipeline artifacts (default: graph).
        #[arg(long, default_value = "graph")]
        artifacts_dir: String,
        /// Directory with baseline.json / last-run.json (default: gates).
        #[arg(long, default_value = "gates")]
        gates_dir: String,
        /// Re-record the baseline from this run.
        #[arg(long)]
        record_baseline: bool,
    },
    /// Proof-of-concept exploitation, proof-not-harm (stage 3: pentest).
    Prove,
    /// FAIR-style quantified risk per finding (feeds the report).
    Quantify,
    /// Almgren-Chriss governor, BSM, DCF/NPV, three-statement (feeds the report).
    Economics,
    /// Render the whitehat report (stage 4: report) — or an inner
    /// report form: `mitred report attack-surface` is the validated
    /// use case (interchange + findings v1 -> deterministic report).
    Report {
        #[command(subcommand)]
        command: Option<ReportCommands>,
    },
    /// Validate the scope record (fail-closed). Works today.
    Scope,
    /// Adversarial dogfood campaign: enumerate an authorised local repo,
    /// optionally native-scan a loopback fixture, and run
    /// intel/verification/Bayesian/GNN/complexity machinery into
    /// substantiated artifacts (mitred-campaign). Candidates stay
    /// candidate-unverified; closed lanes are recorded, never faked.
    Campaign {
        /// Authorised local target repo (read-only enumeration).
        #[arg(long)]
        target_repo: String,
        /// Interchange hypergraph JSON (mitred.interchange.v1).
        #[arg(long)]
        interchange: Option<String>,
        /// Findings register JSON (mitred.findings/v1).
        #[arg(long)]
        findings: Option<String>,
        /// Catalog snapshot JSON (mitred ingest --catalog-out); omit for
        /// the embedded sample catalog (labelled as such in artifacts).
        #[arg(long)]
        catalog: Option<String>,
        /// Caller-supplied intel file fetched at the edge, as
        /// kind=path (kind: kev|nvd|osv|exploitdb). Repeatable. The
        /// runner fetches nothing; omit for an explicitly empty,
        /// labelled intel snapshot.
        #[arg(long = "intel")]
        intel: Vec<String>,
        /// Product term anchoring candidate CWE intel queries
        /// (default: directus, the campaign target product).
        #[arg(long)]
        intel_product: Option<String>,
        /// Loopback fixture origin, e.g. http://127.0.0.1:18057.
        /// Non-loopback/hostname/https refused fail-closed.
        #[arg(long)]
        loopback: Option<String>,
        /// Param template with one {value} for active probes.
        #[arg(long)]
        param_template: Option<String>,
        /// Testing type pursued on the loopback lane (required
        /// under an active bounty program).
        #[arg(long)]
        testing_type: Option<String>,
        /// Caller-supplied timestamp (determinism; no clock reads).
        /// Required: a defaulted instant would falsify provenance.
        #[arg(long)]
        recorded_at: String,
        /// Artifact output directory.
        #[arg(long)]
        out: String,
        /// Policy signer trust file (root-signed public JSON).
        /// Omit (and no MITRED_POLICY_TRUST_FILE): campaign trusts
        /// nobody and promotion blocks named — fail-closed until a
        /// signer is configured (`mitred policy-signer generate`).
        #[arg(long)]
        policy_trust_file: Option<String>,
        /// Pinned trust root id (or MITRED_POLICY_TRUST_ROOT_ID).
        /// Required with a trust file: unanchored trust refuses.
        #[arg(long)]
        policy_trust_root_id: Option<String>,
        /// Pinned trust root verifying key hex (or
        /// MITRED_POLICY_TRUST_ROOT_KEY_HEX).
        #[arg(long)]
        policy_trust_root_key_hex: Option<String>,
    },
    /// FindingPolicy signer custody: generate / rotate / revoke /
    /// list / sign. Explicit acts only; no key is ever generated
    /// implicitly and secrets never print.
    PolicySigner {
        #[command(subcommand)]
        command: PolicySignerCommands,
    },
}

/// PKCS#11 flags for an existing trust-root key on a token.
/// Root generation into an HSM is token-side; these flags adopt
/// that key. The PIN is read only from the named env var.
#[derive(Args, Clone, Default)]
struct RootPkcs11Args {
    /// Sign trust root inside PKCS#11 HSM (feature hsm-pkcs11):
    /// module path. Mechanism probe refuses tokens without
    /// CKM_ML_DSA; no software fallback.
    #[arg(long = "root-pkcs11-module")]
    root_pkcs11_module: Option<String>,
    #[arg(long = "root-pkcs11-token-label")]
    root_pkcs11_token_label: Option<String>,
    #[arg(long = "root-pkcs11-key-label")]
    root_pkcs11_key_label: Option<String>,
    #[arg(long = "root-pkcs11-signer-id")]
    root_pkcs11_signer_id: Option<String>,
    /// Env var carrying HSM user PIN (never the PIN itself;
    /// default MITRED_POLICY_ROOT_HSM_PIN).
    #[arg(long = "root-pkcs11-pin-env")]
    root_pkcs11_pin_env: Option<String>,
}

impl RootPkcs11Args {
    fn any(&self) -> bool {
        self.root_pkcs11_module.is_some()
            || self.root_pkcs11_token_label.is_some()
            || self.root_pkcs11_key_label.is_some()
            || self.root_pkcs11_signer_id.is_some()
            || self.root_pkcs11_pin_env.is_some()
    }
}

/// PKCS#11 flags for the successor root in `rotate-root`.
#[derive(Args, Clone, Default)]
struct NewRootPkcs11Args {
    /// Successor root already on PKCS#11 token (feature
    /// hsm-pkcs11): module path. No software fallback.
    #[arg(long = "new-root-pkcs11-module")]
    new_root_pkcs11_module: Option<String>,
    #[arg(long = "new-root-pkcs11-token-label")]
    new_root_pkcs11_token_label: Option<String>,
    #[arg(long = "new-root-pkcs11-key-label")]
    new_root_pkcs11_key_label: Option<String>,
    #[arg(long = "new-root-pkcs11-signer-id")]
    new_root_pkcs11_signer_id: Option<String>,
    /// Env var carrying HSM user PIN (never the PIN itself;
    /// default MITRED_POLICY_ROOT_HSM_PIN).
    #[arg(long = "new-root-pkcs11-pin-env")]
    new_root_pkcs11_pin_env: Option<String>,
}

/// Normalised PKCS#11 root selection handed to the opener,
/// whichever flag prefix supplied it.
struct Pkcs11RootSelection<'a> {
    module: &'a Option<String>,
    token_label: &'a Option<String>,
    key_label: &'a Option<String>,
    signer_id: &'a Option<String>,
    pin_env: &'a Option<String>,
    prefix: &'a str,
}

impl<'a> From<&'a RootPkcs11Args> for Pkcs11RootSelection<'a> {
    fn from(args: &'a RootPkcs11Args) -> Self {
        Self {
            module: &args.root_pkcs11_module,
            token_label: &args.root_pkcs11_token_label,
            key_label: &args.root_pkcs11_key_label,
            signer_id: &args.root_pkcs11_signer_id,
            pin_env: &args.root_pkcs11_pin_env,
            prefix: "root",
        }
    }
}

impl<'a> From<&'a NewRootPkcs11Args> for Pkcs11RootSelection<'a> {
    fn from(args: &'a NewRootPkcs11Args) -> Self {
        Self {
            module: &args.new_root_pkcs11_module,
            token_label: &args.new_root_pkcs11_token_label,
            key_label: &args.new_root_pkcs11_key_label,
            signer_id: &args.new_root_pkcs11_signer_id,
            pin_env: &args.new_root_pkcs11_pin_env,
            prefix: "new-root",
        }
    }
}

impl Pkcs11RootSelection<'_> {
    fn any(&self) -> bool {
        self.module.is_some()
            || self.token_label.is_some()
            || self.key_label.is_some()
            || self.signer_id.is_some()
            || self.pin_env.is_some()
    }
}

/// How the trust root is presented for a mutation: secret file,
/// OS-keyring seed, PKCS#11 token, or the root env pair. Exactly
/// one source; combinations refuse.
#[derive(Args, Clone, Default)]
struct RootCustodyArgs {
    /// Trust root secret file (root re-signs after mutation;
    /// or MITRED_POLICY_ROOT_ID + MITRED_POLICY_ROOT_SEED_HEX).
    #[arg(long)]
    root_secret_file: Option<String>,
    /// Trust root seed custodied in OS keyring under this id.
    #[arg(long)]
    root_os_keyring_signer_id: Option<String>,
    #[command(flatten)]
    root_pkcs11: RootPkcs11Args,
}

#[derive(Subcommand)]
enum PolicySignerCommands {
    /// Generate a new signer: secret file create-new at 0600,
    /// registered active in the trust file, audit line appended.
    Generate {
        #[arg(long)]
        signer_id: String,
        /// Custody: file (0600 secret file) or os-keyring
        /// (Secret Service seed custody, feature os-keyring).
        #[arg(long, default_value = "file")]
        custody: String,
        #[arg(long)]
        secret_file: Option<String>,
        #[arg(long)]
        trust_file: String,
        /// Caller-supplied timestamp (no clock reads in records).
        #[arg(long)]
        at: String,
        #[command(flatten)]
        root: RootCustodyArgs,
    },
    /// Rotate: generate successor, register active, retire old
    /// (old records keep verifying; old key must not sign).
    Rotate {
        #[arg(long)]
        old_signer_id: String,
        #[arg(long)]
        new_signer_id: String,
        #[arg(long, default_value = "file")]
        custody: String,
        #[arg(long)]
        secret_file: Option<String>,
        #[arg(long)]
        trust_file: String,
        #[arg(long)]
        at: String,
        #[command(flatten)]
        root: RootCustodyArgs,
    },
    /// Revoke a signer: its records refuse at every seam.
    RevokeSigner {
        #[arg(long)]
        signer_id: String,
        #[arg(long)]
        trust_file: String,
        #[arg(long)]
        at: String,
        #[command(flatten)]
        root: RootCustodyArgs,
    },
    /// Revoke one policy record version.
    RevokeRecord {
        #[arg(long)]
        finding_id: String,
        #[arg(long)]
        version: u32,
        #[arg(long)]
        trust_file: String,
        #[arg(long)]
        at: String,
        #[command(flatten)]
        root: RootCustodyArgs,
    },
    /// List trusted signers (ids + status only, never key material
    /// beyond the public verifying-key fingerprint length).
    List {
        #[arg(long)]
        trust_file: String,
        /// Pinned trust root id (or env anchor pair).
        #[arg(long)]
        trust_root_id: Option<String>,
        /// Pinned trust root verifying key hex (or env anchor pair).
        #[arg(long)]
        trust_root_key_hex: Option<String>,
    },
    /// Generate the trust root signer and a root-signed empty
    /// trust file. Prints the anchor (root id + verifying key
    /// hex) to pin out-of-band. Explicit act; root key is a
    /// distinct purpose from every policy signer.
    GenerateRoot {
        #[arg(long)]
        root_id: String,
        /// Custody: file, os-keyring, or pkcs11 (adopt an
        /// existing token-side root key via --root-pkcs11-*;
        /// generation into the HSM is token-side).
        #[arg(long, default_value = "file")]
        custody: String,
        #[arg(long)]
        secret_file: Option<String>,
        #[command(flatten)]
        root_pkcs11: RootPkcs11Args,
        #[arg(long)]
        trust_file: String,
        #[arg(long)]
        at: String,
    },
    /// Root-sign an existing trust file. Unsigned legacy files
    /// require --allow-legacy-unsigned (explicit, audit-logged
    /// migration); signed files must verify under this root.
    SignTrust {
        #[arg(long)]
        trust_file: String,
        #[command(flatten)]
        root: RootCustodyArgs,
        #[arg(long)]
        allow_legacy_unsigned: bool,
        #[arg(long)]
        at: String,
    },
    /// Verify a trust file against the pinned root anchor.
    VerifyTrust {
        #[arg(long)]
        trust_file: String,
        #[arg(long)]
        trust_root_id: Option<String>,
        #[arg(long)]
        trust_root_key_hex: Option<String>,
        #[arg(long)]
        at: String,
    },
    /// Rotate the trust root: old root verifies, new root signs
    /// generation+1 naming its predecessor. Re-pin the printed
    /// anchor out-of-band or load refuses — by design.
    RotateRoot {
        #[arg(long)]
        trust_file: String,
        #[command(flatten)]
        root: RootCustodyArgs,
        #[arg(long)]
        new_root_id: String,
        /// Successor custody: file, os-keyring, or pkcs11
        /// (adopt existing token key via --new-root-pkcs11-*).
        #[arg(long, default_value = "file")]
        custody: String,
        #[arg(long)]
        new_secret_file: Option<String>,
        #[command(flatten)]
        new_root_pkcs11: NewRootPkcs11Args,
        /// Record the old root as revoked in the signed payload.
        #[arg(long)]
        revoke_old: bool,
        #[arg(long)]
        at: String,
    },
    /// Sign a FindingPolicy JSON file with a custodied signer
    /// (secret file, or env when --secret-file is omitted).
    Sign {
        #[arg(long)]
        policy: String,
        #[arg(long)]
        secret_file: Option<String>,
        /// Sign with seed custodied in OS keyring under this id.
        #[arg(long)]
        os_keyring_signer_id: Option<String>,
        /// Sign inside PKCS#11 HSM (feature hsm-pkcs11): module path.
        #[arg(long)]
        pkcs11_module: Option<String>,
        #[arg(long)]
        pkcs11_token_label: Option<String>,
        #[arg(long)]
        pkcs11_key_label: Option<String>,
        #[arg(long)]
        pkcs11_signer_id: Option<String>,
        /// Env var carrying HSM user PIN (never the PIN itself).
        #[arg(long, default_value = "MITRED_POLICY_HSM_PIN")]
        pkcs11_pin_env: String,
        #[arg(long)]
        trust_file: String,
        /// Pinned trust root id (or env anchor pair).
        #[arg(long)]
        trust_root_id: Option<String>,
        /// Pinned trust root verifying key hex (or env anchor pair).
        #[arg(long)]
        trust_root_key_hex: Option<String>,
        #[arg(long)]
        at: String,
        #[arg(long)]
        out: String,
    },
}

#[derive(Subcommand)]
enum OsintCommands {
    /// Build or refresh the candidate list for a market (default: ie).
    Enumerate {
        /// Market: only `ie` and `gb` are verified (Phase 1).
        #[arg(long, default_value = "ie")]
        market: String,
        /// Print what would be fetched without calling anything.
        #[arg(long)]
        dry_run: bool,
    },
    /// Attach the public footprint to one entity (passive).
    Enrich {
        /// Entity id, e.g. `ie-entity-0001`.
        entity_id: String,
    },
    /// List candidate entities (designation_status shown on every row).
    List {
        /// Market: only `ie` and `gb` are verified (Phase 1).
        #[arg(long, default_value = "ie")]
        market: String,
    },
    /// Full record for one entity.
    Show {
        /// Entity id, e.g. `ie-entity-0001`.
        entity_id: String,
    },
    /// Print the provider inventory (what each source needs, costs, limits).
    Sources,
    /// Re-check stored facts against their sources.
    Verify {
        /// Market: only `ie` and `gb` are verified (Phase 1).
        #[arg(long, default_value = "ie")]
        market: String,
    },
}

#[derive(Subcommand)]
enum ReportCommands {
    /// The validated use case: interchange + findings v1 -> a
    /// deterministic attack-surface report. Per directus-rs surface
    /// node (collection/field/relation/policy/agent): mapped ATT&CK
    /// techniques, CAPEC patterns, CWE weaknesses, D3FEND defenses,
    /// the heatmap vector (mitred.heatmap.v1), TESTED_BY coverage
    /// edges ingested from findings v1, and outstanding-defense gaps
    /// ranked by matchgorithm analytics (k-means risk tiers + GBDT
    /// exposure blend, λ calibrated by gradient descent).
    AttackSurface {
        /// Path to the interchange hypergraph JSON
        /// (mitred.interchange.v1 — fixture: fixtures/interchange/v1.json).
        #[arg(long)]
        interchange: String,
        /// Path to the findings-v1 JSON
        /// (mitred.findings.v1 — fixture: fixtures/findings/v1.json).
        #[arg(long)]
        findings: String,
        /// Output report path (markdown, deterministic).
        #[arg(long)]
        out: String,
        /// Path to a catalog snapshot (mitred ingest --catalog-out);
        /// when given the report maps the REAL bundles' ontology, not
        /// the embedded sample fixtures — the sample-vs-real
        /// distinction recorded in [contracts.matchgorithm].
        #[arg(long)]
        catalog: Option<String>,
        /// Output path for the matchgorithm analytics summary
        /// (risk tiers per surface, tier ordering, calibrated λ, the
        /// gap ranking) as deterministic JSON. Omit to skip.
        #[arg(long)]
        analytics: Option<String>,
    },
    /// The risk-financial report (ECONOMIC-GATES wave): per surface —
    /// CVSS v3.1/v4 severity correlation → loss-exceedance curve
    /// params → BSM premium + implied volatility (contracted
    /// assumptions) → the Almgren-Chriss mitigation schedule (per
    /// step: time, disruption, residual) → NIST 800-53 controls to
    /// execute next (priority ranked, cross-referenced to the
    /// ontology's D3FEND defenses) — then the regulation deadline
    /// calendar and the cents-exact cost breakdown. Deterministic
    /// markdown + JSON (two-run byte equality asserted before write).
    RiskFinancial {
        /// Path to the GRC tenant fixture
        /// (mitred.econ.tenant/v1 — fixture: fixtures/econ/healthcare-dc.toml).
        #[arg(long)]
        tenant: String,
        /// Path to a findings-v1 document (mitred.findings.v1 — the
        /// coupling's label + TESTED_BY coverage source); omit to use
        /// the committed fixture the golden renders from
        /// (fixtures/findings/v1.json, embedded).
        #[arg(long)]
        findings: Option<String>,
        /// Output report path (markdown, deterministic).
        #[arg(long)]
        out: String,
        /// Output path for the JSON form (omit to write markdown only).
        #[arg(long)]
        json_out: Option<String>,
    },
}

/// The gate sections.
#[derive(Subcommand)]
enum GateSection {
    /// The economic gates (ECONOMIC-GATES wave): convergence,
    /// monotonicity, deadline feasibility, ALE sanity, control
    /// coverage, registry markets, cost sum — against the embedded
    /// validated GRC tenant (the healthcare data-centre operator).
    Economic,
}

/// Policy signer custody CLI. Every act is explicit, audit-logged
/// beside the trust file (signer id + action only), and prints no
/// secret material. Unconfigured signing refuses named.
fn run_policy_signer(command: &PolicySignerCommands) -> Result<(), MitredError> {
    use mitred_verify::custody::{
        CustodyAudit, CustodySource, PolicySigner, TrustRootAnchor, TrustStoreConfig, append_audit,
        generate_to_secret_file, hex_encode, load_root_from_env, load_signer,
        sign_policy_custodied,
    };
    use std::path::{Path, PathBuf};
    fn audit(trust_file: &str, at: &str, action: &str, signer_id: &str, source: &str) {
        let path = PathBuf::from(format!("{trust_file}.audit.jsonl"));
        let entry = CustodyAudit {
            at: at.to_string(),
            action: action.to_string(),
            signer_id: signer_id.to_string(),
            source: source.to_string(),
        };
        if let Err(e) = append_audit(&path, &entry) {
            eprintln!("mitred: audit append failed: {e}");
        }
    }
    fn anchor_of(root: &dyn PolicySigner) -> Result<TrustRootAnchor, MitredError> {
        TrustRootAnchor::new(root.signer_id(), &hex_encode(&root.verifying_key_bytes()))
            .map_err(MitredError::InvalidInput)
    }
    fn anchor_from(
        id: &Option<String>,
        key_hex: &Option<String>,
    ) -> Result<TrustRootAnchor, MitredError> {
        match (id, key_hex) {
            (Some(id), Some(key)) => {
                TrustRootAnchor::new(id, key).map_err(MitredError::InvalidInput)
            }
            (None, None) => TrustRootAnchor::from_env().map_err(MitredError::InvalidInput),
            _ => Err(MitredError::InvalidInput(
                "--trust-root-id and --trust-root-key-hex must be given together".into(),
            )),
        }
    }
    /// Open an existing PKCS#11 token key as a signer. Mechanism
    /// probe (CKM_ML_DSA) lives in `Pkcs11PolicySigner::open`;
    /// absent mechanism, module, token, key or PIN env all refuse
    /// named — never a software fallback. PIN comes only from
    /// the named env var.
    fn open_pkcs11(
        module: &Option<String>,
        token_label: &Option<String>,
        key_label: &Option<String>,
        signer_id: &Option<String>,
        pin_env: &Option<String>,
        prefix: &str,
        expected_signer_id: Option<&str>,
    ) -> Result<Box<dyn PolicySigner>, MitredError> {
        let module = module.clone().ok_or_else(|| {
            MitredError::InvalidInput(format!(
                "--{prefix}-pkcs11-module required with --{prefix}-pkcs11-* flags; refusing"
            ))
        })?;
        let key_label = key_label.clone().ok_or_else(|| {
            MitredError::InvalidInput(format!(
                "--{prefix}-pkcs11-key-label required with --{prefix}-pkcs11-module"
            ))
        })?;
        let signer_id = match (signer_id.clone(), expected_signer_id) {
            (Some(id), Some(expected)) if id != expected => {
                return Err(MitredError::InvalidInput(format!(
                    "--{prefix}-pkcs11-signer-id {id} does not match root id {expected}; refusing"
                )));
            }
            (Some(id), _) => id,
            (None, Some(expected)) => expected.to_string(),
            (None, None) => {
                return Err(MitredError::InvalidInput(format!(
                    "--{prefix}-pkcs11-signer-id required with --{prefix}-pkcs11-module"
                )));
            }
        };
        let pin_env = pin_env
            .clone()
            .unwrap_or_else(|| "MITRED_POLICY_ROOT_HSM_PIN".to_string());
        if pin_env.trim().is_empty() {
            return Err(MitredError::InvalidInput(format!(
                "--{prefix}-pkcs11-pin-env must name an env var; refusing"
            )));
        }
        #[cfg(feature = "hsm-pkcs11")]
        {
            let config = mitred_verify::custody::Pkcs11Config {
                module_path: PathBuf::from(module),
                token_label: token_label.clone(),
                key_label,
                signer_id,
                pin_env,
            };
            let signer = mitred_verify::custody::Pkcs11PolicySigner::open(&config)
                .map_err(MitredError::InvalidInput)?;
            Ok(Box::new(signer))
        }
        #[cfg(not(feature = "hsm-pkcs11"))]
        {
            let _ = (module, token_label, key_label, signer_id, pin_env);
            Err(MitredError::InvalidInput(
                "PKCS#11 HSM root signing not compiled in (feature hsm-pkcs11 off); refusing — no software fallback"
                    .into(),
            ))
        }
    }
    fn load_root(
        root: &RootCustodyArgs,
    ) -> Result<(Box<dyn PolicySigner>, &'static str), MitredError> {
        let sources = usize::from(root.root_secret_file.is_some())
            + usize::from(root.root_os_keyring_signer_id.is_some())
            + usize::from(root.root_pkcs11.any());
        if sources > 1 {
            return Err(MitredError::InvalidInput(
                "--root-secret-file, --root-os-keyring-signer-id and --root-pkcs11-* are mutually exclusive"
                    .into(),
            ));
        }
        if let Some(path) = &root.root_secret_file {
            let signer = load_signer(&CustodySource::SecretFile(PathBuf::from(path)))
                .map_err(MitredError::InvalidInput)?;
            Ok((Box::new(signer), "root-file"))
        } else if let Some(id) = &root.root_os_keyring_signer_id {
            let signer = load_signer(&CustodySource::OsKeyring(id.clone()))
                .map_err(MitredError::InvalidInput)?;
            Ok((Box::new(signer), "root-os-keyring"))
        } else if root.root_pkcs11.any() {
            let signer = open_pkcs11(
                &root.root_pkcs11.root_pkcs11_module,
                &root.root_pkcs11.root_pkcs11_token_label,
                &root.root_pkcs11.root_pkcs11_key_label,
                &root.root_pkcs11.root_pkcs11_signer_id,
                &root.root_pkcs11.root_pkcs11_pin_env,
                "root",
                None,
            )?;
            Ok((signer, "root-pkcs11-hsm"))
        } else {
            let signer = load_root_from_env().map_err(MitredError::InvalidInput)?;
            Ok((Box::new(signer), "root-env"))
        }
    }
    /// Existing trust files must verify under the presented root
    /// before any mutation; absent files start empty and are
    /// root-signed on save.
    fn load_or_empty(
        trust_file: &str,
        root: &dyn PolicySigner,
    ) -> Result<TrustStoreConfig, MitredError> {
        if Path::new(trust_file).exists() {
            TrustStoreConfig::load_verified(Path::new(trust_file), &anchor_of(root)?)
                .map_err(MitredError::InvalidInput)
        } else {
            Ok(TrustStoreConfig::empty())
        }
    }
    fn resign_and_save(
        trust: &mut TrustStoreConfig,
        trust_file: &str,
        root: &dyn PolicySigner,
        root_source: &str,
        at: &str,
    ) -> Result<(), MitredError> {
        trust
            .sign_root(root, at)
            .map_err(MitredError::InvalidInput)?;
        trust
            .save(Path::new(trust_file))
            .map_err(MitredError::InvalidInput)?;
        audit(trust_file, at, "sign-trust", root.signer_id(), root_source);
        Ok(())
    }
    fn generate_custodied(
        custody: &str,
        signer_id: &str,
        secret_file: &Option<String>,
    ) -> Result<Box<dyn PolicySigner>, MitredError> {
        match custody {
            "file" => {
                let path = secret_file.as_deref().ok_or_else(|| {
                    MitredError::InvalidInput("--secret-file required for file custody".into())
                })?;
                let signer = generate_to_secret_file(signer_id, Path::new(path))
                    .map_err(MitredError::InvalidInput)?;
                Ok(Box::new(signer))
            }
            "os-keyring" => {
                #[cfg(feature = "os-keyring")]
                {
                    let signer = mitred_verify::custody::generate_to_store(
                        &mitred_verify::custody::OsKeyringSeedStore,
                        signer_id,
                    )
                    .map_err(MitredError::InvalidInput)?;
                    Ok(Box::new(signer))
                }
                #[cfg(not(feature = "os-keyring"))]
                {
                    let _ = signer_id;
                    Err(MitredError::InvalidInput(
                        "OS keyring custody not compiled in (feature os-keyring off); refusing"
                            .into(),
                    ))
                }
            }
            other => Err(MitredError::InvalidInput(format!(
                "unknown custody {other:?}: file or os-keyring"
            ))),
        }
    }
    /// Generate a fresh root (file/os-keyring) or adopt an
    /// existing token-side root key (pkcs11 custody; generation
    /// into the HSM is token-side, never simulated in software).
    fn generate_root_custodied(
        custody: &str,
        root_id: &str,
        secret_file: &Option<String>,
        pkcs11: Pkcs11RootSelection<'_>,
    ) -> Result<(Box<dyn PolicySigner>, &'static str), MitredError> {
        match custody {
            "pkcs11" => {
                if secret_file.is_some() {
                    return Err(MitredError::InvalidInput(
                        "--secret-file does not combine with pkcs11 root custody; refusing".into(),
                    ));
                }
                let signer = open_pkcs11(
                    pkcs11.module,
                    pkcs11.token_label,
                    pkcs11.key_label,
                    pkcs11.signer_id,
                    pkcs11.pin_env,
                    pkcs11.prefix,
                    Some(root_id),
                )?;
                Ok((signer, "root-pkcs11-hsm"))
            }
            "file" | "os-keyring" => {
                if pkcs11.any() {
                    return Err(MitredError::InvalidInput(
                        "PKCS#11 root flags require --custody pkcs11; refusing".into(),
                    ));
                }
                let signer = generate_custodied(custody, root_id, secret_file)?;
                Ok((
                    signer,
                    if custody == "file" {
                        "root-file"
                    } else {
                        "root-os-keyring"
                    },
                ))
            }
            other => Err(MitredError::InvalidInput(format!(
                "unknown custody {other:?}: file, os-keyring or pkcs11"
            ))),
        }
    }
    match command {
        PolicySignerCommands::Generate {
            signer_id,
            custody,
            secret_file,
            trust_file,
            at,
            root,
        } => {
            let (root, root_source) = load_root(root)?;
            let signer = generate_custodied(custody, signer_id, secret_file)?;
            let mut trust = load_or_empty(trust_file, root.as_ref())?;
            trust
                .register_active(signer_id, &signer.verifying_key_bytes(), at, None)
                .map_err(MitredError::InvalidInput)?;
            resign_and_save(&mut trust, trust_file, root.as_ref(), root_source, at)?;
            audit(trust_file, at, "generate", signer_id, custody);
            println!(
                "policy signer {signer_id} generated via {custody} custody,                  registered active in {trust_file}; loss means rotation, not recovery"
            );
            Ok(())
        }
        PolicySignerCommands::Rotate {
            old_signer_id,
            new_signer_id,
            custody,
            secret_file,
            trust_file,
            at,
            root,
        } => {
            let (root, root_source) = load_root(root)?;
            let mut trust = load_or_empty(trust_file, root.as_ref())?;
            if trust.signer(old_signer_id).is_none() {
                return Err(MitredError::InvalidInput(format!(
                    "signer {old_signer_id} not in trust file; rotation refused"
                )));
            }
            let signer = generate_custodied(custody, new_signer_id, secret_file)?;
            trust
                .register_active(
                    new_signer_id,
                    &signer.verifying_key_bytes(),
                    at,
                    Some(old_signer_id.clone()),
                )
                .map_err(MitredError::InvalidInput)?;
            trust
                .retire(old_signer_id)
                .map_err(MitredError::InvalidInput)?;
            resign_and_save(&mut trust, trust_file, root.as_ref(), root_source, at)?;
            audit(trust_file, at, "rotate", new_signer_id, custody);
            println!(
                "policy signer rotated: {new_signer_id} active, {old_signer_id} retired                  (old records verify, old key must not sign)"
            );
            Ok(())
        }
        PolicySignerCommands::RevokeSigner {
            signer_id,
            trust_file,
            at,
            root,
        } => {
            let (root, root_source) = load_root(root)?;
            let mut trust = load_or_empty(trust_file, root.as_ref())?;
            trust
                .revoke_signer(signer_id)
                .map_err(MitredError::InvalidInput)?;
            resign_and_save(&mut trust, trust_file, root.as_ref(), root_source, at)?;
            audit(trust_file, at, "revoke-signer", signer_id, "file");
            println!("policy signer {signer_id} revoked: its records refuse at every seam");
            Ok(())
        }
        PolicySignerCommands::RevokeRecord {
            finding_id,
            version,
            trust_file,
            at,
            root,
        } => {
            let (root, root_source) = load_root(root)?;
            let mut trust = load_or_empty(trust_file, root.as_ref())?;
            trust.revoke_record(finding_id, *version);
            resign_and_save(&mut trust, trust_file, root.as_ref(), root_source, at)?;
            audit(trust_file, at, "revoke-record", finding_id, "file");
            println!("policy record {finding_id} v{version} revoked");
            Ok(())
        }
        PolicySignerCommands::List {
            trust_file,
            trust_root_id,
            trust_root_key_hex,
        } => {
            let anchor = anchor_from(trust_root_id, trust_root_key_hex)?;
            let trust = TrustStoreConfig::load_verified(Path::new(trust_file), &anchor)
                .map_err(MitredError::InvalidInput)?;
            if let Some(sig) = &trust.root_signature {
                println!(
                    "trust root {} generation {} signed {}",
                    sig.root_id, sig.generation, sig.signed_at
                );
            }
            for signer in &trust.signers {
                println!(
                    "{} {:?} created {} rotated_from {}",
                    signer.signer_id,
                    signer.status,
                    signer.created_at,
                    signer.rotated_from.as_deref().unwrap_or("-")
                );
            }
            println!("{} revoked record(s)", trust.revoked_records.len());
            Ok(())
        }
        PolicySignerCommands::GenerateRoot {
            root_id,
            custody,
            secret_file,
            root_pkcs11,
            trust_file,
            at,
        } => {
            if Path::new(trust_file).exists() {
                return Err(MitredError::InvalidInput(format!(
                    "trust file {trust_file} already exists; generate-root                      creates a fresh signed trust file, refusing to replace"
                )));
            }
            let (root, root_source) = generate_root_custodied(
                custody,
                root_id,
                secret_file,
                Pkcs11RootSelection::from(root_pkcs11),
            )?;
            let mut trust = TrustStoreConfig::empty();
            resign_and_save(&mut trust, trust_file, root.as_ref(), root_source, at)?;
            audit(trust_file, at, "generate-root", root_id, root_source);
            if custody == "pkcs11" {
                println!(
                    "trust root {root_id} adopted from PKCS#11 token (generation token-side);                      signed empty trust file {trust_file}"
                );
            } else {
                println!(
                    "trust root {root_id} generated via {custody} custody;                      signed empty trust file {trust_file}"
                );
            }
            println!("pin out-of-band: MITRED_POLICY_TRUST_ROOT_ID={root_id}");
            println!(
                "pin out-of-band: MITRED_POLICY_TRUST_ROOT_KEY_HEX={}",
                hex_encode(&root.verifying_key_bytes())
            );
            Ok(())
        }
        PolicySignerCommands::SignTrust {
            trust_file,
            root,
            allow_legacy_unsigned,
            at,
        } => {
            let (root, root_source) = load_root(root)?;
            let mut trust = match TrustStoreConfig::load_verified(
                Path::new(trust_file),
                &anchor_of(root.as_ref())?,
            ) {
                Ok(trust) => trust,
                Err(e) if *allow_legacy_unsigned => {
                    let legacy = TrustStoreConfig::load_legacy_unsigned(Path::new(trust_file))
                        .map_err(MitredError::InvalidInput)?;
                    if legacy.root_signature.is_some() {
                        return Err(MitredError::InvalidInput(format!(
                            "trust file is signed but does not verify under                              root {} ({e}); legacy migration does not                              override a failed signature, refusing",
                            root.signer_id()
                        )));
                    }
                    audit(
                        trust_file,
                        at,
                        "legacy-migration",
                        root.signer_id(),
                        root_source,
                    );
                    legacy
                }
                Err(e) => return Err(MitredError::InvalidInput(e)),
            };
            resign_and_save(&mut trust, trust_file, root.as_ref(), root_source, at)?;
            println!(
                "trust file {trust_file} root-signed by {}",
                root.signer_id()
            );
            Ok(())
        }
        PolicySignerCommands::VerifyTrust {
            trust_file,
            trust_root_id,
            trust_root_key_hex,
            at,
        } => {
            let anchor = anchor_from(trust_root_id, trust_root_key_hex)?;
            let trust = TrustStoreConfig::load_verified(Path::new(trust_file), &anchor)
                .map_err(MitredError::InvalidInput)?;
            audit(trust_file, at, "verify-trust", &anchor.root_id, "anchor");
            let sig = trust.root_signature.as_ref().expect("verified signature");
            println!(
                "trust file {trust_file} verified: root {} generation {}                  signed {} signers {} revoked_records {} revoked_roots {}",
                sig.root_id,
                sig.generation,
                sig.signed_at,
                trust.signers.len(),
                trust.revoked_records.len(),
                trust.revoked_roots.len()
            );
            Ok(())
        }
        PolicySignerCommands::RotateRoot {
            trust_file,
            root,
            new_root_id,
            custody,
            new_secret_file,
            new_root_pkcs11,
            revoke_old,
            at,
        } => {
            let (old_root, _old_root_source) = load_root(root)?;
            let mut trust = TrustStoreConfig::load_verified(
                Path::new(trust_file),
                &anchor_of(old_root.as_ref())?,
            )
            .map_err(MitredError::InvalidInput)?;
            let (new_root, new_root_source) = generate_root_custodied(
                custody,
                new_root_id,
                new_secret_file,
                Pkcs11RootSelection::from(new_root_pkcs11),
            )?;
            trust
                .rotate_root(old_root.as_ref(), new_root.as_ref(), at, *revoke_old)
                .map_err(MitredError::InvalidInput)?;
            trust
                .save(Path::new(trust_file))
                .map_err(MitredError::InvalidInput)?;
            audit(trust_file, at, "rotate-root", new_root_id, new_root_source);
            audit(trust_file, at, "sign-trust", new_root_id, new_root_source);
            println!(
                "trust root rotated: {} -> {new_root_id}{}; re-pin the anchor                  out-of-band or load refuses",
                old_root.signer_id(),
                if *revoke_old {
                    " (old root revoked)"
                } else {
                    ""
                }
            );
            println!("pin out-of-band: MITRED_POLICY_TRUST_ROOT_ID={new_root_id}");
            println!(
                "pin out-of-band: MITRED_POLICY_TRUST_ROOT_KEY_HEX={}",
                hex_encode(&new_root.verifying_key_bytes())
            );
            Ok(())
        }
        PolicySignerCommands::Sign {
            policy,
            secret_file,
            os_keyring_signer_id,
            pkcs11_module,
            pkcs11_token_label,
            pkcs11_key_label,
            pkcs11_signer_id,
            pkcs11_pin_env,
            trust_file,
            trust_root_id,
            trust_root_key_hex,
            at,
            out,
        } => {
            let anchor = anchor_from(trust_root_id, trust_root_key_hex)?;
            let trust = TrustStoreConfig::load_verified(Path::new(trust_file), &anchor)
                .map_err(MitredError::InvalidInput)?;
            let text = std::fs::read_to_string(policy).map_err(|e| {
                MitredError::InvalidInput(format!("policy file {policy} unreadable: {e}"))
            })?;
            let mut record: mitred_verify::validation::FindingPolicy = serde_json::from_str(&text)
                .map_err(|e| {
                    MitredError::InvalidInput(format!("policy file {policy} malformed: {e}"))
                })?;
            let (signer_id, source_label): (String, &'static str) =
                if let Some(module) = pkcs11_module {
                    #[cfg(feature = "hsm-pkcs11")]
                    {
                        let config = mitred_verify::custody::Pkcs11Config {
                            module_path: PathBuf::from(module),
                            token_label: pkcs11_token_label.clone(),
                            key_label: pkcs11_key_label.clone().ok_or_else(|| {
                                MitredError::InvalidInput(
                                    "--pkcs11-key-label required with --pkcs11-module".into(),
                                )
                            })?,
                            signer_id: pkcs11_signer_id.clone().ok_or_else(|| {
                                MitredError::InvalidInput(
                                    "--pkcs11-signer-id required with --pkcs11-module".into(),
                                )
                            })?,
                            pin_env: pkcs11_pin_env.clone(),
                        };
                        let signer = mitred_verify::custody::Pkcs11PolicySigner::open(&config)
                            .map_err(MitredError::InvalidInput)?;
                        mitred_verify::custody::sign_policy_with_signer(
                            &mut record,
                            &signer,
                            &trust,
                            at,
                        )
                        .map_err(MitredError::InvalidInput)?;
                        (
                            mitred_verify::custody::PolicySigner::signer_id(&signer).to_string(),
                            "pkcs11-hsm",
                        )
                    }
                    #[cfg(not(feature = "hsm-pkcs11"))]
                    {
                        let _ = (
                            module,
                            pkcs11_token_label,
                            pkcs11_key_label,
                            pkcs11_signer_id,
                            pkcs11_pin_env,
                        );
                        return Err(MitredError::InvalidInput(
                            "PKCS#11 HSM signing not compiled in (feature hsm-pkcs11 off); refusing"
                                .into(),
                        ));
                    }
                } else {
                    let source = match (secret_file, os_keyring_signer_id) {
                        (Some(path), None) => CustodySource::SecretFile(PathBuf::from(path)),
                        (None, Some(id)) => CustodySource::OsKeyring(id.clone()),
                        (None, None) => CustodySource::Environment,
                        (Some(_), Some(_)) => {
                            return Err(MitredError::InvalidInput(
                                "--secret-file and --os-keyring-signer-id are mutually exclusive"
                                    .into(),
                            ));
                        }
                    };
                    let signer = load_signer(&source).map_err(MitredError::InvalidInput)?;
                    sign_policy_custodied(&mut record, &signer, &trust, at)
                        .map_err(MitredError::InvalidInput)?;
                    (
                        mitred_verify::custody::PolicySigner::signer_id(&signer).to_string(),
                        source.label(),
                    )
                };
            let signed = serde_json::to_string_pretty(&record)
                .map_err(|e| MitredError::InvalidInput(e.to_string()))?;
            std::fs::write(out, signed)
                .map_err(|e| MitredError::InvalidInput(format!("signed policy write: {e}")))?;
            audit(trust_file, at, "sign", &signer_id, source_label);
            println!(
                "policy {} v{} signed by {} -> {out}",
                record.finding_id, record.version, signer_id
            );
            Ok(())
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(&cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("mitred: {err}");
            if matches!(err, MitredError::Scaffold(_)) {
                eprintln!(
                    "mitred: this subcommand is scaffold-only — designed, not implemented (see docs/architecture.md)"
                );
                ExitCode::from(2)
            } else {
                ExitCode::FAILURE
            }
        }
    }
}

fn run(cli: &Cli) -> Result<(), MitredError> {
    // Custody acts precede engagement config: generating or
    // revoking a signer must not depend on a scope record existing.
    if let Commands::PolicySigner { command } = &cli.command {
        return run_policy_signer(command);
    }
    let config = load_config(&cli.config)?;
    match &cli.command {
        Commands::IngestFindings {
            findings,
            interchange,
            graph_out,
            out,
        } => run_ingest_findings(
            findings,
            interchange.as_deref(),
            graph_out.as_deref(),
            out.as_deref(),
        ),
        Commands::Osint { command } => run_osint(command, &config),
        Commands::Ingest {
            attack,
            counters,
            catalog_out,
        } => run_full_bundle_ingest(
            attack.as_deref(),
            counters.as_deref(),
            catalog_out.as_deref(),
            &config,
        ),
        Commands::Analyse => {
            mitred_analysis::analyse(&engagement_name(&config), &config)?;
            Ok(())
        }
        Commands::Scan { testing_type } => {
            // No scoped test-instance, no scan: defaulting to a
            // loopback origin the scope record never listed is
            // exactly the fail-open the guardrails refuse
            // (fail-open sweep 2026-12-19).
            let target = config
                .scope
                .targets
                .iter()
                .find(|t| t.kind == "test-instance")
                .and_then(|t| t.url.clone())
                .ok_or_else(|| {
                    MitredError::Scope(
                        "no test-instance target in the scope allowlist; \
                         refusing to default to an unlisted origin"
                            .to_string(),
                    )
                })?;
            mitred_scope::validate_run(
                &config,
                &target,
                Operation::Scan,
                testing_type.as_deref(),
                chrono::Local::now().date_naive(),
            )?;
            mitred_scanners::run_scanners(&target, &config)?;
            Ok(())
        }
        Commands::Gate {
            section,
            artifacts_dir,
            gates_dir,
            record_baseline,
        } => match section {
            Some(GateSection::Economic) => run_gate_economic(&config),
            None => {
                let report = mitred_gates::run_gate_flow(
                    &config,
                    std::path::Path::new(artifacts_dir),
                    std::path::Path::new(gates_dir),
                    *record_baseline,
                )?;
                for result in &report.results {
                    println!(
                        "{} {}: {}",
                        if result.pass { "PASS" } else { "FAIL" },
                        result.gate,
                        result.detail
                    );
                }
                println!(
                    "{}/{} gates passed (report: {}/last-run.json)",
                    report.results.len() - report.failed.len(),
                    report.results.len(),
                    gates_dir
                );
                if report.all_pass() {
                    Ok(())
                } else {
                    Err(MitredError::GateFailed(report.failed.join(", ")))
                }
            }
        },
        Commands::Prove => {
            // The CLI takes no finding, target or checklist inputs,
            // so it must not fabricate an all-true attestation.
            // Scaffold until those inputs exist and are validated
            // against the scope record (fail-open sweep 2026-12-19).
            Err(MitredError::Scaffold(
                "mitred prove is scaffold-only: no finding/target/checklist inputs yet; \
                 a hardcoded all-clear checklist is never attested",
            ))
        }
        Commands::Quantify => {
            // Quantification needs a finding to quantify; there is
            // no findings file yet. The Monte Carlo itself is
            // implemented and tested in mitred-quantify — the CLI
            // wiring waits for the findings input.
            Err(MitredError::Scaffold(
                "mitred quantify is scaffold-only: no findings input yet (mitred-quantify::run_monte_carlo is implemented; the CLI wiring is not)",
            ))
        }
        Commands::Economics => {
            mitred_economics::executive_summary(&engagement_name(&config), &config)?;
            Ok(())
        }
        Commands::Report { command } => match command {
            Some(ReportCommands::AttackSurface {
                interchange,
                findings,
                out,
                catalog,
                analytics,
            }) => run_attack_surface_report(
                interchange,
                findings,
                out,
                catalog.as_deref(),
                analytics.as_deref(),
            ),
            Some(ReportCommands::RiskFinancial {
                tenant,
                findings,
                out,
                json_out,
            }) => {
                let findings_path = findings.as_deref().map_or_else(
                    || "embedded fixtures/findings/v1.json".to_string(),
                    str::to_string,
                );
                let findings_text = match findings.as_deref() {
                    Some(path) => std::fs::read_to_string(path).map_err(|e| {
                        MitredError::Io(std::io::Error::other(format!(
                            "cannot read findings {path}: {e}"
                        )))
                    })?,
                    // The committed fixture the golden renders from —
                    // the sample-corpus default, recorded in the summary.
                    None => mitred_economics::provenance::FINDINGS_V1.to_string(),
                };
                run_risk_financial_report(
                    &config,
                    tenant,
                    &mitred_economics::coupling::load_findings(&findings_text)?,
                    &findings_path,
                    out,
                    json_out.as_deref(),
                )
            }
            None => {
                let report = mitred_report::Report {
                    engagement: engagement_name(&config),
                    findings: vec![],
                    register: mitred_report::FindingsRegister::default(),
                    executive_summary: None,
                };
                mitred_report::render(&report, &config)?;
                Ok(())
            }
        },
        Commands::Campaign {
            target_repo,
            interchange,
            findings,
            catalog,
            intel,
            intel_product,
            loopback,
            param_template,
            recorded_at,
            testing_type,
            out,
            policy_trust_file,
            policy_trust_root_id,
            policy_trust_root_key_hex,
        } => {
            let mut cfg = mitred_campaign::CampaignConfig {
                target_repo: target_repo.into(),
                interchange_path: interchange.as_ref().map(Into::into),
                findings_path: findings.as_ref().map(Into::into),
                catalog_path: catalog.as_ref().map(Into::into),
                loopback_origin: loopback.clone(),
                recorded_at: recorded_at.clone(),
                out_dir: out.into(),
                ..Default::default()
            };
            if param_template.is_some() {
                cfg.param_template = param_template.clone();
            }
            for spec in intel {
                cfg.intel_inputs.push(
                    mitred_campaign::IntelInput::parse_spec(spec)
                        .map_err(MitredError::InvalidInput)?,
                );
            }
            if intel_product.is_some() {
                cfg.intel_product = intel_product.clone();
            }
            // Policy trust: explicit flag, else env, else nobody
            // (fail-closed). A named-but-broken trust file refuses
            // the run rather than degrading to untrusted silently.
            let trust_path = policy_trust_file
                .clone()
                .or_else(|| std::env::var(mitred_verify::custody::ENV_TRUST_FILE).ok());
            if let Some(path) = trust_path {
                let anchor = match (policy_trust_root_id, policy_trust_root_key_hex) {
                    (Some(id), Some(key)) => {
                        mitred_verify::custody::TrustRootAnchor::new(id, key)
                    }
                    (None, None) => mitred_verify::custody::TrustRootAnchor::from_env(),
                    _ => Err(
                        "--policy-trust-root-id and --policy-trust-root-key-hex                          must be given together"
                            .to_string(),
                    ),
                }
                .map_err(MitredError::InvalidInput)?;
                let trust = mitred_verify::custody::TrustStoreConfig::load_verified(
                    std::path::Path::new(&path),
                    &anchor,
                )
                .and_then(|c| c.to_trust_store_verified(&anchor))
                .map_err(MitredError::InvalidInput)?;
                cfg.policy_trust = Some(std::sync::Arc::new(trust));
            }
            // Scope gate (docs/guardrails.md): the campaign touches
            // a repo tree and optionally a loopback origin with
            // active probes, so both must be allowlisted before
            // anything runs. Active probes (param template) are a
            // proof operation and require a test_only target.
            let today = chrono::Local::now().date_naive();
            mitred_scope::validate_run(&config, target_repo, Operation::ReadOnly, None, today)?;
            if let Some(origin) = loopback {
                let operation = if param_template.is_some() {
                    Operation::Prove
                } else {
                    Operation::Scan
                };
                mitred_scope::validate_run(
                    &config,
                    origin,
                    operation,
                    testing_type.as_deref(),
                    today,
                )?;
            }
            let summary = mitred_campaign::run_campaign(&cfg).map_err(MitredError::InvalidInput)?;
            if summary.native_errors > 0 {
                return Err(MitredError::InvalidInput(format!(
                    "campaign native lane recorded {} error(s); artifacts written to {} \
                     but the scan did not complete cleanly — not a green run",
                    summary.native_errors,
                    cfg.out_dir.display()
                )));
            }
            println!(
                "campaign: {} files, {} crates, {} routes, {} candidates (candidate-unverified), {} quads, verification={}, artifacts in {}",
                summary.enumeration_files,
                summary.crates,
                summary.routes,
                summary.candidates,
                summary.quad_count,
                summary.verification_outcome,
                cfg.out_dir.display()
            );
            Ok(())
        }
        // Handled before config load in run(); unreachable here.
        Commands::PolicySigner { command } => run_policy_signer(command),
        Commands::Scope => {
            let today = chrono::Local::now().date_naive();
            mitred_scope::check_scope_record(&config, today)?;
            println!(
                "scope OK: owner '{}', {} target(s), expires {}",
                config.scope.owner,
                config.scope.targets.len(),
                config.scope.expires
            );
            Ok(())
        }
    }
}

/// The validated use case: read the two contract files, render the
/// deterministic report, write it — optionally against a catalog
/// snapshot from the real-bundle ingest (the graduation surface)
/// instead of the embedded samples, optionally publishing the
/// matchgorithm analytics summary next to it.
fn run_attack_surface_report(
    interchange_path: &str,
    findings_path: &str,
    out_path: &str,
    catalog_path: Option<&str>,
    analytics_path: Option<&str>,
) -> Result<(), MitredError> {
    let interchange_text = std::fs::read_to_string(interchange_path).map_err(|e| {
        MitredError::Io(std::io::Error::other(format!(
            "cannot read interchange {interchange_path}: {e}"
        )))
    })?;
    let findings_text = std::fs::read_to_string(findings_path).map_err(|e| {
        MitredError::Io(std::io::Error::other(format!(
            "cannot read findings {findings_path}: {e}"
        )))
    })?;
    let catalog_snapshot = match catalog_path {
        Some(path) => {
            let text = std::fs::read_to_string(path).map_err(|e| {
                MitredError::Io(std::io::Error::other(format!(
                    "cannot read catalog snapshot {path}: {e}"
                )))
            })?;
            let snapshot: mitred_ingest::catalog::OntologyCatalog = serde_json::from_str(&text)
                .map_err(|e| {
                    MitredError::InvalidInput(format!(
                        "catalog snapshot {path} is not an OntologyCatalog: {e}"
                    ))
                })?;
            snapshot
        }
        None => load_sample_catalog()?,
    };
    let catalog = catalog_snapshot;
    let report = mitred_matchgorithm::attack_surface::render_attack_surface_report(
        &interchange_text,
        &findings_text,
        &catalog,
    )?;
    // Byte-stability: re-render must equal the first render.
    let again = mitred_matchgorithm::attack_surface::render_attack_surface_report(
        &interchange_text,
        &findings_text,
        &catalog,
    )?;
    assert_eq!(report, again, "the report is deterministic by contract");
    assert!(!report.is_empty(), "a rendered report is never empty");
    // The analytics summary is published alongside when asked for —
    // the same computation the report's gap ranks carry.
    let mut analytics_summary = None;
    if let Some(path) = analytics_path {
        let doc = mitred_matchgorithm::interchange::parse(&interchange_text)?;
        mitred_matchgorithm::interchange::validate(
            &doc,
            &mitred_matchgorithm::interchange::ContractLimits::default(),
        )?;
        let findings = mitred_matchgorithm::attack_surface::parse_findings(&findings_text)?;
        let tested = mitred_matchgorithm::attack_surface::tested_by_map(&findings, &doc)?;
        let mapped = mitred_matchgorithm::mapping::map_surfaces(&doc, &catalog, &tested);
        let summary = mitred_matchgorithm::attack_surface::analytics(&doc, &mapped, &findings)?;
        let json = serde_json::to_string_pretty(&summary).map_err(|e| {
            MitredError::Io(std::io::Error::other(format!(
                "analytics serialization: {e}"
            )))
        })?;
        // Determinism: re-compute, byte-equal, then write.
        let again = mitred_matchgorithm::attack_surface::analytics(&doc, &mapped, &findings)?;
        let json_again = serde_json::to_string_pretty(&again).map_err(|e| {
            MitredError::Io(std::io::Error::other(format!(
                "analytics serialization: {e}"
            )))
        })?;
        assert_eq!(
            json, json_again,
            "the analytics summary is deterministic by contract"
        );
        std::fs::write(path, &json).map_err(|e| {
            MitredError::Io(std::io::Error::other(format!(
                "cannot write analytics {path}: {e}"
            )))
        })?;
        analytics_summary = Some(summary);
    }
    std::fs::write(out_path, &report).map_err(|e| {
        MitredError::Io(std::io::Error::other(format!(
            "cannot write report {out_path}: {e}"
        )))
    })?;
    let surface_rows = report.matches("## ").count();
    let analytics_line = analytics_summary
        .as_ref()
        .map(|a| {
            format!(
                ", calibrated λ {:.6}, {} surfaces tiered",
                a.lambda, a.surfaces
            )
        })
        .unwrap_or_default();
    println!(
        "attack-surface report written to {out_path} ({} surface rows, {} bytes, deterministic re-render verified{}, catalog: {} techniques / {} defenses)",
        surface_rows,
        report.len(),
        analytics_line,
        catalog.techniques.len(),
        catalog.defenses.len(),
    );
    Ok(())
}

/// The ECONOMIC-GATES wave's `mitred gate economic`: the seven
/// economic gates (convergence, monotonicity, deadline feasibility,
/// ALE sanity, control coverage, registry markets, cost sum) against
/// the embedded validated GRC tenant. Fails closed: any gate failure
/// is a non-zero exit with the failing gate names.
fn run_gate_economic(config: &mitred_config::Config) -> Result<(), MitredError> {
    let (tenant, catalog, nvd, registry, findings) = mitred_economics::gates::load_econ_inputs()
        .map_err(|e| MitredError::InvalidInput(format!("economic inputs failed to load: {e}")))?;
    let params =
        mitred_economics::gates::gate_params(&config.economics, &config.contracts.economics);
    // The tenant fixture of record must agree with the config's
    // currency before any money is computed (fail closed).
    if tenant.operator.currency != config.economics.currency {
        return Err(MitredError::InvalidInput(format!(
            "tenant currency {} disagrees with the config [economics] currency {} — refusing",
            tenant.operator.currency, config.economics.currency
        )));
    }
    let gates_report =
        mitred_economics::gates::run_economic_gates(&mitred_economics::gates::EconomicGateInputs {
            tenant: &tenant,
            catalog: &catalog,
            nvd: &nvd,
            registry: &registry,
            findings: &findings,
            params,
        });
    for result in &gates_report.results {
        println!(
            "{} {}: {}",
            if result.pass { "PASS" } else { "FAIL" },
            result.gate,
            result.detail
        );
    }
    println!(
        "{}/{} economic gates passed (tenant: {})",
        gates_report.results.len() - gates_report.failed().len(),
        gates_report.results.len(),
        tenant.operator.name
    );
    assert_eq!(
        gates_report.results.len(),
        7,
        "the economic gate set is fixed"
    );
    if gates_report.all_pass() {
        Ok(())
    } else {
        Err(MitredError::GateFailed(gates_report.failed().join(", ")))
    }
}

/// `mitred ingest --attack … [--counters …] [--catalog-out …]` — the
/// full-bundle load half. Loads the fetched pinned ATT&CK enterprise
/// bundle (the M-id / `x_mitre_deprecated` invariant: the deprecated
/// stubs are skip accounting, never admitted, never a panic), then —
/// when given — resolves the D3FEND published counter mappings
/// against it (resolve-or-record accounting), then — when given —
/// writes the deterministic catalog snapshot the report's `--catalog`
/// mode renders from. No `--attack`: the fetch half (`ingest_all`,
/// still scaffold), unchanged.
fn run_full_bundle_ingest(
    attack: Option<&str>,
    counters: Option<&str>,
    catalog_out: Option<&str>,
    config: &mitred_config::Config,
) -> Result<(), MitredError> {
    let Some(attack_path) = attack else {
        // The documented fetch half keeps its scaffold refusal — the
        // pinned-source downloaders are explicitly not landed yet.
        mitred_ingest::ingest_all(config)?;
        return Ok(());
    };
    if counters.is_some() && catalog_out.is_none() {
        return Err(MitredError::InvalidInput(
            "ingest: --counters resolves into the catalog snapshot; give --catalog-out (or drop --counters)".to_string(),
        ));
    }
    let attack_text = std::fs::read_to_string(attack_path).map_err(|e| {
        MitredError::Io(std::io::Error::other(format!(
            "cannot read the ATT&CK bundle {attack_path}: {e} — the pinned fetch is documented in data/README.md"
        )))
    })?;
    let (mut catalog, attack_stats) = mitred_ingest::attack::load(&attack_text)?;
    assert!(
        attack_stats.mitigations > 0,
        "a real bundle carries its mitigations"
    );
    println!(
        "full-bundle ATT&CK ingest: {} objects — tactics {}, techniques {}, mitigations {}, deprecated stubs recorded {} (every course-of-action accounted: {} = {} + {})",
        attack_stats.objects,
        attack_stats.tactics,
        attack_stats.techniques,
        attack_stats.mitigations,
        attack_stats.deprecated_stubs,
        attack_stats.mitigations + attack_stats.deprecated_stubs,
        attack_stats.mitigations,
        attack_stats.deprecated_stubs,
    );
    if let Some(counters_path) = counters {
        let counters_text = std::fs::read_to_string(counters_path).map_err(|e| {
            MitredError::Io(std::io::Error::other(format!(
                "cannot read the D3FEND counter mappings {counters_path}: {e}"
            )))
        })?;
        let (defense_catalog, stats) =
            mitred_ingest::d3fend::load_counter_mappings(&counters_text, &catalog)?;
        println!(
            "d3fend counters: {} bindings — resolved {} counters edges over {} defenses; skips recorded: offense-only {}, internal-counter ids {}, technique-not-in-catalog {}",
            stats.bindings,
            stats.resolved_edges,
            stats.defenses,
            stats.skipped_no_defense,
            stats.skipped_internal_counter,
            stats.skipped_technique_not_in_catalog,
        );
        catalog.merge(defense_catalog);
    }
    let Some(out_path) = catalog_out else {
        return Ok(());
    };
    // The snapshot: deterministic pretty JSON (sorted ids at load
    // time), re-serialized and byte-compared before the write — the
    // report's `--catalog` mode byte-trusts it.
    let first = serde_json::to_string_pretty(&catalog).map_err(|e| {
        MitredError::Io(std::io::Error::other(format!(
            "snapshot serialization: {e}"
        )))
    })?;
    let again = serde_json::to_string_pretty(&catalog).map_err(|e| {
        MitredError::Io(std::io::Error::other(format!(
            "snapshot serialization: {e}"
        )))
    })?;
    assert_eq!(
        first, again,
        "the snapshot serializes deterministically by contract"
    );
    std::fs::write(out_path, &first).map_err(|e| {
        MitredError::Io(std::io::Error::other(format!(
            "cannot write catalog snapshot {out_path}: {e}"
        )))
    })?;
    println!(
        "catalog snapshot written to {out_path} ({} techniques / {} defenses)",
        catalog.techniques.len(),
        catalog.defenses.len(),
    );
    Ok(())
}

/// `mitred report risk-financial --tenant <fixture>` — the
/// deterministic risk-financial report. The tenant comes from the
/// given fixture path; the ontology catalog, the NVD sample and the
/// deadline registry come embedded; the run parameters come from
/// `[economics]` + `[contracts.economics]`. The markdown and the
/// JSON are re-rendered in-process and byte-compared before anything
/// is written — the determinism contract enforced at the boundary.
fn run_risk_financial_report(
    config: &mitred_config::Config,
    tenant_path: &str,
    findings: &mitred_matchgorithm::attack_surface::FindingsV1,
    findings_path: &str,
    out_path: &str,
    json_out_path: Option<&str>,
) -> Result<(), MitredError> {
    let (tenant, catalog, nvd, registry) = load_tenant_inputs(config, tenant_path)?;
    let params =
        mitred_economics::gates::gate_params(&config.economics, &config.contracts.economics);
    let first = mitred_economics::report::build_report(
        &tenant, &catalog, &registry, &nvd, findings, &params,
    )?;
    let md_first = mitred_economics::report::render_markdown(&first);
    let json_first = mitred_economics::report::render_json(&first)?;
    // Byte-stability: re-render must equal the first render.
    let second = mitred_economics::report::build_report(
        &tenant, &catalog, &registry, &nvd, findings, &params,
    )?;
    let md_again = mitred_economics::report::render_markdown(&second);
    let json_again = mitred_economics::report::render_json(&second)?;
    assert_eq!(
        md_first, md_again,
        "the report is deterministic by contract"
    );
    assert_eq!(
        json_first, json_again,
        "the JSON report is deterministic by contract"
    );
    assert!(!md_first.is_empty(), "a rendered report is never empty");
    std::fs::write(out_path, &md_first).map_err(|e| {
        MitredError::Io(std::io::Error::other(format!(
            "cannot write report {out_path}: {e}"
        )))
    })?;
    if let Some(json_path) = json_out_path {
        std::fs::write(json_path, &json_first).map_err(|e| {
            MitredError::Io(std::io::Error::other(format!(
                "cannot write report {json_path}: {e}"
            )))
        })?;
    }
    print_report_summary(
        &first,
        findings_path,
        out_path,
        json_out_path,
        md_first.len(),
    );
    Ok(())
}

/// The tenant from the fixture path + embedded catalog/NVD/registry,
/// with the tenant↔config currency check (fail closed, no money is
/// computed on a mixed-currency run).
fn load_tenant_inputs(
    config: &mitred_config::Config,
    tenant_path: &str,
) -> Result<
    (
        mitred_economics::tenant::Tenant,
        mitred_ingest::catalog::OntologyCatalog,
        mitred_economics::cvss::NvdReport,
        mitred_economics::deadlines::DeadlineRegistry,
    ),
    MitredError,
> {
    let tenant_text = std::fs::read_to_string(tenant_path).map_err(|e| {
        MitredError::Io(std::io::Error::other(format!(
            "cannot read tenant {tenant_path}: {e}"
        )))
    })?;
    let tenant = mitred_economics::tenant::load_tenant(&tenant_text)?;
    if tenant.operator.currency != config.economics.currency {
        return Err(MitredError::InvalidInput(format!(
            "tenant currency {} disagrees with the config [economics] currency {} — refusing",
            tenant.operator.currency, config.economics.currency
        )));
    }
    let (catalog, _stats) = mitred_ingest::load_sample_catalog()
        .map_err(|e| MitredError::InvalidInput(format!("sample catalog failed to load: {e}")))?;
    assert_eq!(_stats.len(), 5, "one sample dataset per loader");
    let nvd = mitred_economics::cvss::load_nvd(mitred_economics::provenance::NVD_SAMPLE)
        .map_err(|e| MitredError::InvalidInput(format!("NVD sample failed to load: {e}")))?;
    let registry =
        mitred_economics::deadlines::load_registry(mitred_economics::provenance::DEADLINE_REGISTRY)
            .map_err(|e| {
                MitredError::InvalidInput(format!("deadline registry failed to load: {e}"))
            })?;
    Ok((tenant, catalog, nvd, registry))
}

/// The one-line completion report.
fn print_report_summary(
    report: &mitred_economics::report::RiskFinancialReport,
    findings_path: &str,
    out_path: &str,
    json_out_path: Option<&str>,
    bytes: usize,
) {
    let total_cents = report.totals.schedule_cost_cents;
    println!(
        "risk-financial report written to {out_path}{} ({} surfaces, schedule cost {:.2} {}, {} bytes, coupling: seed {} — findings of record {findings_path}, deterministic re-render verified)",
        json_out_path.map_or(String::new(), |p| format!(" + {p}")),
        report.surfaces.len(),
        total_cents as f64 / 100.0,
        report.currency,
        bytes,
        report.coupling.analysis_seed,
    );
}

/// The embedded sample catalog (the sample-corpus surface).
fn load_sample_catalog() -> Result<mitred_ingest::catalog::OntologyCatalog, MitredError> {
    let (catalog, stats) = mitred_ingest::load_sample_catalog()
        .map_err(|e| MitredError::InvalidInput(format!("sample catalog failed to load: {e}")))?;
    assert_eq!(stats.len(), 5, "one sample dataset per loader");
    Ok(catalog)
}

/// Ingest scanner findings v1: parse (trust boundary), map into the
/// graph vocabulary (TESTED_BY / EXPLOITS / cross-references) and the
/// consumer `mitred.findings.v1` document; optionally filter against
/// an interchange, write the artifacts and print the honesty stats.
fn run_ingest_findings(
    findings_path: &str,
    interchange: Option<&str>,
    graph_out: Option<&str>,
    consumer_out: Option<&str>,
) -> Result<(), MitredError> {
    let text = std::fs::read_to_string(findings_path).map_err(|e| {
        MitredError::Io(std::io::Error::other(format!(
            "cannot read findings {findings_path}: {e}"
        )))
    })?;
    let doc = mitred_scanners::findings::parse(&text)?;
    let (catalog, _stats) = mitred_ingest::load_sample_catalog()
        .map_err(|e| MitredError::InvalidInput(format!("sample catalog failed to load: {e}")))?;
    let surfaces: Option<std::collections::BTreeSet<String>> = match interchange {
        Some(path) => {
            let interchange_text = std::fs::read_to_string(path).map_err(|e| {
                MitredError::Io(std::io::Error::other(format!(
                    "cannot read interchange {path}: {e}"
                )))
            })?;
            let interchange = mitred_matchgorithm::interchange::parse(&interchange_text)?;
            mitred_matchgorithm::interchange::validate(
                &interchange,
                &mitred_matchgorithm::interchange::ContractLimits::default(),
            )?;
            Some(interchange.nodes.iter().map(|n| n.id.clone()).collect())
        }
        None => None,
    };
    let ingest =
        mitred_scanners::ontology::ingest_findings(&doc, Some(&catalog), surfaces.as_ref())?;
    // Byte-stability: a re-ingest of the same artifact must produce
    // identical emissions.
    let again =
        mitred_scanners::ontology::ingest_findings(&doc, Some(&catalog), surfaces.as_ref())?;
    assert_eq!(
        mitred_scanners::ontology::render_consumer(&ingest)?,
        mitred_scanners::ontology::render_consumer(&again)?,
        "the consumer emission is deterministic by contract"
    );
    assert_eq!(
        mitred_scanners::ontology::render_graph(&ingest)?,
        mitred_scanners::ontology::render_graph(&again)?,
        "the graph emission is deterministic by contract"
    );
    if let Some(path) = graph_out {
        let json = mitred_scanners::ontology::render_graph(&ingest)?;
        std::fs::write(path, &json).map_err(|e| {
            MitredError::Io(std::io::Error::other(format!(
                "cannot write graph {path}: {e}"
            )))
        })?;
    }
    if let Some(path) = consumer_out {
        let json = mitred_scanners::ontology::render_consumer(&ingest)?;
        std::fs::write(path, &json).map_err(|e| {
            MitredError::Io(std::io::Error::other(format!(
                "cannot write consumer findings {path}: {e}"
            )))
        })?;
    }
    let stats = &ingest.stats;
    println!(
        "findings ingest: {} — {} at {} on {}",
        doc.schema,
        doc.tool.as_str(),
        doc.generated_at,
        doc.target_ref
    );
    println!(
        "- {} observation(s) across {} scan run(s) ({}), posture {}",
        stats.observations,
        stats.scan_runs,
        stats
            .observations_by_tool
            .iter()
            .map(|(tool, n)| format!("{tool}:{n}"))
            .collect::<Vec<_>>()
            .join(", "),
        doc.scan_kind.as_str()
    );
    let tests_edges = ingest
        .graph
        .edges
        .iter()
        .filter(|e| e.relation == mitred_core::graph_vocab::Predicate::Tests)
        .count();
    println!(
        "- TESTED_BY: {tests_edges} graph edge(s) (surface → scan run); consumer rows kept/dropped {}/{}",
        stats.tested_by_kept, stats.tested_by_dropped
    );
    println!(
        "- EXPLOITS: {} qualified observation(s), {} anchor edge(s) — the gate is active + severity >= high + confidence high + request evidence",
        stats.exploit_qualified, stats.exploit_anchors
    );
    println!(
        "- cross-references: {} known / {} unknown (of {})",
        stats.cross_refs_known, stats.cross_refs_unknown, stats.cross_refs
    );
    let unknown: Vec<String> = ingest
        .cross_refs
        .iter()
        .filter(|r| !r.known)
        .map(|r| match r.derived {
            true => format!("{} (derived)", r.id),
            false => r.id.clone(),
        })
        .collect();
    if !unknown.is_empty() {
        println!(
            "  unknown (recorded, never invented): {}",
            unknown.join(", ")
        );
    }
    println!(
        "- consumer document: {} finding(s), {} tested-by row(s); {} unlabelled-unknown observation(s) recorded, not labelled",
        stats.consumer_findings, stats.tested_by_kept, stats.unlabelled_severity
    );
    if !stats.observed_paths.is_empty() {
        println!("- observed paths: {}", stats.observed_paths.join(", "));
    }
    match (graph_out, consumer_out) {
        (Some(g), Some(c)) => println!(
            "wrote {g} ({} nodes, {} edges) and {c} ({} findings, {} tested-by rows)",
            ingest.graph.nodes.len(),
            ingest.graph.edges.len(),
            ingest.consumer.findings.len(),
            ingest.consumer.tested_by.len()
        ),
        (Some(g), None) => println!(
            "wrote {g} ({} nodes, {} edges)",
            ingest.graph.nodes.len(),
            ingest.graph.edges.len()
        ),
        (None, Some(c)) => println!(
            "wrote {c} ({} findings, {} tested-by rows)",
            ingest.consumer.findings.len(),
            ingest.consumer.tested_by.len()
        ),
        (None, None) => println!("no output paths given — summary only"),
    }
    Ok(())
}

fn run_osint(command: &OsintCommands, config: &mitred_config::Config) -> Result<(), MitredError> {
    mitred_osint::config::validate_config(&config.osint)?;
    match command {
        OsintCommands::Enumerate { market, dry_run } => {
            if *dry_run {
                let _market = mitred_osint::verify_market(market)?;
                println!("osint enumerate --market {market} --dry-run");
                println!(
                    "providers (in order): {}",
                    config.osint.providers.join(", ")
                );
                println!("dry run: nothing fetched (scaffold — collection not implemented yet)");
                return Ok(());
            }
            mitred_osint::enumerate(config, market)?;
            Ok(())
        }
        OsintCommands::Enrich { entity_id } => {
            mitred_osint::enrich(entity_id, config)?;
            Ok(())
        }
        OsintCommands::List { market } => {
            mitred_osint::list_entities(config, market)?;
            Ok(())
        }
        OsintCommands::Show { entity_id } => {
            mitred_osint::show(entity_id, config)?;
            Ok(())
        }
        OsintCommands::Sources => {
            println!(
                "OSINT providers (verified 2026-12-10, see ~/workspace/metis/osint/sources.md):"
            );
            for info in mitred_osint::sources() {
                println!(
                    "- {}: {} req / {}s; free tier: {}; key required: {}; {}",
                    info.provider.as_str(),
                    info.limit.requests,
                    info.limit.window_secs,
                    info.free_tier,
                    info.requires_key,
                    info.notes
                );
            }
            println!("BinaryEdge is NOT listed: its API stopped on 31 March 2025.");
            Ok(())
        }
        OsintCommands::Verify { market } => {
            mitred_osint::verify(config, market)?;
            Ok(())
        }
    }
}

/// Engagement name for commands that need one: the first repo in
/// the config, or the scope owner when no repo is listed.
fn engagement_name(config: &mitred_config::Config) -> String {
    config
        .repos
        .first()
        .map(|repo| repo.name.clone())
        .unwrap_or_else(|| config.scope.owner.clone())
}

#[cfg(test)]
mod policy_pkcs11_root_cli_tests {
    use super::*;

    fn parse(args: &[&str]) -> Cli {
        Cli::try_parse_from(args).expect("parse")
    }

    #[test]
    fn root_pkcs11_flags_parse_on_generate_sign_and_rotate() {
        let cli = parse(&[
            "mitred",
            "policy-signer",
            "generate-root",
            "--root-id",
            "root-1",
            "--custody",
            "pkcs11",
            "--root-pkcs11-module",
            "/tmp/module.so",
            "--root-pkcs11-token-label",
            "token",
            "--root-pkcs11-key-label",
            "root-key",
            "--root-pkcs11-signer-id",
            "root-1",
            "--root-pkcs11-pin-env",
            "ROOT_PIN",
            "--trust-file",
            "/tmp/trust.json",
            "--at",
            "2026-12-25T00:00:00Z",
        ]);
        let Commands::PolicySigner {
            command:
                PolicySignerCommands::GenerateRoot {
                    custody,
                    root_pkcs11,
                    ..
                },
        } = cli.command
        else {
            panic!("generate-root command");
        };
        assert_eq!(custody, "pkcs11");
        assert_eq!(
            root_pkcs11.root_pkcs11_key_label.as_deref(),
            Some("root-key")
        );
        assert_eq!(root_pkcs11.root_pkcs11_pin_env.as_deref(), Some("ROOT_PIN"));

        let cli = parse(&[
            "mitred",
            "policy-signer",
            "rotate-root",
            "--trust-file",
            "/tmp/trust.json",
            "--root-pkcs11-module",
            "/tmp/old.so",
            "--root-pkcs11-key-label",
            "old-key",
            "--root-pkcs11-signer-id",
            "root-1",
            "--new-root-id",
            "root-2",
            "--custody",
            "pkcs11",
            "--new-root-pkcs11-module",
            "/tmp/new.so",
            "--new-root-pkcs11-key-label",
            "new-key",
            "--at",
            "2026-12-25T00:00:00Z",
        ]);
        let Commands::PolicySigner {
            command:
                PolicySignerCommands::RotateRoot {
                    root,
                    new_root_pkcs11,
                    ..
                },
        } = cli.command
        else {
            panic!("rotate-root command");
        };
        assert_eq!(
            root.root_pkcs11.root_pkcs11_signer_id.as_deref(),
            Some("root-1")
        );
        assert_eq!(
            new_root_pkcs11.new_root_pkcs11_key_label.as_deref(),
            Some("new-key")
        );
        // Successor signer id defaults to --new-root-id at open.
        assert_eq!(new_root_pkcs11.new_root_pkcs11_signer_id, None);
    }

    #[test]
    fn pin_value_is_not_a_cli_argument() {
        let err = Cli::try_parse_from([
            "mitred",
            "policy-signer",
            "sign-trust",
            "--trust-file",
            "/tmp/trust.json",
            "--root-pkcs11-module",
            "/tmp/module.so",
            "--root-pkcs11-key-label",
            "root-key",
            "--root-pkcs11-signer-id",
            "root-1",
            "--root-pkcs11-pin",
            "1234",
            "--at",
            "2026-12-25T00:00:00Z",
        ]);
        assert!(err.is_err(), "PIN must come from env only");
    }

    #[test]
    fn partial_and_mismatched_root_pkcs11_refuse_without_trust_file() {
        let dir =
            std::env::temp_dir().join(format!("mitred-pkcs11-root-cli-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        let trust = dir.join("trust.json");
        let trust_s = trust.to_string_lossy().to_string();

        // Missing key label refuses before any token access.
        let cmd = PolicySignerCommands::GenerateRoot {
            root_id: "root-1".into(),
            custody: "pkcs11".into(),
            secret_file: None,
            root_pkcs11: RootPkcs11Args {
                root_pkcs11_module: Some("/nonexistent/module.so".into()),
                ..Default::default()
            },
            trust_file: trust_s.clone(),
            at: "2026-12-25T00:00:00Z".into(),
        };
        let err = run_policy_signer(&cmd).expect_err("partial flags refuse");
        assert!(err.to_string().contains("root-pkcs11-key-label"), "{err}");
        assert!(!trust.exists());

        // Signer id mismatch against --root-id refuses.
        let cmd = PolicySignerCommands::GenerateRoot {
            root_id: "root-1".into(),
            custody: "pkcs11".into(),
            secret_file: None,
            root_pkcs11: RootPkcs11Args {
                root_pkcs11_module: Some("/nonexistent/module.so".into()),
                root_pkcs11_key_label: Some("root-key".into()),
                root_pkcs11_signer_id: Some("other-root".into()),
                ..Default::default()
            },
            trust_file: trust_s.clone(),
            at: "2026-12-25T00:00:00Z".into(),
        };
        let err = run_policy_signer(&cmd).expect_err("mismatch refuses");
        assert!(err.to_string().contains("does not match root id"), "{err}");
        assert!(!trust.exists());

        // Two root sources refuse mutually exclusive.
        let cmd = PolicySignerCommands::SignTrust {
            trust_file: trust_s,
            root: RootCustodyArgs {
                root_secret_file: Some("/tmp/root.secret".into()),
                root_pkcs11: RootPkcs11Args {
                    root_pkcs11_module: Some("/nonexistent/module.so".into()),
                    root_pkcs11_key_label: Some("root-key".into()),
                    root_pkcs11_signer_id: Some("root-1".into()),
                    ..Default::default()
                },
                ..Default::default()
            },
            allow_legacy_unsigned: false,
            at: "2026-12-25T00:00:00Z".into(),
        };
        let err = run_policy_signer(&cmd).expect_err("two sources refuse");
        assert!(err.to_string().contains("mutually exclusive"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
