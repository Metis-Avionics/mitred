//! Policy signer custody (Leo, 2026-12-25): how the dedicated
//! FindingPolicy signing key is generated, stored, trusted, rotated
//! and revoked — explicitly, fail-closed, with no production key
//! ever generated implicitly and no secret in logs or audit records.
//!
//! Why this module exists: `daf-crypto =0.3.5`'s `Keyring` (theSix
//! 0.6.2) is opaque — it signs and exposes verifying keys, but has
//! **no seed export or import**, so a keyring signer dies with the
//! process and cannot be custodied across runs. Custody therefore
//! uses the same adopted primitive theSix itself uses
//! (`ml-dsa =0.1.2`, ML-DSA-65) through a seed-backed
//! [`SeedPolicySigner`]: the seed is the custody object, signatures
//! verify through the existing [`PolicyTrustStore`] unchanged
//! (proven by test). The [`PolicySigner`] trait is the seam an OS
//! keyring / HSM / external signer implements later; until one is
//! wired, [`CustodySource::External`] refuses by name rather than
//! pretending.
//!
//! Custody options, strongest first (Leo picks; see runbook):
//! 1. External signer (HSM / OS keyring) behind [`PolicySigner`] —
//!    seam only today, typed refusal, never a silent fallback.
//! 2. Secret file, mode `0600` enforced on write *and* load
//!    (group/world-readable refuses), create-new only (never
//!    overwrites an existing key).
//! 3. Environment variable seed — supported for CI injection from a
//!    secret manager, weakest (visible to the process tree /
//!    `/proc`), audit-logged as `source=env` every load.
//!
//! Trust is a separate, public file, root-signed (2026-12-25):
//! a dedicated root signer — distinct id and key from every policy
//! signer — signs the whole config under domain
//! `mitred/policy-trust-file/v1`, purpose
//! `policy-trust-root-signing`. Load verifies the signature
//! against a root anchor pinned out-of-band (CLI flag or env):
//! the key embedded in the file alone proves only internal
//! consistency, never authenticity, so an unanchored, unsigned
//! (legacy v1) or tampered file refuses whole. Legacy migration
//! is one explicit, audit-logged `sign-trust
//! --allow-legacy-unsigned` act. Any mutation clears the root
//! signature; saving an unsigned config refuses. Root rotation
//! increments a signed generation and names the predecessor;
//! revoking the old root records it in the signed payload and a
//! file signed by a revoked root refuses. Signer ids, verifying keys,
//! status (`active` may sign; `retired` verifies but must not sign;
//! `revoked` refuses everywhere) and revoked records. Rotation
//! registers a new active signer and retires the old one — records
//! signed before rotation keep verifying; revocation is the
//! explicit, harsher act that kills a signer's records at every
//! seam. Every custody act appends an audit line carrying signer
//! id and action only — never key material.

use crate::validation::{FindingPolicy, PolicyTrustStore, ValidationRefusal};
use daf_crypto::Keyring;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

/// Env var carrying a hex ML-DSA-65 seed (CI secret-manager injection).
pub const ENV_SIGNER_SEED_HEX: &str = "MITRED_POLICY_SIGNER_SEED_HEX";
/// Env var carrying the signer id paired with [`ENV_SIGNER_SEED_HEX`].
pub const ENV_SIGNER_ID: &str = "MITRED_POLICY_SIGNER_ID";
/// Env var naming the trust-store config file (CLI fallback).
pub const ENV_TRUST_FILE: &str = "MITRED_POLICY_TRUST_FILE";
/// Domain-separation string for trust-file root signatures.
/// Distinct from `mitred/finding-policy/v1` (policy records),
/// agent tool-call and approval domains: a policy signature can
/// never verify as a trust-file signature, and vice versa.
pub const TRUST_FILE_SIGNING_DOMAIN: &str = "mitred/policy-trust-file/v1";
/// Purpose a trust root key exists for; inside the signed bytes.
pub const TRUST_FILE_SIGNING_PURPOSE: &str = "policy-trust-root-signing";
/// Env var pinning the expected trust root id (out-of-band anchor).
pub const ENV_TRUST_ROOT_ID: &str = "MITRED_POLICY_TRUST_ROOT_ID";
/// Env var pinning the expected trust root verifying key (hex).
pub const ENV_TRUST_ROOT_KEY_HEX: &str = "MITRED_POLICY_TRUST_ROOT_KEY_HEX";
/// Env var carrying a hex ML-DSA-65 root seed (CI injection).
pub const ENV_ROOT_SEED_HEX: &str = "MITRED_POLICY_ROOT_SEED_HEX";
/// Env var carrying the root id paired with [`ENV_ROOT_SEED_HEX`].
pub const ENV_ROOT_ID: &str = "MITRED_POLICY_ROOT_ID";

/// The signing seam. Implementations: [`SeedPolicySigner`] (custody
/// file/env), `Keyring` (ephemeral, process-lifetime), and later an
/// OS-keyring/HSM signer. Domain separation lives in
/// `FindingPolicy::sign_with_signer`, not here: a signer only signs
/// the canonical bytes it is handed.
pub trait PolicySigner {
    fn signer_id(&self) -> &str;
    fn verifying_key_bytes(&self) -> Vec<u8>;
    /// # Errors
    /// A reason string; never includes key material.
    fn sign(&self, bytes: &[u8]) -> Result<Vec<u8>, String>;
}

impl PolicySigner for Keyring {
    fn signer_id(&self) -> &str {
        self.key_id()
    }
    fn verifying_key_bytes(&self) -> Vec<u8> {
        self.verifying_key_bytes().to_vec()
    }
    fn sign(&self, bytes: &[u8]) -> Result<Vec<u8>, String> {
        Keyring::sign(self, bytes).map_err(|_| "keyring signing failed".to_string())
    }
}

/// ML-DSA-65 seed-backed policy signer. The seed is zeroized on
/// drop and never appears in `Debug`, errors or audit lines.
pub struct SeedPolicySigner {
    signer_id: String,
    seed: Zeroizing<Vec<u8>>,
    verifying_key: Vec<u8>,
}

impl std::fmt::Debug for SeedPolicySigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SeedPolicySigner")
            .field("signer_id", &self.signer_id)
            .finish_non_exhaustive()
    }
}

impl SeedPolicySigner {
    /// Generate a fresh signer. Explicit act only — nothing in this
    /// crate calls this implicitly.
    ///
    /// # Errors
    /// Empty signer id, or primitive key generation failure.
    pub fn generate(signer_id: &str) -> Result<Self, String> {
        if signer_id.trim().is_empty() {
            return Err("policy signer id must be non-empty".into());
        }
        let sk = <ml_dsa::SigningKey<ml_dsa::MlDsa65> as ml_dsa::Generate>::generate();
        let seed = <ml_dsa::SigningKey<ml_dsa::MlDsa65> as ml_dsa::KeyExport>::to_bytes(&sk)
            .as_slice()
            .to_vec();
        Self::from_seed(signer_id, seed)
    }

    /// Re-import from a custodied seed.
    ///
    /// # Errors
    /// Empty signer id, or a seed that is not a valid ML-DSA-65 seed.
    pub fn from_seed(signer_id: &str, seed: Vec<u8>) -> Result<Self, String> {
        if signer_id.trim().is_empty() {
            return Err("policy signer id must be non-empty".into());
        }
        let sk = <ml_dsa::SigningKey<ml_dsa::MlDsa65> as ml_dsa::KeyInit>::new_from_slice(&seed)
            .map_err(|_| "seed is not a valid ML-DSA-65 signing seed".to_string())?;
        let vk = <ml_dsa::SigningKey<ml_dsa::MlDsa65> as ml_dsa::Keypair>::verifying_key(&sk);
        let verifying_key =
            <ml_dsa::VerifyingKey<ml_dsa::MlDsa65> as ml_dsa::KeyExport>::to_bytes(&vk)
                .as_slice()
                .to_vec();
        Ok(Self {
            signer_id: signer_id.to_string(),
            seed: Zeroizing::new(seed),
            verifying_key,
        })
    }
}

impl PolicySigner for SeedPolicySigner {
    fn signer_id(&self) -> &str {
        &self.signer_id
    }
    fn verifying_key_bytes(&self) -> Vec<u8> {
        self.verifying_key.clone()
    }
    fn sign(&self, bytes: &[u8]) -> Result<Vec<u8>, String> {
        let sk =
            <ml_dsa::SigningKey<ml_dsa::MlDsa65> as ml_dsa::KeyInit>::new_from_slice(&self.seed)
                .map_err(|_| "custodied seed no longer parses".to_string())?;
        let sig = <ml_dsa::SigningKey<ml_dsa::MlDsa65> as ml_dsa::Signer<
            ml_dsa::Signature<ml_dsa::MlDsa65>,
        >>::try_sign(&sk, bytes)
        .map_err(|_| "policy signing failed".to_string())?;
        Ok(
            <ml_dsa::Signature<ml_dsa::MlDsa65> as ml_dsa::SignatureEncoding>::to_bytes(&sig)
                .as_slice()
                .to_vec(),
        )
    }
}

/// PKCS#11 HSM signing configuration. The private key never
/// leaves the token; `pin_env` names an env var carrying the user
/// PIN (never a CLI argument, never logged).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pkcs11Config {
    pub module_path: PathBuf,
    pub token_label: Option<String>,
    pub key_label: String,
    pub signer_id: String,
    pub pin_env: String,
}

/// Where a signer comes from. `OsKeyring` is seed custody in the
/// OS keyring (Secret Service: GNOME Keyring / KWallet) — the
/// seed is retrieved into process memory to sign. `Pkcs11` is
/// signing inside an HSM — the key never leaves the token, but
/// only tokens exposing an ML-DSA mechanism can sign (Luna
/// firmware >= 7.9, AWS CloudHSM vendor mechanism; SoftHSM2
/// exposes none). `External` remains a typed refusal seam.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CustodySource {
    SecretFile(PathBuf),
    Environment,
    OsKeyring(String),
    Pkcs11(Pkcs11Config),
    External(String),
}

impl CustodySource {
    pub fn label(&self) -> &'static str {
        match self {
            Self::SecretFile(_) => "file",
            Self::Environment => "env",
            Self::OsKeyring(_) => "os-keyring",
            Self::Pkcs11(_) => "pkcs11-hsm",
            Self::External(_) => "external",
        }
    }
}

/// Seed custody store seam: OS keyring in production, in-memory
/// mock in tests. Implementations must refuse duplicates on
/// `store_new` (never silently replace a custodied key) and
/// refuse absent/locked entries on `load` — fail-closed, no
/// fallback to another source.
pub trait SeedCustodyStore {
    /// # Errors
    /// Duplicate signer id, absent/locked backend, I/O failure.
    fn store_new(&self, signer_id: &str, seed: &[u8]) -> Result<(), String>;
    /// # Errors
    /// Absent, locked, duplicated or malformed entry.
    fn load(&self, signer_id: &str) -> Result<Zeroizing<Vec<u8>>, String>;
    /// # Errors
    /// Absent entry or backend failure.
    fn delete(&self, signer_id: &str) -> Result<(), String>;
}

/// Ephemeral in-memory seed store for tests only. Not custody:
/// dies with the process, labelled as such everywhere it appears.
#[derive(Default)]
pub struct InMemorySeedStore {
    entries: std::sync::Mutex<std::collections::BTreeMap<String, Vec<u8>>>,
}

impl SeedCustodyStore for InMemorySeedStore {
    fn store_new(&self, signer_id: &str, seed: &[u8]) -> Result<(), String> {
        let mut entries = self.entries.lock().map_err(|_| "seed store poisoned")?;
        if entries.contains_key(signer_id) {
            return Err(format!(
                "signer {signer_id} already in seed store; refusing to replace"
            ));
        }
        entries.insert(signer_id.to_string(), seed.to_vec());
        Ok(())
    }
    fn load(&self, signer_id: &str) -> Result<Zeroizing<Vec<u8>>, String> {
        let entries = self.entries.lock().map_err(|_| "seed store poisoned")?;
        entries
            .get(signer_id)
            .cloned()
            .map(Zeroizing::new)
            .ok_or_else(|| format!("signer {signer_id} not in seed store; refusing"))
    }
    fn delete(&self, signer_id: &str) -> Result<(), String> {
        let mut entries = self.entries.lock().map_err(|_| "seed store poisoned")?;
        entries
            .remove(signer_id)
            .map(|_| ())
            .ok_or_else(|| format!("signer {signer_id} not in seed store; refusing"))
    }
}

/// Generate a signer into a seed custody store (OS keyring).
/// Explicit act only; duplicate ids refuse.
///
/// # Errors
/// Empty id, duplicate, backend absent/locked.
pub fn generate_to_store(
    store: &dyn SeedCustodyStore,
    signer_id: &str,
) -> Result<SeedPolicySigner, String> {
    let signer = SeedPolicySigner::generate(signer_id)?;
    store.store_new(signer_id, &signer.seed)?;
    Ok(signer)
}

/// Load a signer from a seed custody store.
///
/// # Errors
/// Absent/locked entry or bad seed.
pub fn load_from_store(
    store: &dyn SeedCustodyStore,
    signer_id: &str,
) -> Result<SeedPolicySigner, String> {
    let seed = store.load(signer_id)?;
    SeedPolicySigner::from_seed(signer_id, seed.to_vec())
}

/// OS keyring seed store via freedesktop Secret Service
/// (GNOME Keyring / KWallet), feature `os-keyring`. Absent
/// D-Bus session, absent provider or locked collection refuses
/// typed — never a silent fallback to file/env.
#[cfg(feature = "os-keyring")]
pub struct OsKeyringSeedStore;

#[cfg(feature = "os-keyring")]
impl OsKeyringSeedStore {
    fn attributes(signer_id: &str) -> std::collections::HashMap<&str, &str> {
        let mut attrs = std::collections::HashMap::new();
        attrs.insert("application", "mitred");
        attrs.insert("purpose", "finding-policy-signer");
        attrs.insert("signer_id", signer_id);
        attrs
    }
    fn connect() -> Result<secret_service::blocking::SecretService<'static>, String> {
        secret_service::blocking::SecretService::connect(secret_service::EncryptionType::Dh)
            .map_err(|e| {
                format!("OS keyring unavailable (Secret Service absent or locked): {e}; refusing")
            })
    }
}

#[cfg(feature = "os-keyring")]
impl SeedCustodyStore for OsKeyringSeedStore {
    fn store_new(&self, signer_id: &str, seed: &[u8]) -> Result<(), String> {
        let ss = Self::connect()?;
        let existing = ss
            .search_items(Self::attributes(signer_id))
            .map_err(|e| format!("OS keyring search failed: {e}; refusing"))?;
        if !existing.unlocked.is_empty() || !existing.locked.is_empty() {
            return Err(format!(
                "signer {signer_id} already in OS keyring; refusing to replace"
            ));
        }
        let collection = ss
            .get_default_collection()
            .map_err(|e| format!("OS keyring default collection unavailable: {e}; refusing"))?;
        collection
            .ensure_unlocked()
            .map_err(|e| format!("OS keyring collection locked: {e}; refusing"))?;
        collection
            .create_item(
                &format!("mitred policy signer {signer_id}"),
                Self::attributes(signer_id),
                seed,
                false,
                "application/octet-stream",
            )
            .map_err(|e| format!("OS keyring store failed: {e}; refusing"))?;
        Ok(())
    }
    fn load(&self, signer_id: &str) -> Result<Zeroizing<Vec<u8>>, String> {
        let ss = Self::connect()?;
        let found = ss
            .search_items(Self::attributes(signer_id))
            .map_err(|e| format!("OS keyring search failed: {e}; refusing"))?;
        let total = found.unlocked.len() + found.locked.len();
        if total == 0 {
            return Err(format!("signer {signer_id} not in OS keyring; refusing"));
        }
        if total > 1 {
            return Err(format!(
                "signer {signer_id} has {total} OS keyring entries; ambiguous, refusing"
            ));
        }
        let item = match found.unlocked.first() {
            Some(item) => item,
            None => {
                let item = &found.locked[0];
                item.ensure_unlocked()
                    .map_err(|e| format!("OS keyring entry locked: {e}; refusing"))?;
                item
            }
        };
        let secret = item
            .get_secret()
            .map_err(|e| format!("OS keyring secret retrieval failed: {e}; refusing"))?;
        Ok(Zeroizing::new(secret))
    }
    fn delete(&self, signer_id: &str) -> Result<(), String> {
        let ss = Self::connect()?;
        let found = ss
            .search_items(Self::attributes(signer_id))
            .map_err(|e| format!("OS keyring search failed: {e}; refusing"))?;
        let mut deleted = 0;
        for item in found.unlocked.iter().chain(found.locked.iter()) {
            item.delete()
                .map_err(|e| format!("OS keyring delete failed: {e}; refusing"))?;
            deleted += 1;
        }
        if deleted == 0 {
            return Err(format!("signer {signer_id} not in OS keyring; refusing"));
        }
        Ok(())
    }
}

/// PKCS#11 HSM signer, feature `hsm-pkcs11`. Signing happens
/// inside the token via `CKM_ML_DSA`; the seed/key never enters
/// process memory. Tokens without an ML-DSA mechanism refuse at
/// open (mechanism probe), never fall back to software signing.
#[cfg(feature = "hsm-pkcs11")]
pub struct Pkcs11PolicySigner {
    signer_id: String,
    verifying_key: Vec<u8>,
    session: cryptoki::session::Session,
    private_key: cryptoki::object::ObjectHandle,
}

#[cfg(feature = "hsm-pkcs11")]
impl Pkcs11PolicySigner {
    /// Open token, probe ML-DSA mechanism, locate key by label,
    /// read verifying key from the public object.
    ///
    /// # Errors
    /// Module/token/PIN/mechanism/key failures, all named.
    pub fn open(config: &Pkcs11Config) -> Result<Self, String> {
        use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
        use cryptoki::mechanism::MechanismType;
        use cryptoki::object::{Attribute, AttributeType, ObjectClass};
        use cryptoki::session::UserType;
        use cryptoki::types::AuthPin;
        let pin = std::env::var(&config.pin_env).map_err(|_| {
            format!(
                "HSM PIN env {} unset; refusing (PIN never a CLI argument)",
                config.pin_env
            )
        })?;
        let pkcs11 = Pkcs11::new(&config.module_path)
            .map_err(|e| format!("PKCS#11 module load failed: {e}; refusing"))?;
        pkcs11
            .initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))
            .map_err(|e| format!("PKCS#11 initialize failed: {e}; refusing"))?;
        let slots = pkcs11
            .get_slots_with_token()
            .map_err(|e| format!("PKCS#11 slot enumeration failed: {e}; refusing"))?;
        let slot = match &config.token_label {
            Some(label) => slots
                .into_iter()
                .find(|slot| {
                    pkcs11
                        .get_token_info(*slot)
                        .map(|info| info.label().trim() == label)
                        .unwrap_or(false)
                })
                .ok_or_else(|| format!("HSM token {label:?} not present; refusing"))?,
            None => *slots.first().ok_or("no HSM token present; refusing")?,
        };
        let mechanisms = pkcs11
            .get_mechanism_list(slot)
            .map_err(|e| format!("PKCS#11 mechanism probe failed: {e}; refusing"))?;
        if !mechanisms.contains(&MechanismType::ML_DSA) {
            return Err(
                "HSM token exposes no CKM_ML_DSA mechanism; ML-DSA signing                  in-token impossible on this token (SoftHSM2-class), refusing                  — no software fallback"
                    .into(),
            );
        }
        let session = pkcs11
            .open_rw_session(slot)
            .map_err(|e| format!("PKCS#11 session failed: {e}; refusing"))?;
        session
            .login(UserType::User, Some(&AuthPin::new(pin.into())))
            .map_err(|e| format!("HSM login failed (locked or wrong PIN): {e}; refusing"))?;
        let find = |class: ObjectClass| -> Result<cryptoki::object::ObjectHandle, String> {
            let template = vec![
                Attribute::Class(class),
                Attribute::Label(config.key_label.clone().into_bytes()),
            ];
            let objects = session
                .find_objects(&template)
                .map_err(|e| format!("HSM object search failed: {e}; refusing"))?;
            match objects.as_slice() {
                [one] => Ok(*one),
                [] => Err(format!(
                    "HSM key label {:?} not found; refusing",
                    config.key_label
                )),
                many => Err(format!(
                    "HSM key label {:?} matches {} objects; ambiguous, refusing",
                    config.key_label,
                    many.len()
                )),
            }
        };
        let private_key = find(ObjectClass::PRIVATE_KEY)?;
        let public_key = find(ObjectClass::PUBLIC_KEY)?;
        let attrs = session
            .get_attributes(public_key, &[AttributeType::Value])
            .map_err(|e| format!("HSM public key read failed: {e}; refusing"))?;
        let verifying_key = match attrs.as_slice() {
            [Attribute::Value(value)] if value.len() == 1952 => value.clone(),
            _ => {
                return Err(
                    "HSM public key is not a 1952-byte ML-DSA-65 verifying key; refusing".into(),
                );
            }
        };
        Ok(Self {
            signer_id: config.signer_id.clone(),
            verifying_key,
            session,
            private_key,
        })
    }
}

#[cfg(feature = "hsm-pkcs11")]
impl PolicySigner for Pkcs11PolicySigner {
    fn signer_id(&self) -> &str {
        &self.signer_id
    }
    fn verifying_key_bytes(&self) -> Vec<u8> {
        self.verifying_key.clone()
    }
    fn sign(&self, bytes: &[u8]) -> Result<Vec<u8>, String> {
        use cryptoki::mechanism::Mechanism;
        use cryptoki::mechanism::dsa::{HedgeType, SignAdditionalContext};
        self.session
            .sign(
                &Mechanism::MlDsa(SignAdditionalContext::new(HedgeType::Preferred, None)),
                self.private_key,
                bytes,
            )
            .map_err(|e| format!("HSM ML-DSA signing failed: {e}; refusing"))
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SecretFile {
    version: u32,
    signer_id: String,
    algorithm: String,
    seed_hex: String,
}

/// Signer lifecycle in the trust file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignerStatus {
    /// May sign; records verify.
    Active,
    /// Must not sign (rotation successor exists); records verify.
    Retired,
    /// Must not sign; records refuse at every seam.
    Revoked,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedSigner {
    pub signer_id: String,
    pub verifying_key_hex: String,
    pub status: SignerStatus,
    pub created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rotated_from: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokedRecord {
    pub finding_id: String,
    pub version: u32,
}

/// Root signature over a [`TrustStoreConfig`]: who vouches for
/// this exact signer set. The verifying key is carried for
/// convenience but is only trusted when it matches the anchor
/// pinned out-of-band at load.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustRootSignature {
    pub root_id: String,
    pub root_verifying_key_hex: String,
    /// Monotonic root generation: 1 at bootstrap, +1 per rotation.
    pub generation: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_root_id: Option<String>,
    pub purpose: String,
    pub algorithm: String,
    pub signed_at: String,
    pub signature_hex: String,
}

/// Out-of-band pinned trust root: the authenticity anchor. Comes
/// from operator config (CLI flag / env / secret manager), never
/// from the trust file itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustRootAnchor {
    pub root_id: String,
    pub verifying_key_hex: String,
}

impl TrustRootAnchor {
    /// # Errors
    /// Empty id or non-1952-byte / non-hex key.
    pub fn new(root_id: &str, verifying_key_hex: &str) -> Result<Self, String> {
        if root_id.trim().is_empty() {
            return Err("trust root anchor id must be non-empty".into());
        }
        let key = hex_decode(verifying_key_hex)
            .map_err(|_| "trust root anchor key is not hex".to_string())?;
        if key.len() != 1952 {
            return Err(format!(
                "trust root anchor key is {} bytes, ML-DSA-65 requires 1952",
                key.len()
            ));
        }
        Ok(Self {
            root_id: root_id.to_string(),
            verifying_key_hex: hex_encode(&key),
        })
    }

    /// Anchor from env; both variables or neither (half refuses).
    ///
    /// # Errors
    /// Unset/half-set variables or a malformed key.
    pub fn from_env() -> Result<Self, String> {
        match (
            std::env::var(ENV_TRUST_ROOT_ID).ok(),
            std::env::var(ENV_TRUST_ROOT_KEY_HEX).ok(),
        ) {
            (Some(id), Some(key)) => Self::new(&id, key.trim()),
            (None, None) => Err(format!(
                "no trust root anchor pinned: set {ENV_TRUST_ROOT_ID} +                  {ENV_TRUST_ROOT_KEY_HEX} (fail-closed: an unanchored                  trust file proves nothing)"
            )),
            _ => Err(format!(
                "half-configured trust root anchor: {ENV_TRUST_ROOT_ID} and                  {ENV_TRUST_ROOT_KEY_HEX} must be set together"
            )),
        }
    }
}

/// Public trust-store config: who may sign, who is retired/revoked,
/// which record versions and roots are revoked, and the root
/// signature vouching for the whole. No secrets; safe to commit
/// once Leo chooses the signer ids (test fixtures never commit).
/// Version 2 is root-signed; version 1 is unsigned legacy material
/// that normal load refuses.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustStoreConfig {
    pub version: u32,
    pub signers: Vec<TrustedSigner>,
    #[serde(default)]
    pub revoked_records: Vec<RevokedRecord>,
    #[serde(default)]
    pub revoked_roots: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_signature: Option<TrustRootSignature>,
}

impl TrustStoreConfig {
    pub fn empty() -> Self {
        Self {
            version: 2,
            signers: Vec::new(),
            revoked_records: Vec::new(),
            revoked_roots: Vec::new(),
            root_signature: None,
        }
    }

    fn parse(text: &str, path: &Path) -> Result<Self, String> {
        let cfg: Self = serde_json::from_str(text)
            .map_err(|e| format!("trust file {} malformed: {e}", path.display()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Load and verify against the anchor pinned in the
    /// environment. Unsigned legacy, tampered, wrong-root and
    /// unanchored files all refuse whole.
    ///
    /// # Errors
    /// A reason string naming the refusal.
    pub fn load(path: &Path) -> Result<Self, String> {
        Self::load_verified(path, &TrustRootAnchor::from_env()?)
    }

    /// Load and verify the root signature against `anchor`.
    ///
    /// # Errors
    /// A reason string naming the refusal.
    pub fn load_verified(path: &Path, anchor: &TrustRootAnchor) -> Result<Self, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("trust file {} unreadable: {e}", path.display()))?;
        let cfg = Self::parse(&text, path)?;
        cfg.verify_root_signature(anchor)?;
        Ok(cfg)
    }

    /// Parse without root verification. Migration material only:
    /// the explicit `sign-trust --allow-legacy-unsigned` act.
    /// Never feed the result to a consumption seam.
    ///
    /// # Errors
    /// A reason string naming the refusal.
    pub fn load_legacy_unsigned(path: &Path) -> Result<Self, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("trust file {} unreadable: {e}", path.display()))?;
        Self::parse(&text, path)
    }

    fn validate(&self) -> Result<(), String> {
        if self.version != 1 && self.version != 2 {
            return Err(format!("trust file version {} unsupported", self.version));
        }
        let mut seen = std::collections::BTreeSet::new();
        for s in &self.signers {
            if s.signer_id.trim().is_empty() || !seen.insert(s.signer_id.clone()) {
                return Err(format!(
                    "trust file signer id {:?} empty or duplicate",
                    s.signer_id
                ));
            }
            let key = hex_decode(&s.verifying_key_hex)
                .map_err(|_| format!("signer {} verifying key is not hex", s.signer_id))?;
            if key.len() != 1952 {
                return Err(format!(
                    "signer {} verifying key is {} bytes, ML-DSA-65 requires 1952",
                    s.signer_id,
                    key.len()
                ));
            }
        }
        let mut roots = std::collections::BTreeSet::new();
        for r in &self.revoked_roots {
            if r.trim().is_empty() || !roots.insert(r.clone()) {
                return Err(format!("trust file revoked root {r:?} empty or duplicate"));
            }
        }
        Ok(())
    }

    /// Canonical bytes the root signs: domain, purpose, algorithm,
    /// root id/key, generation, predecessor, signed_at and the
    /// whole config (signature excluded, collections sorted),
    /// every field length-prefixed. Any tamper changes the bytes.
    fn canonical_trust_bytes(&self, sig: &TrustRootSignature) -> Result<Vec<u8>, String> {
        let mut unsigned = self.clone();
        unsigned.version = 2;
        unsigned.root_signature = None;
        unsigned
            .signers
            .sort_by(|a, b| a.signer_id.cmp(&b.signer_id));
        unsigned
            .revoked_records
            .sort_by(|a, b| (&a.finding_id, a.version).cmp(&(&b.finding_id, b.version)));
        unsigned.revoked_roots.sort();
        let record = serde_json::to_vec(&unsigned).map_err(|e| e.to_string())?;
        let mut out = TRUST_FILE_SIGNING_DOMAIN.as_bytes().to_vec();
        for field in [
            sig.purpose.as_bytes(),
            sig.algorithm.as_bytes(),
            sig.root_id.as_bytes(),
            sig.root_verifying_key_hex.as_bytes(),
            &sig.generation.to_be_bytes(),
            sig.previous_root_id.as_deref().unwrap_or("").as_bytes(),
            sig.signed_at.as_bytes(),
            &record,
        ] {
            out.extend_from_slice(&(field.len() as u64).to_be_bytes());
            out.extend_from_slice(field);
        }
        Ok(out)
    }

    fn check_root_separation(&self, root_id: &str, root_key_hex: &str) -> Result<(), String> {
        if root_id.trim().is_empty() {
            return Err("trust root id must be non-empty".into());
        }
        if self.signer(root_id).is_some() {
            return Err(format!(
                "trust root {root_id} is also a policy signer; root and                  policy keys must be distinct purposes, refusing"
            ));
        }
        if self
            .signers
            .iter()
            .any(|s| s.verifying_key_hex == root_key_hex)
        {
            return Err(
                "trust root key equals a policy signer key; distinct keys required, refusing"
                    .into(),
            );
        }
        if self.revoked_roots.iter().any(|r| r == root_id) {
            return Err(format!("trust root {root_id} is revoked; refusing"));
        }
        Ok(())
    }

    fn sign_root_inner(
        &mut self,
        root: &dyn PolicySigner,
        signed_at: &str,
        generation: u64,
        previous_root_id: Option<String>,
    ) -> Result<(), String> {
        self.validate()?;
        if !crate::validation::is_rfc3339_utc_seconds(signed_at) {
            return Err("trust root signed_at malformed; refusing".into());
        }
        let root_key_hex = hex_encode(&root.verifying_key_bytes());
        if root.verifying_key_bytes().len() != 1952 {
            return Err("trust root key is not ML-DSA-65; refusing".into());
        }
        self.check_root_separation(root.signer_id(), &root_key_hex)?;
        self.version = 2;
        let mut envelope = TrustRootSignature {
            root_id: root.signer_id().to_string(),
            root_verifying_key_hex: root_key_hex,
            generation,
            previous_root_id,
            purpose: TRUST_FILE_SIGNING_PURPOSE.to_string(),
            algorithm: crate::validation::POLICY_SIGNATURE_ALGORITHM.to_string(),
            signed_at: signed_at.to_string(),
            signature_hex: String::new(),
        };
        let bytes = self.canonical_trust_bytes(&envelope)?;
        envelope.signature_hex = hex_encode(&root.sign(&bytes)?);
        self.root_signature = Some(envelope);
        Ok(())
    }

    /// Root-sign this config (bootstrap or re-sign after mutation
    /// by the same root). A different root must go through
    /// [`Self::rotate_root`], never silently replace the voucher.
    ///
    /// # Errors
    /// Separation, malformed time, wrong-root or signing failure.
    pub fn sign_root(&mut self, root: &dyn PolicySigner, signed_at: &str) -> Result<(), String> {
        let (generation, previous) = match &self.root_signature {
            Some(sig) if sig.root_id == root.signer_id() => {
                (sig.generation, sig.previous_root_id.clone())
            }
            Some(sig) => {
                return Err(format!(
                    "trust file is vouched by root {}; root {} cannot                      re-sign it — rotate explicitly, refusing",
                    sig.root_id,
                    root.signer_id()
                ));
            }
            None => (1, None),
        };
        self.sign_root_inner(root, signed_at, generation, previous)
    }

    /// Rotate the root: current file must verify under the old
    /// root, the new root signs generation+1 naming its
    /// predecessor, optionally revoking the old root in the
    /// signed payload. The new anchor must be re-pinned
    /// out-of-band; until then load refuses — by design.
    ///
    /// # Errors
    /// Old-root verification, separation or signing failure.
    pub fn rotate_root(
        &mut self,
        old_root: &dyn PolicySigner,
        new_root: &dyn PolicySigner,
        signed_at: &str,
        revoke_old: bool,
    ) -> Result<(), String> {
        let anchor = TrustRootAnchor::new(
            old_root.signer_id(),
            &hex_encode(&old_root.verifying_key_bytes()),
        )?;
        self.verify_root_signature(&anchor)?;
        if new_root.signer_id() == old_root.signer_id() {
            return Err("new trust root must differ from the old root; refusing".into());
        }
        let generation = self
            .root_signature
            .as_ref()
            .map(|s| s.generation + 1)
            .unwrap_or(1);
        if revoke_old && !self.revoked_roots.iter().any(|r| r == old_root.signer_id()) {
            self.revoked_roots.push(old_root.signer_id().to_string());
        }
        self.sign_root_inner(
            new_root,
            signed_at,
            generation,
            Some(old_root.signer_id().to_string()),
        )
    }

    /// Verify the root signature against the pinned `anchor`.
    /// Unsigned legacy, purpose/algorithm detachment, anchor
    /// mismatch, revoked root, separation breach and signature
    /// failure all refuse by name.
    ///
    /// # Errors
    /// A reason string naming the refusal.
    pub fn verify_root_signature(&self, anchor: &TrustRootAnchor) -> Result<(), String> {
        self.validate()?;
        let sig = self.root_signature.as_ref().ok_or_else(|| {
            "trust file is unsigned (legacy); refusing — migrate via              explicit sign-trust --allow-legacy-unsigned"
                .to_string()
        })?;
        if self.version != 2 {
            return Err(format!(
                "trust file version {} with a root signature; refusing",
                self.version
            ));
        }
        if sig.purpose != TRUST_FILE_SIGNING_PURPOSE {
            return Err("trust root signature purpose detached; refusing".into());
        }
        if sig.algorithm != crate::validation::POLICY_SIGNATURE_ALGORITHM {
            return Err("trust root signature algorithm detached; refusing".into());
        }
        if !crate::validation::is_rfc3339_utc_seconds(&sig.signed_at) {
            return Err("trust root signed_at malformed; refusing".into());
        }
        if sig.generation == 0 {
            return Err("trust root generation zero; refusing".into());
        }
        if sig.root_id != anchor.root_id || sig.root_verifying_key_hex != anchor.verifying_key_hex {
            return Err(format!(
                "trust file root {} does not match pinned anchor {}; refusing",
                sig.root_id, anchor.root_id
            ));
        }
        self.check_root_separation(&sig.root_id, &sig.root_verifying_key_hex)?;
        let signature = hex_decode(&sig.signature_hex)
            .map_err(|_| "trust root signature is not hex; refusing".to_string())?;
        if signature.is_empty() {
            return Err("trust root signature empty; refusing".into());
        }
        let bytes = self.canonical_trust_bytes(sig)?;
        let mut verifier = crate::validation::generate_policy_signer("mitred-trust-root-verifier")?;
        verifier.trust_verifying_key(
            sig.root_id.clone(),
            hex_decode(&sig.root_verifying_key_hex).map_err(|_| "bad root key hex")?,
            daf_crypto::MlDsaSuite::MlDsa65,
        );
        verifier
            .verify_trusted(&sig.root_id, &bytes, &signature)
            .map_err(|_| {
                "trust file root signature verification failed (tampered?); refusing".to_string()
            })
    }

    /// Persist atomically (temp file + rename). Unsigned configs
    /// refuse: a mutation that cleared the root signature must be
    /// re-signed before it can land on disk.
    ///
    /// # Errors
    /// Unsigned, validation or I/O failure.
    pub fn save(&self, path: &Path) -> Result<(), String> {
        self.validate()?;
        if self.root_signature.is_none() {
            return Err("refusing to save unsigned trust file; root-sign it first".into());
        }
        let text = serde_json::to_string_pretty(self).map_err(|e| e.to_string())?;
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, text).map_err(|e| format!("trust file write failed: {e}"))?;
        std::fs::rename(&tmp, path).map_err(|e| format!("trust file rename failed: {e}"))
    }

    /// Verify root signature, then build the runtime trust store.
    ///
    /// # Errors
    /// Root verification or registration refusal.
    pub fn to_trust_store_verified(
        &self,
        anchor: &TrustRootAnchor,
    ) -> Result<PolicyTrustStore, String> {
        self.verify_root_signature(anchor)?;
        self.to_trust_store()
    }

    /// Build the runtime trust store from an already-verified (or
    /// freshly constructed in-memory) config: active + retired
    /// signers registered, revoked signers/records revoked.
    /// File-backed configs must arrive via [`Self::load_verified`].
    ///
    /// # Errors
    /// A reason string if registration refuses.
    pub fn to_trust_store(&self) -> Result<PolicyTrustStore, String> {
        self.validate()?;
        let mut store = PolicyTrustStore::new()?;
        for s in &self.signers {
            match s.status {
                SignerStatus::Active | SignerStatus::Retired => {
                    store.register_policy_signer(
                        &s.signer_id,
                        hex_decode(&s.verifying_key_hex).map_err(|_| "bad key hex")?,
                    )?;
                }
                SignerStatus::Revoked => store.revoke_signer(&s.signer_id),
            }
        }
        for r in &self.revoked_records {
            store.revoke_record(&r.finding_id, r.version);
        }
        Ok(store)
    }

    pub fn signer(&self, signer_id: &str) -> Option<&TrustedSigner> {
        self.signers.iter().find(|s| s.signer_id == signer_id)
    }

    /// Register a signer as active. Duplicate ids refuse: trust is
    /// never silently overwritten.
    ///
    /// # Errors
    /// A reason string on duplicate/empty id.
    pub fn register_active(
        &mut self,
        signer_id: &str,
        verifying_key: &[u8],
        created_at: &str,
        rotated_from: Option<String>,
    ) -> Result<(), String> {
        if signer_id.trim().is_empty() {
            return Err("signer id must be non-empty".into());
        }
        if self.signer(signer_id).is_some() {
            return Err(format!("signer {signer_id} already in trust file"));
        }
        self.root_signature = None;
        self.signers.push(TrustedSigner {
            signer_id: signer_id.to_string(),
            verifying_key_hex: hex_encode(verifying_key),
            status: SignerStatus::Active,
            created_at: created_at.to_string(),
            rotated_from,
        });
        Ok(())
    }

    fn set_status(&mut self, signer_id: &str, status: SignerStatus) -> Result<(), String> {
        let entry = self
            .signers
            .iter_mut()
            .find(|s| s.signer_id == signer_id)
            .ok_or_else(|| format!("signer {signer_id} not in trust file"))?;
        if entry.status == SignerStatus::Revoked && status != SignerStatus::Revoked {
            return Err(format!(
                "signer {signer_id} is revoked; resurrection refused"
            ));
        }
        entry.status = status;
        self.root_signature = None;
        Ok(())
    }

    /// Retire a signer (rotation): verifies, must not sign.
    ///
    /// # Errors
    /// Unknown or revoked signer.
    pub fn retire(&mut self, signer_id: &str) -> Result<(), String> {
        self.set_status(signer_id, SignerStatus::Retired)
    }

    /// Revoke a signer: its records refuse at every seam.
    ///
    /// # Errors
    /// Unknown signer.
    pub fn revoke_signer(&mut self, signer_id: &str) -> Result<(), String> {
        self.set_status(signer_id, SignerStatus::Revoked)
    }

    pub fn revoke_record(&mut self, finding_id: &str, version: u32) {
        if !self
            .revoked_records
            .iter()
            .any(|r| r.finding_id == finding_id && r.version == version)
        {
            self.root_signature = None;
            self.revoked_records.push(RevokedRecord {
                finding_id: finding_id.to_string(),
                version,
            });
        }
    }
}

/// Refuse a secret file that group/other can read or write (unix).
/// On non-unix this is a documented no-op seam, not a claim.
fn enforce_secret_permissions(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path)
            .map_err(|e| format!("secret file {} unreadable: {e}", path.display()))?
            .permissions()
            .mode();
        if mode & 0o077 != 0 {
            return Err(format!(
                "secret file {} is mode {:o}; policy signer custody requires 0600",
                path.display(),
                mode & 0o777
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

/// Generate a signer and write its secret file create-new at 0600.
/// Refuses to overwrite: key generation must never silently replace
/// a custodied key. Returns the signer (seed stays in memory,
/// zeroized on drop) for immediate trust registration.
///
/// # Errors
/// Existing file, empty id, key-generation or I/O failure.
pub fn generate_to_secret_file(signer_id: &str, path: &Path) -> Result<SeedPolicySigner, String> {
    let signer = SeedPolicySigner::generate(signer_id)?;
    let file = SecretFile {
        version: 1,
        signer_id: signer.signer_id.clone(),
        algorithm: crate::validation::POLICY_SIGNATURE_ALGORITHM.to_string(),
        seed_hex: hex_encode(&signer.seed),
    };
    let text = serde_json::to_string_pretty(&file).map_err(|e| e.to_string())?;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    use std::io::Write;
    let mut handle = options.open(path).map_err(|e| {
        format!(
            "secret file {} not created (exists or unwritable): {e}",
            path.display()
        )
    })?;
    handle
        .write_all(text.as_bytes())
        .map_err(|e| format!("secret file write failed: {e}"))?;
    enforce_secret_permissions(path)?;
    Ok(signer)
}

/// Load a signer from its 0600 secret file.
///
/// # Errors
/// Permissions, malformed file, wrong version/algorithm, bad seed.
pub fn load_secret_file(path: &Path) -> Result<SeedPolicySigner, String> {
    enforce_secret_permissions(path)?;
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("secret file {} unreadable: {e}", path.display()))?;
    let file: SecretFile =
        serde_json::from_str(&text).map_err(|_| "secret file malformed; refusing".to_string())?;
    if file.version != 1 || file.algorithm != crate::validation::POLICY_SIGNATURE_ALGORITHM {
        return Err("secret file version/algorithm unsupported; refusing".into());
    }
    let seed = Zeroizing::new(
        hex_decode(&file.seed_hex).map_err(|_| "secret file seed is not hex".to_string())?,
    );
    SeedPolicySigner::from_seed(&file.signer_id, seed.to_vec())
}

/// Load a signer from the environment (CI secret-manager injection).
/// Both variables or neither: a half-configured env refuses.
///
/// # Errors
/// Missing/half-set variables or bad seed.
pub fn load_from_env() -> Result<SeedPolicySigner, String> {
    let id = std::env::var(ENV_SIGNER_ID).ok();
    let seed_hex = std::env::var(ENV_SIGNER_SEED_HEX).ok();
    match (id, seed_hex) {
        (Some(id), Some(seed_hex)) => {
            let seed = Zeroizing::new(
                hex_decode(seed_hex.trim()).map_err(|_| "env seed is not hex".to_string())?,
            );
            SeedPolicySigner::from_seed(&id, seed.to_vec())
        }
        (None, None) => Err(format!(
            "no policy signer configured: set {ENV_SIGNER_ID} + {ENV_SIGNER_SEED_HEX} \
             or pass a secret file (fail-closed, nobody signs by default)"
        )),
        _ => Err(format!(
            "half-configured policy signer env: {ENV_SIGNER_ID} and \
             {ENV_SIGNER_SEED_HEX} must be set together"
        )),
    }
}

/// Load the trust root signer from the environment (CI injection).
/// Both root variables or neither; distinct from the policy
/// signer env pair so one leaked pair cannot do both jobs.
///
/// # Errors
/// Missing/half-set variables or bad seed.
pub fn load_root_from_env() -> Result<SeedPolicySigner, String> {
    match (
        std::env::var(ENV_ROOT_ID).ok(),
        std::env::var(ENV_ROOT_SEED_HEX).ok(),
    ) {
        (Some(id), Some(seed_hex)) => {
            let seed = Zeroizing::new(
                hex_decode(seed_hex.trim()).map_err(|_| "env root seed is not hex".to_string())?,
            );
            SeedPolicySigner::from_seed(&id, seed.to_vec())
        }
        (None, None) => Err(format!(
            "no trust root signer configured: set {ENV_ROOT_ID} +              {ENV_ROOT_SEED_HEX} or pass --root-secret-file (fail-closed)"
        )),
        _ => Err(format!(
            "half-configured trust root env: {ENV_ROOT_ID} and              {ENV_ROOT_SEED_HEX} must be set together"
        )),
    }
}

/// Load a signer from a named custody source. `External` refuses
/// typed until an OS-keyring/HSM backend implements [`PolicySigner`].
///
/// # Errors
/// Source-specific refusal; external is always a refusal today.
pub fn load_signer(source: &CustodySource) -> Result<SeedPolicySigner, String> {
    match source {
        CustodySource::SecretFile(path) => load_secret_file(path),
        CustodySource::Environment => load_from_env(),
        CustodySource::OsKeyring(signer_id) => {
            #[cfg(feature = "os-keyring")]
            {
                load_from_store(&OsKeyringSeedStore, signer_id)
            }
            #[cfg(not(feature = "os-keyring"))]
            {
                let _ = signer_id;
                Err(
                    "OS keyring custody not compiled in (feature os-keyring off); \
                     refusing — no fallback"
                        .into(),
                )
            }
        }
        CustodySource::Pkcs11(_) => Err("PKCS#11 signer signs in-token and is not a seed signer; \
             use Pkcs11PolicySigner via sign_policy_with_signer"
            .into()),
        CustodySource::External(name) => Err(format!(
            "external policy signer {name:?} is a seam, not wired (fail-closed)"
        )),
    }
}

/// Sign with any [`PolicySigner`] (seed, OS-keyring-loaded, or
/// PKCS#11 HSM), trust status and key-match checked first —
/// identical gates to [`sign_policy_custodied`].
///
/// # Errors
/// Named refusal strings.
pub fn sign_policy_with_signer(
    policy: &mut FindingPolicy,
    signer: &dyn PolicySigner,
    trust: &TrustStoreConfig,
    signed_at: &str,
) -> Result<(), String> {
    let entry = trust
        .signer(signer.signer_id())
        .ok_or_else(|| format!("signer {} not in trust file; refusing", signer.signer_id()))?;
    match entry.status {
        SignerStatus::Active => {}
        SignerStatus::Retired => {
            return Err(format!(
                "signer {} is retired; rotation successor must sign",
                signer.signer_id()
            ));
        }
        SignerStatus::Revoked => {
            return Err(format!(
                "signer {} is revoked; refusing",
                signer.signer_id()
            ));
        }
    }
    if hex_encode(&signer.verifying_key_bytes()) != entry.verifying_key_hex {
        return Err(format!(
            "loaded key for {} does not match trusted verifying key; refusing",
            signer.signer_id()
        ));
    }
    policy
        .sign_with_signer(signer, signed_at)
        .map_err(|refusals: Vec<ValidationRefusal>| format!("signing refused: {refusals:?}"))
}

/// One audit line. Signer id + action only — never key material,
/// never a seed, never a signature.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustodyAudit {
    pub at: String,
    pub action: String,
    pub signer_id: String,
    pub source: String,
}

/// Append an audit line (JSONL) beside the trust file.
///
/// # Errors
/// I/O failure.
pub fn append_audit(path: &Path, entry: &CustodyAudit) -> Result<(), String> {
    use std::io::Write;
    let line = serde_json::to_string(entry).map_err(|e| e.to_string())?;
    let mut handle = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| format!("audit log {} unwritable: {e}", path.display()))?;
    writeln!(handle, "{line}").map_err(|e| format!("audit log write failed: {e}"))
}

/// Sign a policy with a custodied signer, checking trust status
/// first: unknown, retired and revoked signers refuse by name, and
/// the loaded key must match the trusted verifying key (a swapped
/// secret file cannot sign under a trusted id).
///
/// # Errors
/// Named refusal strings; integrity refusals from `sign_with_signer`
/// are rendered by name.
pub fn sign_policy_custodied(
    policy: &mut FindingPolicy,
    signer: &SeedPolicySigner,
    trust: &TrustStoreConfig,
    signed_at: &str,
) -> Result<(), String> {
    let entry = trust
        .signer(signer.signer_id())
        .ok_or_else(|| format!("signer {} not in trust file; refusing", signer.signer_id()))?;
    match entry.status {
        SignerStatus::Active => {}
        SignerStatus::Retired => {
            return Err(format!(
                "signer {} is retired; rotation successor must sign",
                signer.signer_id()
            ));
        }
        SignerStatus::Revoked => {
            return Err(format!(
                "signer {} is revoked; refusing",
                signer.signer_id()
            ));
        }
    }
    if hex_encode(&signer.verifying_key_bytes()) != entry.verifying_key_hex {
        return Err(format!(
            "loaded key for {} does not match trusted verifying key; refusing",
            signer.signer_id()
        ));
    }
    policy
        .sign_with_signer(signer, signed_at)
        .map_err(|refusals: Vec<ValidationRefusal>| format!("signing refused: {refusals:?}"))
}

pub fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn hex_decode(text: &str) -> Result<Vec<u8>, String> {
    let text = text.trim();
    if !text.len().is_multiple_of(2) {
        return Err("odd-length hex".into());
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).map_err(|_| "bad hex".to_string()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::validation::tests_support::unsigned_policy;

    fn tempdir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("mitred-custody-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("tempdir");
        dir
    }

    #[test]
    fn seed_signer_verifies_through_existing_trust_store() {
        let signer = SeedPolicySigner::generate("policy-signer-test").expect("generate");
        let mut trust = TrustStoreConfig::empty();
        trust
            .register_active(
                signer.signer_id(),
                &signer.verifying_key_bytes(),
                "2026-12-25T13:40:00Z",
                None,
            )
            .expect("register");
        let mut policy = unsigned_policy();
        sign_policy_custodied(&mut policy, &signer, &trust, "2026-12-25T13:40:00Z").expect("sign");
        policy
            .verify_signature(
                &trust.to_trust_store().expect("store"),
                "2026-12-25T13:41:00Z",
            )
            .expect("seed signature verifies via daf-crypto trust store");
    }

    #[test]
    fn secret_file_roundtrip_0600_and_no_overwrite() {
        let dir = tempdir("roundtrip");
        let path = dir.join("signer.json");
        let signer = generate_to_secret_file("policy-signer-test", &path).expect("generate");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).expect("meta").permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        assert!(generate_to_secret_file("policy-signer-test", &path).is_err());
        let loaded = load_secret_file(&path).expect("load");
        assert_eq!(loaded.verifying_key_bytes(), signer.verifying_key_bytes());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn group_readable_secret_file_refuses() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempdir("perms");
        let path = dir.join("signer.json");
        generate_to_secret_file("policy-signer-test", &path).expect("generate");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).expect("chmod");
        let err = load_secret_file(&path).expect_err("must refuse");
        assert!(err.contains("0600"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rotation_retires_old_revocation_kills_records() {
        let old = SeedPolicySigner::generate("signer-old").expect("old");
        let new = SeedPolicySigner::generate("signer-new").expect("new");
        let mut trust = TrustStoreConfig::empty();
        trust
            .register_active(
                "signer-old",
                &old.verifying_key_bytes(),
                "2026-12-25T13:40:00Z",
                None,
            )
            .expect("register old");
        let mut policy = unsigned_policy();
        sign_policy_custodied(&mut policy, &old, &trust, "2026-12-25T13:40:00Z").expect("sign");
        // Rotate: new active, old retired — old records still verify,
        // old key must not sign again.
        trust
            .register_active(
                "signer-new",
                &new.verifying_key_bytes(),
                "2026-12-25T13:41:00Z",
                Some("signer-old".into()),
            )
            .expect("register new");
        trust.retire("signer-old").expect("retire");
        policy
            .verify_signature(
                &trust.to_trust_store().expect("store"),
                "2026-12-25T13:42:00Z",
            )
            .expect("retired signer records verify");
        let mut again = unsigned_policy();
        assert!(sign_policy_custodied(&mut again, &old, &trust, "2026-12-25T13:42:00Z").is_err());
        // Revoke: records refuse, resurrection refused.
        trust.revoke_signer("signer-old").expect("revoke");
        assert!(
            policy
                .verify_signature(
                    &trust.to_trust_store().expect("store"),
                    "2026-12-25T13:43:00Z"
                )
                .is_err()
        );
        assert!(trust.retire("signer-old").is_err());
    }

    #[test]
    fn swapped_secret_and_external_and_unconfigured_refuse() {
        let trusted = SeedPolicySigner::generate("signer-a").expect("a");
        let swapped = SeedPolicySigner::generate("signer-a").expect("swapped");
        let mut trust = TrustStoreConfig::empty();
        trust
            .register_active(
                "signer-a",
                &trusted.verifying_key_bytes(),
                "2026-12-25T13:40:00Z",
                None,
            )
            .expect("register");
        let mut policy = unsigned_policy();
        let err = sign_policy_custodied(&mut policy, &swapped, &trust, "2026-12-25T13:40:00Z")
            .expect_err("swapped key must refuse");
        assert!(err.contains("does not match"), "{err}");
        assert!(load_signer(&CustodySource::External("hsm".into())).is_err());
    }

    #[test]
    fn trust_file_roundtrip_and_audit_has_no_secret() {
        let dir = tempdir("trust");
        let signer = SeedPolicySigner::generate("signer-a").expect("a");
        let mut trust = TrustStoreConfig::empty();
        trust
            .register_active(
                "signer-a",
                &signer.verifying_key_bytes(),
                "2026-12-25T13:40:00Z",
                None,
            )
            .expect("register");
        trust.revoke_record("finding-x", 1);
        let path = dir.join("trust.json");
        assert!(trust.save(&path).is_err(), "unsigned save must refuse");
        let root = SeedPolicySigner::generate("trust-root-test").expect("root");
        trust
            .sign_root(&root, "2026-12-25T13:40:00Z")
            .expect("root sign");
        trust.save(&path).expect("save");
        let anchor =
            TrustRootAnchor::new(root.signer_id(), &hex_encode(&root.verifying_key_bytes()))
                .expect("anchor");
        let loaded = TrustStoreConfig::load_verified(&path, &anchor).expect("load");
        assert_eq!(loaded.signers.len(), 1);
        assert_eq!(loaded.revoked_records.len(), 1);
        let audit = dir.join("audit.jsonl");
        append_audit(
            &audit,
            &CustodyAudit {
                at: "2026-12-25T13:40:00Z".into(),
                action: "generate".into(),
                signer_id: "signer-a".into(),
                source: "file".into(),
            },
        )
        .expect("audit");
        let text = std::fs::read_to_string(&audit).expect("read audit");
        assert!(text.contains("signer-a"));
        assert!(!text.contains(&hex_encode(&signer.seed)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn signed_trust() -> (SeedPolicySigner, SeedPolicySigner, TrustStoreConfig) {
        let root = SeedPolicySigner::generate("trust-root-test").expect("root");
        let signer = SeedPolicySigner::generate("signer-a").expect("a");
        let mut trust = TrustStoreConfig::empty();
        trust
            .register_active(
                "signer-a",
                &signer.verifying_key_bytes(),
                "2026-12-25T13:40:00Z",
                None,
            )
            .expect("register");
        trust
            .sign_root(&root, "2026-12-25T13:40:00Z")
            .expect("root sign");
        (root, signer, trust)
    }

    fn anchor_of(root: &SeedPolicySigner) -> TrustRootAnchor {
        TrustRootAnchor::new(root.signer_id(), &hex_encode(&root.verifying_key_bytes()))
            .expect("anchor")
    }

    #[test]
    fn trust_root_tamper_wrong_anchor_and_legacy_refuse() {
        let dir = tempdir("root-tamper");
        let (root, _signer, trust) = signed_trust();
        let path = dir.join("trust.json");
        trust.save(&path).expect("save");
        // Tamper: flip a signer status in the file bytes.
        let text = std::fs::read_to_string(&path).expect("read");
        let tampered = text.replace("\"active\"", "\"retired\"");
        assert_ne!(text, tampered);
        std::fs::write(&path, &tampered).expect("write tampered");
        let err = TrustStoreConfig::load_verified(&path, &anchor_of(&root))
            .expect_err("tamper must refuse");
        assert!(err.contains("verification failed"), "{err}");
        // Wrong anchor refuses even on a pristine file.
        trust.save(&path).expect("re-save pristine");
        let other = SeedPolicySigner::generate("trust-root-other").expect("other");
        assert!(TrustStoreConfig::load_verified(&path, &anchor_of(&other)).is_err());
        // Legacy unsigned v1 refuses normal load; explicit legacy
        // parse works for the migration act only.
        let mut legacy = trust.clone();
        legacy.version = 1;
        legacy.root_signature = None;
        let legacy_text = serde_json::to_string_pretty(&legacy).expect("legacy json");
        std::fs::write(&path, legacy_text).expect("write legacy");
        let err = TrustStoreConfig::load_verified(&path, &anchor_of(&root))
            .expect_err("legacy must refuse");
        assert!(err.contains("unsigned (legacy)"), "{err}");
        assert!(TrustStoreConfig::load_legacy_unsigned(&path).is_ok());
        // Malformed anchors refuse.
        assert!(TrustRootAnchor::new("", &hex_encode(&root.verifying_key_bytes())).is_err());
        assert!(TrustRootAnchor::new("trust-root-test", "abcd").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn trust_root_separation_mutation_clears_and_wrong_root_refuses() {
        let (root, signer, mut trust) = signed_trust();
        // Policy signer cannot root-sign its own trust file.
        let mut unsigned = TrustStoreConfig::empty();
        unsigned
            .register_active(
                "signer-a",
                &signer.verifying_key_bytes(),
                "2026-12-25T13:40:00Z",
                None,
            )
            .expect("register");
        assert!(unsigned.sign_root(&signer, "2026-12-25T13:40:00Z").is_err());
        // Root id colliding with a signer id refuses.
        let colliding = SeedPolicySigner::generate("signer-a").expect("colliding");
        assert!(
            unsigned
                .sign_root(&colliding, "2026-12-25T13:40:00Z")
                .is_err()
        );
        // Mutation clears signature; save refuses until re-signed.
        trust.retire("signer-a").expect("retire");
        assert!(trust.root_signature.is_none());
        let dir = tempdir("root-mutation");
        assert!(trust.save(&dir.join("trust.json")).is_err());
        trust
            .sign_root(&root, "2026-12-25T13:41:00Z")
            .expect("re-sign same root");
        assert_eq!(
            trust.root_signature.as_ref().expect("sig").generation,
            1,
            "same-root re-sign keeps generation"
        );
        // A different root cannot silently re-vouch.
        let other = SeedPolicySigner::generate("trust-root-other").expect("other");
        assert!(trust.sign_root(&other, "2026-12-25T13:42:00Z").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn trust_root_rotation_and_revocation() {
        let (root, _signer, mut trust) = signed_trust();
        let new_root = SeedPolicySigner::generate("trust-root-new").expect("new root");
        // Rotation under a wrong old root refuses.
        let impostor = SeedPolicySigner::generate("trust-root-test").expect("impostor");
        let mut attempt = trust.clone();
        assert!(
            attempt
                .rotate_root(&impostor, &new_root, "2026-12-25T13:41:00Z", true)
                .is_err()
        );
        trust
            .rotate_root(&root, &new_root, "2026-12-25T13:41:00Z", true)
            .expect("rotate + revoke old");
        let sig = trust.root_signature.as_ref().expect("sig");
        assert_eq!(sig.generation, 2);
        assert_eq!(sig.previous_root_id.as_deref(), Some("trust-root-test"));
        // Old anchor refuses; new anchor verifies.
        assert!(trust.verify_root_signature(&anchor_of(&root)).is_err());
        trust
            .verify_root_signature(&anchor_of(&new_root))
            .expect("new root verifies");
        // Revoked old root cannot sign again (separation check).
        let mut fresh = TrustStoreConfig::empty();
        fresh.revoked_roots.push("trust-root-test".into());
        assert!(fresh.sign_root(&root, "2026-12-25T13:42:00Z").is_err());
    }

    #[test]
    fn seed_store_roundtrip_duplicate_and_absent_refuse() {
        let store = InMemorySeedStore::default();
        let signer = generate_to_store(&store, "signer-kr").expect("generate");
        assert!(generate_to_store(&store, "signer-kr").is_err());
        let loaded = load_from_store(&store, "signer-kr").expect("load");
        assert_eq!(loaded.verifying_key_bytes(), signer.verifying_key_bytes());
        assert!(load_from_store(&store, "signer-absent").is_err());
        store.delete("signer-kr").expect("delete");
        assert!(load_from_store(&store, "signer-kr").is_err());
        assert!(store.delete("signer-kr").is_err());
    }

    #[test]
    fn os_keyring_source_label_and_feature_gate() {
        let source = CustodySource::OsKeyring("signer-kr".into());
        assert_eq!(source.label(), "os-keyring");
        #[cfg(not(feature = "os-keyring"))]
        assert!(load_signer(&source).is_err());
    }

    #[test]
    fn sign_policy_with_signer_gates_retired_and_swapped() {
        let signer = SeedPolicySigner::generate("signer-a").expect("a");
        let mut trust = TrustStoreConfig::empty();
        trust
            .register_active(
                "signer-a",
                &signer.verifying_key_bytes(),
                "2026-12-25T13:40:00Z",
                None,
            )
            .expect("register");
        let mut policy = unsigned_policy();
        sign_policy_with_signer(&mut policy, &signer, &trust, "2026-12-25T13:40:00Z")
            .expect("sign via trait seam");
        trust.retire("signer-a").expect("retire");
        let mut again = unsigned_policy();
        assert!(
            sign_policy_with_signer(&mut again, &signer, &trust, "2026-12-25T13:41:00Z").is_err()
        );
    }
}
