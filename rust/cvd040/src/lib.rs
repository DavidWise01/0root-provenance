//! CVD 040: Ed25519-signed receipt succession with an independently retained
//! highwater. The source ledger is not the authority for its own checkpoint.
//!
//! A deployment must keep the witness public key and anchor-store path outside
//! the mutable source repository/control plane. FileAnchorStore is a local
//! durable adapter; it does not itself create administrative independence.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest as ShaDigest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use thiserror::Error;

const RECEIPT_SCHEMA: &str = "CVD-040-SIGNED-RECEIPT-v1";
const HIGHWATER_SCHEMA: &str = "CVD-040-SIGNED-HIGHWATER-v1";

#[derive(Debug, Error)]
pub enum CustodyError {
    #[error("invalid schema or malformed digest")]
    InvalidFormat,
    #[error("signature verification failed")]
    InvalidSignature,
    #[error("receipt and highwater signer keys must be distinct")]
    KeySeparation,
    #[error("succession identity mismatch")]
    SuccessionMismatch,
    #[error("session did not change")]
    SameSession,
    #[error("sequence is not the exact next highwater")]
    SequenceMismatch,
    #[error("receipt does not extend the retained receipt head")]
    ReceiptPredecessorMismatch,
    #[error("highwater does not bind the candidate receipt")]
    HighwaterReceiptMismatch,
    #[error("highwater does not extend the retained checkpoint")]
    HighwaterPredecessorMismatch,
    #[error("external highwater store is not provisioned")]
    Unprovisioned,
    #[error("external highwater compare-and-swap conflict")]
    ConcurrentOrStaleWrite,
    #[error("external highwater lock already exists; fail closed")]
    Locked,
    #[error("highwater store contains an invalid transition")]
    InvalidStoredTransition,
    #[error("sequence overflow")]
    SequenceOverflow,
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Hex(#[from] hex::FromHexError),
}

pub type Result<T> = std::result::Result<T, CustodyError>;

fn push_field(out: &mut Vec<u8>, value: &[u8]) {
    out.extend_from_slice(&(value.len() as u64).to_be_bytes());
    out.extend_from_slice(value);
}

fn push_text(out: &mut Vec<u8>, value: &str) {
    push_field(out, value.as_bytes());
}

fn push_u64(out: &mut Vec<u8>, value: u64) {
    push_field(out, &value.to_be_bytes());
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub fn public_key_id(key: &VerifyingKey) -> String {
    sha256_hex(key.as_bytes())
}

fn valid_sha256(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedReceipt {
    pub schema: String,
    pub succession_id: String,
    pub session_id: String,
    pub sequence: u64,
    pub previous_receipt_sha256: Option<String>,
    pub payload_sha256: String,
    pub signer_key_id: String,
    pub signature_hex: String,
}

impl SignedReceipt {
    fn signing_bytes(&self) -> Vec<u8> {
        let mut out = b"CVD040-RECEIPT\0".to_vec();
        push_text(&mut out, &self.schema);
        push_text(&mut out, &self.succession_id);
        push_text(&mut out, &self.session_id);
        push_u64(&mut out, self.sequence);
        push_text(&mut out, self.previous_receipt_sha256.as_deref().unwrap_or(""));
        push_text(&mut out, &self.payload_sha256);
        push_text(&mut out, &self.signer_key_id);
        out
    }

    pub fn issue(
        succession_id: impl Into<String>,
        session_id: impl Into<String>,
        sequence: u64,
        previous_receipt_sha256: Option<String>,
        payload_sha256: String,
        signing_key: &SigningKey,
    ) -> Self {
        let verifying_key = signing_key.verifying_key();
        let mut receipt = Self {
            schema: RECEIPT_SCHEMA.to_owned(),
            succession_id: succession_id.into(),
            session_id: session_id.into(),
            sequence,
            previous_receipt_sha256,
            payload_sha256,
            signer_key_id: public_key_id(&verifying_key),
            signature_hex: String::new(),
        };
        receipt.signature_hex = hex::encode(signing_key.sign(&receipt.signing_bytes()).to_bytes());
        receipt
    }

    pub fn digest(&self) -> Result<String> {
        let signature = hex::decode(&self.signature_hex)?;
        if signature.len() != 64 {
            return Err(CustodyError::InvalidFormat);
        }
        let mut bytes = self.signing_bytes();
        push_field(&mut bytes, &signature);
        Ok(sha256_hex(&bytes))
    }

    pub fn verify(&self, key: &VerifyingKey) -> Result<()> {
        if self.schema != RECEIPT_SCHEMA
            || self.succession_id.is_empty()
            || self.session_id.is_empty()
            || !valid_sha256(&self.payload_sha256)
            || self.previous_receipt_sha256.as_deref().is_some_and(|v| !valid_sha256(v))
            || self.signer_key_id != public_key_id(key)
        {
            return Err(CustodyError::InvalidFormat);
        }
        let signature_bytes = hex::decode(&self.signature_hex)?;
        let signature = Signature::from_slice(&signature_bytes)
            .map_err(|_| CustodyError::InvalidSignature)?;
        key.verify(&self.signing_bytes(), &signature)
            .map_err(|_| CustodyError::InvalidSignature)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedHighwater {
    pub schema: String,
    pub succession_id: String,
    pub session_id: String,
    pub sequence: u64,
    pub receipt_sha256: String,
    pub previous_highwater_sha256: Option<String>,
    pub witness_id: String,
    pub signer_key_id: String,
    pub signature_hex: String,
}

impl SignedHighwater {
    fn signing_bytes(&self) -> Vec<u8> {
        let mut out = b"CVD040-HIGHWATER\0".to_vec();
        push_text(&mut out, &self.schema);
        push_text(&mut out, &self.succession_id);
        push_text(&mut out, &self.session_id);
        push_u64(&mut out, self.sequence);
        push_text(&mut out, &self.receipt_sha256);
        push_text(&mut out, self.previous_highwater_sha256.as_deref().unwrap_or(""));
        push_text(&mut out, &self.witness_id);
        push_text(&mut out, &self.signer_key_id);
        out
    }

    pub fn issue(
        succession_id: impl Into<String>,
        session_id: impl Into<String>,
        sequence: u64,
        receipt_sha256: String,
        previous_highwater_sha256: Option<String>,
        witness_id: impl Into<String>,
        witness_key: &SigningKey,
    ) -> Self {
        let verifying_key = witness_key.verifying_key();
        let mut highwater = Self {
            schema: HIGHWATER_SCHEMA.to_owned(),
            succession_id: succession_id.into(),
            session_id: session_id.into(),
            sequence,
            receipt_sha256,
            previous_highwater_sha256,
            witness_id: witness_id.into(),
            signer_key_id: public_key_id(&verifying_key),
            signature_hex: String::new(),
        };
        highwater.signature_hex =
            hex::encode(witness_key.sign(&highwater.signing_bytes()).to_bytes());
        highwater
    }

    pub fn digest(&self) -> Result<String> {
        let signature = hex::decode(&self.signature_hex)?;
        if signature.len() != 64 {
            return Err(CustodyError::InvalidFormat);
        }
        let mut bytes = self.signing_bytes();
        push_field(&mut bytes, &signature);
        Ok(sha256_hex(&bytes))
    }

    pub fn verify(&self, key: &VerifyingKey) -> Result<()> {
        if self.schema != HIGHWATER_SCHEMA
            || self.succession_id.is_empty()
            || self.session_id.is_empty()
            || self.witness_id.is_empty()
            || !valid_sha256(&self.receipt_sha256)
            || self.previous_highwater_sha256.as_deref().is_some_and(|v| !valid_sha256(v))
            || self.signer_key_id != public_key_id(key)
        {
            return Err(CustodyError::InvalidFormat);
        }
        let signature_bytes = hex::decode(&self.signature_hex)?;
        let signature = Signature::from_slice(&signature_bytes)
            .map_err(|_| CustodyError::InvalidSignature)?;
        key.verify(&self.signing_bytes(), &signature)
            .map_err(|_| CustodyError::InvalidSignature)
    }
}

/// Store contract: persistence is independent of the source ledger. Implementors
/// must provide exclusive genesis provisioning and atomic compare-and-advance.
pub trait AnchorStore {
    fn provision(&self, genesis: &SignedHighwater) -> Result<()>;
    fn load(&self) -> Result<SignedHighwater>;
    fn compare_and_advance(&self, expected: &SignedHighwater, next: &SignedHighwater) -> Result<()>;
}

pub fn provision_genesis<S: AnchorStore>(
    store: &S,
    receipt: &SignedReceipt,
    highwater: &SignedHighwater,
    receipt_key: &VerifyingKey,
    witness_key: &VerifyingKey,
) -> Result<()> {
    receipt.verify(receipt_key)?;
    highwater.verify(witness_key)?;
    if public_key_id(receipt_key) == public_key_id(witness_key) {
        return Err(CustodyError::KeySeparation);
    }
    if receipt.sequence != 0
        || receipt.previous_receipt_sha256.is_some()
        || highwater.sequence != 0
        || highwater.previous_highwater_sha256.is_some()
        || receipt.succession_id != highwater.succession_id
        || receipt.session_id != highwater.session_id
        || receipt.digest()? != highwater.receipt_sha256
    {
        return Err(CustodyError::InvalidStoredTransition);
    }
    store.provision(highwater)
}

/// Verify a source-signed receipt and separately witness-signed highwater,
/// then persist the new highwater with compare-and-swap semantics.
pub fn advance<S: AnchorStore>(
    store: &S,
    receipt: &SignedReceipt,
    proposed: &SignedHighwater,
    receipt_key: &VerifyingKey,
    witness_key: &VerifyingKey,
) -> Result<()> {
    receipt.verify(receipt_key)?;
    proposed.verify(witness_key)?;
    if public_key_id(receipt_key) == public_key_id(witness_key) {
        return Err(CustodyError::KeySeparation);
    }
    let current = store.load()?;
    // Never trust the retained file merely because it lives outside this repo:
    // verify its witness signature before using it as the rollback boundary.
    current.verify(witness_key)?;
    if receipt.succession_id != current.succession_id
        || proposed.succession_id != current.succession_id
    {
        return Err(CustodyError::SuccessionMismatch);
    }
    if receipt.session_id == current.session_id || proposed.session_id != receipt.session_id {
        return Err(CustodyError::SameSession);
    }
    let expected_sequence = current.sequence.checked_add(1).ok_or(CustodyError::SequenceOverflow)?;
    if receipt.sequence != expected_sequence || proposed.sequence != expected_sequence {
        return Err(CustodyError::SequenceMismatch);
    }
    if receipt.previous_receipt_sha256.as_deref() != Some(current.receipt_sha256.as_str()) {
        return Err(CustodyError::ReceiptPredecessorMismatch);
    }
    if proposed.previous_highwater_sha256.as_deref() != Some(current.digest()?.as_str()) {
        return Err(CustodyError::HighwaterPredecessorMismatch);
    }
    if proposed.receipt_sha256 != receipt.digest()? {
        return Err(CustodyError::HighwaterReceiptMismatch);
    }
    store.compare_and_advance(&current, proposed)
}

fn validate_store_step(old: &SignedHighwater, next: &SignedHighwater) -> Result<()> {
    let sequence = old.sequence.checked_add(1).ok_or(CustodyError::SequenceOverflow)?;
    if next.succession_id != old.succession_id
        || next.sequence != sequence
        || next.session_id == old.session_id
        || next.previous_highwater_sha256.as_deref() != Some(old.digest()?.as_str())
    {
        return Err(CustodyError::InvalidStoredTransition);
    }
    Ok(())
}

/// Durable single-succession anchor file. Keep the file and witness key outside
/// the source repository. A stale lock or missing file is HOLD, never genesis.
pub struct FileAnchorStore {
    path: PathBuf,
}

impl FileAnchorStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    fn read(&self) -> Result<SignedHighwater> {
        if !self.path.exists() {
            return Err(CustodyError::Unprovisioned);
        }
        Ok(serde_json::from_slice(&fs::read(&self.path)?)?)
    }

    fn lock(&self) -> Result<LockGuard> {
        let parent = self.path.parent().filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        fs::create_dir_all(parent)?;
        let lock_path = self.path.with_extension("lock");
        match OpenOptions::new().write(true).create_new(true).open(&lock_path) {
            Ok(file) => Ok(LockGuard { path: lock_path, file: Some(file) }),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                Err(CustodyError::Locked)
            }
            Err(error) => Err(CustodyError::Io(error)),
        }
    }

    fn atomic_write(&self, value: &SignedHighwater) -> Result<()> {
        let parent = self.path.parent().filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        fs::create_dir_all(parent)?;
        let temporary = self.path.with_extension(format!("tmp-{}", std::process::id()));
        let bytes = serde_json::to_vec(value)?;
        let mut file = OpenOptions::new().write(true).create_new(true).open(&temporary)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temporary, &self.path)?;
        File::open(parent)?.sync_all()?;
        Ok(())
    }
}

struct LockGuard {
    path: PathBuf,
    file: Option<File>,
}

impl Drop for LockGuard {
    fn drop(&mut self) {
        self.file.take();
        let _ = fs::remove_file(&self.path);
    }
}

impl AnchorStore for FileAnchorStore {
    fn provision(&self, genesis: &SignedHighwater) -> Result<()> {
        let _lock = self.lock()?;
        if self.path.exists() {
            return Err(CustodyError::ConcurrentOrStaleWrite);
        }
        if genesis.sequence != 0 || genesis.previous_highwater_sha256.is_some() {
            return Err(CustodyError::InvalidStoredTransition);
        }
        self.atomic_write(genesis)
    }

    fn load(&self) -> Result<SignedHighwater> {
        self.read()
    }

    fn compare_and_advance(&self, expected: &SignedHighwater, next: &SignedHighwater) -> Result<()> {
        let _lock = self.lock()?;
        let current = self.read()?;
        if &current != expected {
            return Err(CustodyError::ConcurrentOrStaleWrite);
        }
        validate_store_step(&current, next)?;
        self.atomic_write(next)
    }
}

/// In-memory test adapter. It models CAS behavior but is not durable custody.
#[derive(Default)]
pub struct MemoryAnchorStore {
    value: std::sync::Mutex<Option<SignedHighwater>>,
}

impl AnchorStore for MemoryAnchorStore {
    fn provision(&self, genesis: &SignedHighwater) -> Result<()> {
        let mut guard = self.value.lock().map_err(|_| CustodyError::Locked)?;
        if guard.is_some() {
            return Err(CustodyError::ConcurrentOrStaleWrite);
        }
        if genesis.sequence != 0 || genesis.previous_highwater_sha256.is_some() {
            return Err(CustodyError::InvalidStoredTransition);
        }
        *guard = Some(genesis.clone());
        Ok(())
    }

    fn load(&self) -> Result<SignedHighwater> {
        self.value.lock().map_err(|_| CustodyError::Locked)?
            .clone().ok_or(CustodyError::Unprovisioned)
    }

    fn compare_and_advance(&self, expected: &SignedHighwater, next: &SignedHighwater) -> Result<()> {
        let mut guard = self.value.lock().map_err(|_| CustodyError::Locked)?;
        let current = guard.as_ref().ok_or(CustodyError::Unprovisioned)?;
        if current != expected {
            return Err(CustodyError::ConcurrentOrStaleWrite);
        }
        validate_store_step(current, next)?;
        *guard = Some(next.clone());
        Ok(())
    }
}

#[cfg(test)]
mod internal_tests {
    use super::*;

    #[test]
    fn missing_external_store_is_not_treated_as_genesis() {
        let dir = tempfile::tempdir().unwrap();
        let store = FileAnchorStore::new(dir.path().join("retained/highwater.json"));
        assert!(matches!(store.load(), Err(CustodyError::Unprovisioned)));
    }

    #[test]
    fn file_anchor_is_exclusive_and_persists_across_instances() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("external/highwater.json");
        let receipt_key = SigningKey::from_bytes(&[11u8; 32]);
        let witness_key = SigningKey::from_bytes(&[29u8; 32]);
        let receipt = SignedReceipt::issue("s-1", "session-a", 0, None, "a".repeat(64), &receipt_key);
        let anchor = SignedHighwater::issue("s-1", "session-a", 0, receipt.digest().unwrap(), None,
            "witness-1", &witness_key);
        let store = FileAnchorStore::new(&path);
        provision_genesis(&store, &receipt, &anchor, &receipt_key.verifying_key(),
            &witness_key.verifying_key()).unwrap();
        assert!(matches!(store.provision(&anchor), Err(CustodyError::ConcurrentOrStaleWrite)));
        let reopened = FileAnchorStore::new(&path);
        assert_eq!(reopened.load().unwrap(), anchor);
        fs::remove_file(&path).unwrap();
        assert!(matches!(reopened.load(), Err(CustodyError::Unprovisioned)));
    }
}

/// CVD-041 dual-witness independent custody extension.
pub mod dual_witness;

pub mod enrollment;

pub mod current_admission;

pub mod retained_commitment;

pub mod commitment_consumption;

pub mod authorization_journal;

pub mod observed_transaction;
