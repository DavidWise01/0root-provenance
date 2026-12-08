//! CVD 041 dual-witness retained highwater.
//!
//! The roster and its expected SHA-256 pin must be supplied by a trust channel
//! independent of the source ledger. Its two administrator-domain labels are
//! governance assertions recorded in that pinned roster, not facts established
//! by the cryptographic primitive itself.

use crate::{
    public_key_id, CustodyError, Result as BaseResult, SignedHighwater, SignedReceipt,
};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest as ShaDigest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use thiserror::Error;

const ROSTER_SCHEMA: &str = "CVD-041-INDEPENDENT-WITNESS-ROSTER-v1";
const ATTESTATION_SCHEMA: &str = "CVD-041-WITNESS-ATTESTATION-v1";
const RECORD_SCHEMA: &str = "CVD-041-RETAINED-DUAL-HIGHWATER-v1";

#[derive(Debug, Error)]
pub enum DualWitnessError {
    #[error("witness roster schema or structure is invalid")]
    InvalidRoster,
    #[error("independently supplied witness roster pin mismatch")]
    RosterPinMismatch,
    #[error("roster must contain exactly two distinct witness identities, keys and administrator domains")]
    WitnessesNotIndependent,
    #[error("dual highwater must contain exactly one attestation from each enrolled witness")]
    MissingOrDuplicateAttestation,
    #[error("witness attestation signature is invalid")]
    InvalidAttestation,
    #[error("retained highwater signer is not an enrolled witness")]
    UnknownHighwaterSigner,
    #[error("dual witness record does not bind the expected highwater")]
    RecordBindingMismatch,
    #[error("source signer must be distinct from both custody witnesses")]
    SourceKeyNotIndependent,
    #[error("dual witness checkpoint is not an exact successor")]
    InvalidSuccessor,
    #[error("independent dual-witness store is not provisioned")]
    Unprovisioned,
    #[error("independent dual-witness compare-and-advance conflict")]
    StaleOrConcurrent,
    #[error("independent dual-witness store is locked; fail closed")]
    Locked,
    #[error(transparent)]
    Custody(#[from] CustodyError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}

pub type Result<T> = std::result::Result<T, DualWitnessError>;

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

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

fn parse_key(hex_key: &str) -> Result<VerifyingKey> {
    let bytes = hex::decode(hex_key).map_err(|_| DualWitnessError::InvalidRoster)?;
    let key_bytes: [u8; 32] = bytes.try_into().map_err(|_| DualWitnessError::InvalidRoster)?;
    VerifyingKey::from_bytes(&key_bytes).map_err(|_| DualWitnessError::InvalidRoster)
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct WitnessMember {
    pub witness_id: String,
    pub administrator_domain: String,
    pub verifying_key_hex: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct WitnessRoster {
    pub schema: String,
    pub succession_id: String,
    /// Exactly two members; order is part of the pinned canonical JSON bytes.
    pub members: Vec<WitnessMember>,
}

impl WitnessRoster {
    pub fn digest(&self) -> Result<String> {
        Ok(sha256_hex(&serde_json::to_vec(self)?))
    }

    pub fn validate_pinned(&self, expected_sha256: &str, succession_id: &str) -> Result<()> {
        if self.schema != ROSTER_SCHEMA
            || self.succession_id != succession_id
            || self.members.len() != 2
        {
            return Err(DualWitnessError::InvalidRoster);
        }
        if self.digest()? != expected_sha256 {
            return Err(DualWitnessError::RosterPinMismatch);
        }
        let a = &self.members[0];
        let b = &self.members[1];
        if a.witness_id.is_empty()
            || b.witness_id.is_empty()
            || a.administrator_domain.is_empty()
            || b.administrator_domain.is_empty()
            || a.witness_id == b.witness_id
            || a.administrator_domain == b.administrator_domain
            || a.verifying_key_hex == b.verifying_key_hex
        {
            return Err(DualWitnessError::WitnessesNotIndependent);
        }
        let key_a = parse_key(&a.verifying_key_hex)?;
        let key_b = parse_key(&b.verifying_key_hex)?;
        if public_key_id(&key_a) == public_key_id(&key_b) {
            return Err(DualWitnessError::WitnessesNotIndependent);
        }
        Ok(())
    }

    fn member(&self, witness_id: &str) -> Option<&WitnessMember> {
        self.members.iter().find(|member| member.witness_id == witness_id)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct WitnessAttestation {
    pub schema: String,
    pub witness_id: String,
    pub succession_id: String,
    pub session_id: String,
    pub sequence: u64,
    pub highwater_sha256: String,
    pub signer_key_id: String,
    pub signature_hex: String,
}

impl WitnessAttestation {
    fn signing_bytes(&self) -> Vec<u8> {
        let mut out = b"CVD041-WITNESS-ATTESTATION\0".to_vec();
        push_text(&mut out, &self.schema);
        push_text(&mut out, &self.witness_id);
        push_text(&mut out, &self.succession_id);
        push_text(&mut out, &self.session_id);
        push_u64(&mut out, self.sequence);
        push_text(&mut out, &self.highwater_sha256);
        push_text(&mut out, &self.signer_key_id);
        out
    }

    pub fn issue(
        highwater: &SignedHighwater,
        witness_id: impl Into<String>,
        witness_key: &SigningKey,
    ) -> BaseResult<Self> {
        let verifying = witness_key.verifying_key();
        let mut attestation = Self {
            schema: ATTESTATION_SCHEMA.to_owned(),
            witness_id: witness_id.into(),
            succession_id: highwater.succession_id.clone(),
            session_id: highwater.session_id.clone(),
            sequence: highwater.sequence,
            highwater_sha256: highwater.digest()?,
            signer_key_id: public_key_id(&verifying),
            signature_hex: String::new(),
        };
        attestation.signature_hex =
            hex::encode(witness_key.sign(&attestation.signing_bytes()).to_bytes());
        Ok(attestation)
    }

    fn verify_for(&self, member: &WitnessMember, highwater: &SignedHighwater) -> Result<()> {
        if self.schema != ATTESTATION_SCHEMA
            || self.witness_id != member.witness_id
            || self.succession_id != highwater.succession_id
            || self.session_id != highwater.session_id
            || self.sequence != highwater.sequence
            || self.highwater_sha256 != highwater.digest()?
        {
            return Err(DualWitnessError::RecordBindingMismatch);
        }
        let key = parse_key(&member.verifying_key_hex)?;
        if self.signer_key_id != public_key_id(&key) {
            return Err(DualWitnessError::InvalidAttestation);
        }
        let sig_bytes = hex::decode(&self.signature_hex)
            .map_err(|_| DualWitnessError::InvalidAttestation)?;
        let signature =
            Signature::from_slice(&sig_bytes).map_err(|_| DualWitnessError::InvalidAttestation)?;
        key.verify(&self.signing_bytes(), &signature)
            .map_err(|_| DualWitnessError::InvalidAttestation)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RetainedDualHighwater {
    pub schema: String,
    pub highwater: SignedHighwater,
    pub attestations: Vec<WitnessAttestation>,
}

impl RetainedDualHighwater {
    pub fn new(
        highwater: SignedHighwater,
        attestations: Vec<WitnessAttestation>,
    ) -> Self {
        Self { schema: RECORD_SCHEMA.to_owned(), highwater, attestations }
    }

    pub fn verify(&self, roster: &WitnessRoster, expected_roster_sha256: &str) -> Result<()> {
        if self.schema != RECORD_SCHEMA {
            return Err(DualWitnessError::RecordBindingMismatch);
        }
        roster.validate_pinned(expected_roster_sha256, &self.highwater.succession_id)?;
        let signing_member = roster
            .member(&self.highwater.witness_id)
            .ok_or(DualWitnessError::UnknownHighwaterSigner)?;
        let checkpoint_key = parse_key(&signing_member.verifying_key_hex)?;
        self.highwater.verify(&checkpoint_key)?;
        if self.attestations.len() != 2 {
            return Err(DualWitnessError::MissingOrDuplicateAttestation);
        }
        let mut seen = std::collections::BTreeSet::new();
        for attestation in &self.attestations {
            if !seen.insert(attestation.witness_id.clone()) {
                return Err(DualWitnessError::MissingOrDuplicateAttestation);
            }
            let member = roster
                .member(&attestation.witness_id)
                .ok_or(DualWitnessError::InvalidAttestation)?;
            attestation.verify_for(member, &self.highwater)?;
        }
        if seen.len() != 2
            || !seen.contains(&roster.members[0].witness_id)
            || !seen.contains(&roster.members[1].witness_id)
        {
            return Err(DualWitnessError::MissingOrDuplicateAttestation);
        }
        Ok(())
    }
}

/// The separately pinned roster is supplied on each read. A source repo cannot
/// bootstrap or rewrite its own trust roster and have it accepted as external.
pub trait DualWitnessStore {
    fn provision(&self, genesis: &RetainedDualHighwater) -> Result<()>;
    fn load(&self) -> Result<RetainedDualHighwater>;
    fn compare_and_advance(
        &self,
        expected: &RetainedDualHighwater,
        next: &RetainedDualHighwater,
    ) -> Result<()>;
}

pub struct FileDualWitnessStore {
    path: PathBuf,
}

impl FileDualWitnessStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    fn read(&self) -> Result<RetainedDualHighwater> {
        if !self.path.exists() {
            return Err(DualWitnessError::Unprovisioned);
        }
        Ok(serde_json::from_slice(&fs::read(&self.path)?)?)
    }

    fn lock(&self) -> Result<DualLock> {
        let parent = self.path.parent().filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        fs::create_dir_all(parent)?;
        let lock_path = self.path.with_extension("lock");
        match OpenOptions::new().write(true).create_new(true).open(&lock_path) {
            Ok(file) => Ok(DualLock { path: lock_path, file: Some(file) }),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                Err(DualWitnessError::Locked)
            }
            Err(error) => Err(DualWitnessError::Io(error)),
        }
    }

    fn atomic_write(&self, record: &RetainedDualHighwater) -> Result<()> {
        let parent = self.path.parent().filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        fs::create_dir_all(parent)?;
        let temporary = self.path.with_extension(format!("tmp-{}", std::process::id()));
        let bytes = serde_json::to_vec(record)?;
        let mut file = OpenOptions::new().write(true).create_new(true).open(&temporary)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temporary, &self.path)?;
        File::open(parent)?.sync_all()?;
        Ok(())
    }
}

struct DualLock {
    path: PathBuf,
    file: Option<File>,
}

impl Drop for DualLock {
    fn drop(&mut self) {
        self.file.take();
        let _ = fs::remove_file(&self.path);
    }
}

impl DualWitnessStore for FileDualWitnessStore {
    fn provision(&self, genesis: &RetainedDualHighwater) -> Result<()> {
        let _lock = self.lock()?;
        if self.path.exists()
            || genesis.highwater.sequence != 0
            || genesis.highwater.previous_highwater_sha256.is_some()
        {
            return Err(DualWitnessError::StaleOrConcurrent);
        }
        self.atomic_write(genesis)
    }

    fn load(&self) -> Result<RetainedDualHighwater> {
        self.read()
    }

    fn compare_and_advance(
        &self,
        expected: &RetainedDualHighwater,
        next: &RetainedDualHighwater,
    ) -> Result<()> {
        let _lock = self.lock()?;
        let current = self.read()?;
        let previous_digest = current.highwater.digest()?;
        if &current != expected
            || next.highwater.succession_id != current.highwater.succession_id
            || next.highwater.sequence != current.highwater.sequence.checked_add(1)
                .ok_or(DualWitnessError::InvalidSuccessor)?
            || next.highwater.session_id == current.highwater.session_id
            || next.highwater.previous_highwater_sha256.as_deref() != Some(previous_digest.as_str())
        {
            return Err(DualWitnessError::StaleOrConcurrent);
        }
        self.atomic_write(next)
    }
}

fn validate_source_separation(
    source_key: &VerifyingKey,
    roster: &WitnessRoster,
) -> Result<()> {
    let source_id = public_key_id(source_key);
    for member in &roster.members {
        let witness_key = parse_key(&member.verifying_key_hex)?;
        if public_key_id(&witness_key) == source_id {
            return Err(DualWitnessError::SourceKeyNotIndependent);
        }
    }
    Ok(())
}

pub fn provision_dual<S: DualWitnessStore>(
    store: &S,
    receipt: &SignedReceipt,
    genesis: &RetainedDualHighwater,
    source_key: &VerifyingKey,
    roster: &WitnessRoster,
    expected_roster_sha256: &str,
) -> Result<()> {
    receipt.verify(source_key)?;
    genesis.verify(roster, expected_roster_sha256)?;
    validate_source_separation(source_key, roster)?;
    if receipt.sequence != 0
        || receipt.previous_receipt_sha256.is_some()
        || receipt.succession_id != genesis.highwater.succession_id
        || receipt.session_id != genesis.highwater.session_id
        || receipt.digest()? != genesis.highwater.receipt_sha256
        || genesis.highwater.sequence != 0
        || genesis.highwater.previous_highwater_sha256.is_some()
    {
        return Err(DualWitnessError::RecordBindingMismatch);
    }
    store.provision(genesis)
}

/// Strict CVD-041 successor admission. Both witness attestations are verified
/// against a separately pinned two-member roster before external CAS succeeds.
pub fn advance_dual<S: DualWitnessStore>(
    store: &S,
    receipt: &SignedReceipt,
    proposed: &RetainedDualHighwater,
    source_key: &VerifyingKey,
    roster: &WitnessRoster,
    expected_roster_sha256: &str,
) -> Result<()> {
    receipt.verify(source_key)?;
    let current = store.load()?;
    current.verify(roster, expected_roster_sha256)?;
    proposed.verify(roster, expected_roster_sha256)?;
    validate_source_separation(source_key, roster)?;
    let old = &current.highwater;
    let next = &proposed.highwater;
    let expected_sequence = old.sequence.checked_add(1).ok_or(DualWitnessError::InvalidSuccessor)?;
    if receipt.succession_id != old.succession_id
        || next.succession_id != old.succession_id
        || receipt.session_id == old.session_id
        || next.session_id != receipt.session_id
        || receipt.sequence != expected_sequence
        || next.sequence != expected_sequence
        || receipt.previous_receipt_sha256.as_deref() != Some(old.receipt_sha256.as_str())
        || next.previous_highwater_sha256.as_deref() != Some(old.digest()?.as_str())
        || next.receipt_sha256 != receipt.digest()?
    {
        return Err(DualWitnessError::InvalidSuccessor);
    }
    store.compare_and_advance(&current, proposed)
}
