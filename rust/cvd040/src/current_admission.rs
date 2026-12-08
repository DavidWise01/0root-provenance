//! CVD-043 laboratory adapter. One retained transaction serializes rotation
//! and receipt admission. The storage directory must be independently protected.
use crate::enrollment::{verify_history, Epoch, RetainedTip};
use crate::SignedReceipt;
use ed25519_dalek::{Signature, SigningKey, Signer, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::{fs, io::Write, path::{Path, PathBuf}};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct State {
    pub history: Vec<Epoch>,
    pub sequence: u64,
    pub receipt_digest: String,
    pub session: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error { Storage, Locked, Missing, Invalid, Stale, Signature }

fn tip(history: &[Epoch]) -> Result<RetainedTip, Error> {
    let e = history.last().ok_or(Error::Invalid)?;
    Ok(RetainedTip { number: e.number, digest: e.digest() })
}

#[derive(Clone, Debug)]
pub struct Approval {
    pub epoch_digest: String,
    pub signatures: [Vec<u8>; 2],
}

fn message(epoch_digest: &str, receipt: &SignedReceipt) -> Result<Vec<u8>, Error> {
    let mut bytes = b"CVD043-CURRENT-ADMISSION\0".to_vec();
    bytes.extend(serde_json::to_vec(&(epoch_digest, receipt.digest().map_err(|_| Error::Invalid)?)).map_err(|_| Error::Invalid)?);
    Ok(bytes)
}

impl Approval {
    pub fn issue(epoch: &Epoch, receipt: &SignedReceipt, a: &SigningKey, b: &SigningKey) -> Result<Self, Error> {
        let epoch_digest = epoch.digest();
        let bytes = message(&epoch_digest, receipt)?;
        Ok(Self { epoch_digest, signatures: [a.sign(&bytes).to_bytes().to_vec(), b.sign(&bytes).to_bytes().to_vec()] })
    }
}

pub struct Authority {
    path: PathBuf,
    genesis_pin: String,
    source: VerifyingKey,
}
struct Lock(PathBuf);
impl Drop for Lock {
    fn drop(&mut self) { let _ = fs::remove_file(&self.0); }
}

impl Authority {
    pub fn new(path: impl Into<PathBuf>, genesis_pin: String, source: VerifyingKey) -> Self {
        Self { path: path.into(), genesis_pin, source }
    }
    fn parent(&self) -> &Path {
        self.path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."))
    }
    fn lock(&self) -> Result<Lock, Error> {
        fs::create_dir_all(self.parent()).map_err(|_| Error::Storage)?;
        let path = self.path.with_extension("lock");
        fs::OpenOptions::new().create_new(true).write(true).open(&path).map_err(|_| Error::Locked)?;
        Ok(Lock(path))
    }
    fn write(&self, state: &State) -> Result<(), Error> {
        let tmp = self.path.with_extension("pending");
        let mut f = fs::OpenOptions::new().create_new(true).write(true).open(&tmp).map_err(|_| Error::Storage)?;
        f.write_all(&serde_json::to_vec(state).map_err(|_| Error::Invalid)?).map_err(|_| Error::Storage)?;
        f.sync_all().map_err(|_| Error::Storage)?;
        drop(f);
        fs::rename(tmp, &self.path).map_err(|_| Error::Storage)?;
        fs::File::open(self.parent()).and_then(|f| f.sync_all()).map_err(|_| Error::Storage)
    }
    fn validate(&self, history: &[Epoch]) -> Result<(), Error> {
        verify_history(history, &self.genesis_pin, &tip(history)?).map_err(|_| Error::Invalid)?;
        if history.iter().any(|e| e.keys.contains(&self.source.to_bytes())) { return Err(Error::Invalid); }
        Ok(())
    }
    pub fn load(&self) -> Result<State, Error> {
        let state: State = serde_json::from_slice(&fs::read(&self.path).map_err(|_| Error::Missing)?).map_err(|_| Error::Invalid)?;
        self.validate(&state.history)?;
        Ok(state)
    }
    pub fn provision(&self, epoch: Epoch, receipt: &SignedReceipt, approval: &Approval) -> Result<(), Error> {
        let _guard = self.lock()?;
        if self.path.exists() { return Err(Error::Stale); }
        self.validate(std::slice::from_ref(&epoch))?;
        if receipt.sequence != 0 || receipt.previous_receipt_sha256.is_some() { return Err(Error::Invalid); }
        self.verify(&epoch, receipt, approval)?;
        self.write(&State { history: vec![epoch], sequence: 0, receipt_digest: receipt.digest().map_err(|_| Error::Invalid)?, session: receipt.session_id.clone() })
    }
    pub fn rotate(&self, expected_tip: &str, epoch: Epoch) -> Result<(), Error> {
        let _guard = self.lock()?;
        let mut state = self.load()?;
        if tip(&state.history)?.digest != expected_tip { return Err(Error::Stale); }
        state.history.push(epoch);
        self.validate(&state.history)?;
        self.write(&state)
    }
    fn verify(&self, epoch: &Epoch, receipt: &SignedReceipt, approval: &Approval) -> Result<(), Error> {
        receipt.verify(&self.source).map_err(|_| Error::Signature)?;
        if receipt.succession_id != epoch.succession || approval.epoch_digest != epoch.digest() { return Err(Error::Stale); }
        let bytes = message(&approval.epoch_digest, receipt)?;
        for (key, signature) in epoch.keys.iter().zip(&approval.signatures) {
            let key = VerifyingKey::from_bytes(key).map_err(|_| Error::Signature)?;
            let signature = Signature::from_slice(signature).map_err(|_| Error::Signature)?;
            key.verify_strict(&bytes, &signature).map_err(|_| Error::Signature)?;
        }
        Ok(())
    }
    pub fn admit(&self, receipt: &SignedReceipt, approval: &Approval) -> Result<(), Error> {
        let _guard = self.lock()?;
        let mut state = self.load()?;
        self.verify(state.history.last().ok_or(Error::Invalid)?, receipt, approval)?;
        if state.sequence.checked_add(1) != Some(receipt.sequence)
            || receipt.previous_receipt_sha256.as_deref() != Some(state.receipt_digest.as_str())
            || receipt.session_id == state.session { return Err(Error::Stale); }
        state.sequence = receipt.sequence;
        state.receipt_digest = receipt.digest().map_err(|_| Error::Invalid)?;
        state.session = receipt.session_id.clone();
        self.write(&state)
    }
}
