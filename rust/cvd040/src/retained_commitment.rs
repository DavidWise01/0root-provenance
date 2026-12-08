//! Verification adapter: the expected commitment digest must come from a
//! separately retained authority. This module does not advance that authority.
use crate::current_admission::State;
use ed25519_dalek::{Signature, SigningKey, Signer, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Commitment {
    pub succession: String,
    pub revision: u64,
    pub epoch: u64,
    pub receipt: u64,
    pub state_digest: String,
    pub previous: Option<String>,
    pub signature: Vec<u8>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error { Invalid, Signature, Pin, State, Ancestry }

fn hash(bytes: &[u8]) -> String { hex::encode(Sha256::digest(bytes)) }
fn state_hash(state: &State) -> Result<String, Error> {
    Ok(hash(&serde_json::to_vec(state).map_err(|_| Error::Invalid)?))
}

impl Commitment {
    fn message(&self) -> Result<Vec<u8>, Error> {
        let mut out = b"CVD044-STATE-COMMITMENT\0".to_vec();
        out.extend(serde_json::to_vec(&(&self.succession, self.revision, self.epoch, self.receipt, &self.state_digest, &self.previous)).map_err(|_| Error::Invalid)?);
        Ok(out)
    }
    pub fn digest(&self) -> Result<String, Error> {
        Ok(hash(&serde_json::to_vec(self).map_err(|_| Error::Invalid)?))
    }
    pub fn issue(state: &State, revision: u64, previous: Option<String>, key: &SigningKey) -> Result<Self, Error> {
        let epoch = state.history.last().ok_or(Error::Invalid)?;
        let mut value = Self { succession: epoch.succession.clone(), revision, epoch: epoch.number,
            receipt: state.sequence, state_digest: state_hash(state)?, previous, signature: vec![] };
        value.signature = key.sign(&value.message()?).to_bytes().to_vec();
        Ok(value)
    }
    pub fn verify_signature(&self, key: &VerifyingKey) -> Result<(), Error> {
        let sig = Signature::from_slice(&self.signature).map_err(|_| Error::Signature)?;
        key.verify_strict(&self.message()?, &sig).map_err(|_| Error::Signature)
    }
}

/// The pin is trusted external configuration, not a digest derived from the
/// candidate snapshot. A valid old signature alone cannot authorize rollback.
pub fn verify_retained(state: &State, commitment: &Commitment, expected_pin: &str, key: &VerifyingKey) -> Result<(), Error> {
    commitment.verify_signature(key)?;
    if commitment.digest()? != expected_pin { return Err(Error::Pin); }
    let epoch = state.history.last().ok_or(Error::Invalid)?;
    if commitment.succession != epoch.succession || commitment.epoch != epoch.number
        || commitment.receipt != state.sequence || commitment.state_digest != state_hash(state)? {
        return Err(Error::State);
    }
    Ok(())
}

/// Structural succession check, not a replacement for CVD-043 authorization.
/// The caller must verify the candidate state transition before signing it.
pub fn verify_successor(old: &Commitment, next: &Commitment, old_pin: &str, key: &VerifyingKey) -> Result<(), Error> {
    old.verify_signature(key)?;
    next.verify_signature(key)?;
    if old.digest()? != old_pin { return Err(Error::Pin); }
    if old.succession != next.succession || old.revision.checked_add(1) != Some(next.revision)
        || next.previous.as_deref() != Some(old.digest()?.as_str())
        || next.epoch < old.epoch || next.receipt < old.receipt {
        return Err(Error::Ancestry);
    }
    Ok(())
}
