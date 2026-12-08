//! Enrollment history validation against an independently retained exact tip.
//! This module does not provision or advance an external retention authority.
use ed25519_dalek::{Signature, SigningKey, Signer, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Epoch {
    pub succession: String,
    pub number: u64,
    pub previous: Option<String>,
    pub keys: [[u8; 32]; 2],
    pub approvals: Vec<Vec<u8>>,
}

impl Epoch {
    pub fn message(&self) -> Vec<u8> {
        let mut bytes = b"CVD042-ENROLLMENT\0".to_vec();
        bytes.extend(serde_json::to_vec(&(&self.succession, self.number, &self.previous, &self.keys)).expect("serializable fields"));
        bytes
    }
    pub fn digest(&self) -> String {
        hex::encode(Sha256::digest(serde_json::to_vec(self).expect("serializable epoch")))
    }
    pub fn approve(&mut self, a: &SigningKey, b: &SigningKey) {
        let message = self.message();
        self.approvals = vec![a.sign(&message).to_bytes().to_vec(), b.sign(&message).to_bytes().to_vec()];
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RetainedTip {
    pub number: u64,
    pub digest: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum EnrollmentError {
    Empty, Genesis, Link, Keys, Approval, Revoked, RetainedTip, HistoricalEpoch,
}

fn verify_approvals(epoch: &Epoch, keys: &[[u8; 32]; 2]) -> Result<(), EnrollmentError> {
    if epoch.approvals.len() != 2 { return Err(EnrollmentError::Approval); }
    for (key, sig) in keys.iter().zip(&epoch.approvals) {
        let key = VerifyingKey::from_bytes(key).map_err(|_| EnrollmentError::Keys)?;
        let sig = Signature::from_slice(sig).map_err(|_| EnrollmentError::Approval)?;
        key.verify_strict(&epoch.message(), &sig).map_err(|_| EnrollmentError::Approval)?;
    }
    Ok(())
}

/// The trusted genesis digest and retained tip must be acquired outside source
/// control. Exact-tip equality rejects even correctly signed stale histories.
pub fn verify_history(history: &[Epoch], genesis_pin: &str, tip: &RetainedTip) -> Result<(), EnrollmentError> {
    let first = history.first().ok_or(EnrollmentError::Empty)?;
    if first.number != 0 || first.previous.is_some() || first.succession.is_empty() || first.digest() != genesis_pin {
        return Err(EnrollmentError::Genesis);
    }
    let mut revoked = BTreeSet::new();
    for (i, epoch) in history.iter().enumerate() {
        if epoch.keys[0] == epoch.keys[1] { return Err(EnrollmentError::Keys); }
        for key in &epoch.keys {
            let parsed = VerifyingKey::from_bytes(key).map_err(|_| EnrollmentError::Keys)?;
            if parsed.is_weak() { return Err(EnrollmentError::Keys); }
            if revoked.contains(key) { return Err(EnrollmentError::Revoked); }
        }
        if i == 0 {
            verify_approvals(epoch, &epoch.keys)?;
        } else {
            let old = &history[i - 1];
            if epoch.succession != old.succession || old.number.checked_add(1) != Some(epoch.number)
                || epoch.previous.as_deref() != Some(old.digest().as_str()) {
                return Err(EnrollmentError::Link);
            }
            verify_approvals(epoch, &old.keys)?;
            for key in old.keys {
                if !epoch.keys.contains(&key) { revoked.insert(key); }
            }
        }
    }
    let last = history.last().ok_or(EnrollmentError::Empty)?;
    if last.number != tip.number || last.digest() != tip.digest { return Err(EnrollmentError::RetainedTip); }
    Ok(())
}

/// Historical verification does not authorize a historical key for new admission.
pub fn historical_keys(history: &[Epoch], genesis_pin: &str, tip: &RetainedTip, number: u64) -> Result<[[u8; 32]; 2], EnrollmentError> {
    verify_history(history, genesis_pin, tip)?;
    history.iter().find(|e| e.number == number).map(|e| e.keys).ok_or(EnrollmentError::HistoricalEpoch)
}
