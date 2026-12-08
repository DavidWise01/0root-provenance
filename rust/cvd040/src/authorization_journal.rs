//! CVD-046 journal verification. External retention must supply the trusted tip.
//! The journal is a reference evidence layer, not a live transaction coordinator.
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Entry {
    pub succession: String,
    pub ordinal: u64,
    pub previous_entry: Option<String>,
    pub input: String,
    pub output: String,
    pub authorization: String,
    pub signature: Vec<u8>,
}
#[derive(Debug, PartialEq, Eq)]
pub enum Error { Empty, Format, Signature, Ancestry, Replay, Pin, Reconciliation }

fn hash(bytes: &[u8]) -> String { hex::encode(Sha256::digest(bytes)) }
fn valid_hash(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
impl Entry {
    fn message(&self) -> Vec<u8> {
        let mut bytes = b"CVD046-OBSERVATION-JOURNAL\0".to_vec();
        bytes.extend(serde_json::to_vec(&(&self.succession, self.ordinal, &self.previous_entry,
            &self.input, &self.output, &self.authorization)).expect("serializable fields"));
        bytes
    }
    pub fn digest(&self) -> String {
        hash(&serde_json::to_vec(self).expect("serializable entry"))
    }
    pub fn sign(&mut self, key: &SigningKey) {
        self.signature = key.sign(&self.message()).to_bytes().to_vec();
    }
    fn verify(&self, key: &VerifyingKey) -> Result<(), Error> {
        if self.succession.is_empty() || !valid_hash(&self.input) || !valid_hash(&self.output)
            || !valid_hash(&self.authorization) || self.input == self.output {
            return Err(Error::Format);
        }
        let sig = Signature::from_slice(&self.signature).map_err(|_| Error::Signature)?;
        key.verify_strict(&self.message(), &sig).map_err(|_| Error::Signature)
    }
}

/// Verify an entire chain against independently retained genesis and tip pins.
/// Each input must equal the previous output; authorization IDs cannot repeat.
pub fn verify_journal(entries: &[Entry], genesis_pin: &str, tip_pin: &str, key: &VerifyingKey) -> Result<(), Error> {
    let first = entries.first().ok_or(Error::Empty)?;
    if first.ordinal != 0 || first.previous_entry.is_some() || first.digest() != genesis_pin {
        return Err(Error::Pin);
    }
    let mut seen = BTreeSet::new();
    for (i, e) in entries.iter().enumerate() {
        e.verify(key)?;
        if !seen.insert(&e.authorization) { return Err(Error::Replay); }
        if i > 0 {
            let old = &entries[i-1];
            if e.succession != old.succession || old.ordinal.checked_add(1) != Some(e.ordinal)
                || e.previous_entry.as_deref() != Some(old.digest().as_str())
                || e.input != old.output { return Err(Error::Ancestry); }
        }
    }
    if entries.last().ok_or(Error::Empty)?.digest() != tip_pin { return Err(Error::Pin); }
    Ok(())
}

/// Read-only exact recovery; an old committed entry is historical evidence,
/// never proof of the current head.
pub fn reconcile(entries: &[Entry], staged: &Entry, genesis_pin: &str, tip_pin: &str, key: &VerifyingKey) -> Result<(), Error> {
    verify_journal(entries, genesis_pin, tip_pin, key)?;
    if entries.last() != Some(staged) { return Err(Error::Reconciliation); }
    Ok(())
}
