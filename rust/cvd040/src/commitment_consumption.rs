//! Local reference implementation of the external authority transaction.
//! Independent administration and protection against authority rollback are deployment requirements.
use crate::{current_admission::State, retained_commitment::{Commitment, verify_retained, verify_successor}};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Serialize, Deserialize};
use std::{fs, io::Write, path::{Path, PathBuf}};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Record {
    pub state: State,
    pub commitment: Commitment,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error { Storage, Missing, Locked, Stale, Invalid, Authorization }

pub struct Authorization {
    pub signature: Vec<u8>,
}
fn message(prior: &str, next: &Record) -> Result<Vec<u8>, Error> {
    let mut b = b"CVD045-CONSUME\0".to_vec();
    b.extend(serde_json::to_vec(&(prior, next.commitment.digest().map_err(|_| Error::Invalid)?)).map_err(|_| Error::Invalid)?);
    Ok(b)
}
impl Authorization {
    pub fn issue(prior: &str, next: &Record, key: &SigningKey) -> Result<Self, Error> {
        Ok(Self { signature: key.sign(&message(prior, next)?).to_bytes().to_vec() })
    }
}

pub struct Authority {
    path: PathBuf,
    commitment_key: VerifyingKey,
    authorization_key: VerifyingKey,
}
struct Guard(PathBuf);
impl Drop for Guard {
    fn drop(&mut self) { let _ = fs::remove_file(&self.0); }
}
impl Authority {
    pub fn new(path: impl Into<PathBuf>, commitment_key: VerifyingKey, authorization_key: VerifyingKey) -> Result<Self, Error> {
        if commitment_key == authorization_key || commitment_key.is_weak() || authorization_key.is_weak() { return Err(Error::Invalid); }
        Ok(Self { path: path.into(), commitment_key, authorization_key })
    }
    fn parent(&self) -> &Path {
        self.path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."))
    }
    fn lock(&self) -> Result<Guard, Error> {
        fs::create_dir_all(self.parent()).map_err(|_| Error::Storage)?;
        let p = self.path.with_extension("lock");
        fs::OpenOptions::new().write(true).create_new(true).open(&p).map_err(|_| Error::Locked)?;
        Ok(Guard(p))
    }
    fn validate(&self, record: &Record) -> Result<(), Error> {
        let digest = record.commitment.digest().map_err(|_| Error::Invalid)?;
        verify_retained(&record.state, &record.commitment, &digest, &self.commitment_key).map_err(|_| Error::Invalid)
    }
    fn write(&self, record: &Record) -> Result<(), Error> {
        let p = self.path.with_extension("pending");
        let mut f = fs::OpenOptions::new().write(true).create_new(true).open(&p).map_err(|_| Error::Storage)?;
        f.write_all(&serde_json::to_vec(record).map_err(|_| Error::Invalid)?).map_err(|_| Error::Storage)?;
        f.sync_all().map_err(|_| Error::Storage)?;
        drop(f);
        fs::rename(p, &self.path).map_err(|_| Error::Storage)?;
        fs::File::open(self.parent()).and_then(|f| f.sync_all()).map_err(|_| Error::Storage)
    }
    pub fn load(&self) -> Result<Record, Error> {
        let record = serde_json::from_slice(&fs::read(&self.path).map_err(|e| if e.kind() == std::io::ErrorKind::NotFound { Error::Missing } else { Error::Storage })?).map_err(|_| Error::Invalid)?;
        self.validate(&record)?;
        Ok(record)
    }
    pub fn provision(&self, record: &Record, trusted_genesis: &str) -> Result<(), Error> {
        let _lock = self.lock()?;
        if self.path.exists() { return Err(Error::Stale); }
        self.validate(record)?;
        if record.commitment.revision != 0 || record.commitment.previous.is_some() || record.commitment.digest().map_err(|_| Error::Invalid)? != trusted_genesis { return Err(Error::Invalid); }
        self.write(record)
    }
    /// Caller must validate CVD-043 transition semantics before authorizing.
    /// Consumption is implicit in the exact predecessor CAS, not a separate journal.
    pub fn consume(&self, expected: &str, next: &Record, authorization: &Authorization) -> Result<(), Error> {
        let _lock = self.lock()?;
        let old = self.load()?;
        if old.commitment.digest().map_err(|_| Error::Invalid)? != expected { return Err(Error::Stale); }
        self.validate(next)?;
        verify_successor(&old.commitment, &next.commitment, expected, &self.commitment_key).map_err(|_| Error::Invalid)?;
        let signature = Signature::from_slice(&authorization.signature).map_err(|_| Error::Authorization)?;
        self.authorization_key.verify_strict(&message(expected, next)?, &signature).map_err(|_| Error::Authorization)?;
        self.write(next)
    }
    /// Readback of an already committed transaction after a lost response.
    /// Does not mutate the authority or authorize a new successor.
    pub fn recover(&self, staged: &Record) -> Result<Record, Error> {
        self.validate(staged)?;
        let retained = self.load()?;
        if &retained != staged { return Err(Error::Stale); }
        Ok(retained)
    }
}
