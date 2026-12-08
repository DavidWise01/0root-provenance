//! CVD-047 reference coordinator. The coordinator and the underlying CVD-045
//! authority must be exclusively administered through this interface.
//! Cross-file atomicity is not claimed: a durable intent precedes consumption.
use crate::{
    authorization_journal::{Entry, verify_journal},
    commitment_consumption::{Authority, Authorization, Record},
};
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::{Serialize, Deserialize};
use sha2::{Digest, Sha256};
use std::{fs, io::Write, path::{Path, PathBuf}};

#[derive(Debug, PartialEq, Eq)]
pub enum Error { Storage, Locked, Invalid, Conflict, Authority, Pending }

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct Intent {
    entry: Entry,
    next: Record,
    authorization: Vec<u8>,
}

pub struct Observer {
    dir: PathBuf,
    key: SigningKey,
    genesis_pin: String,
}

struct Lock(PathBuf);
impl Drop for Lock {
    fn drop(&mut self) { let _ = fs::remove_file(&self.0); }
}

fn hash(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}
fn digest(record: &Record) -> Result<String, Error> {
    record.commitment.digest().map_err(|_| Error::Invalid)
}

impl Observer {
    pub fn new(dir: impl Into<PathBuf>, key: SigningKey, genesis_pin: String) -> Self {
        Self { dir: dir.into(), key, genesis_pin }
    }
    fn lock(&self) -> Result<Lock, Error> {
        fs::create_dir_all(&self.dir).map_err(|_| Error::Storage)?;
        let path = self.dir.join("observer.lock");
        fs::OpenOptions::new().create_new(true).write(true).open(&path).map_err(|_| Error::Locked)?;
        Ok(Lock(path))
    }
    fn sync_dir(&self) -> Result<(), Error> {
        fs::File::open(&self.dir).and_then(|f| f.sync_all()).map_err(|_| Error::Storage)
    }
    fn atomic_write<T: Serialize>(&self, path: &Path, value: &T) -> Result<(), Error> {
        let tmp = path.with_extension("pending");
        let mut f = fs::OpenOptions::new().create_new(true).write(true).open(&tmp).map_err(|_| Error::Storage)?;
        f.write_all(&serde_json::to_vec(value).map_err(|_| Error::Invalid)?).map_err(|_| Error::Storage)?;
        f.sync_all().map_err(|_| Error::Storage)?;
        drop(f);
        fs::rename(tmp,path).map_err(|_| Error::Storage)?;
        self.sync_dir()
    }
    fn read_journal(&self) -> Result<Vec<Entry>, Error> {
        match fs::read(self.dir.join("journal.json")) {
            Ok(b) => serde_json::from_slice(&b).map_err(|_| Error::Invalid),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(vec![]),
            Err(_) => Err(Error::Storage),
        }
    }
    fn verify_prefix(&self, entries: &[Entry], current: &str) -> Result<(), Error> {
        if let Some(last) = entries.last() {
            let first = entries.first().ok_or(Error::Invalid)?;
            verify_journal(entries,&first.digest(),&last.digest(),&self.key.verifying_key()).map_err(|_| Error::Invalid)?;
            if first.input != self.genesis_pin || last.output != current { return Err(Error::Conflict); }
        } else if current != self.genesis_pin {
            return Err(Error::Conflict);
        }
        Ok(())
    }
    pub fn observe(&self, authority: &Authority, next: &Record, authorization: &Authorization) -> Result<Entry, Error> {
        let _guard = self.lock()?;
        let path = self.dir.join("intent.json");
        if path.exists() { return Err(Error::Pending); }
        let old = authority.load().map_err(|_| Error::Authority)?;
        let input = digest(&old)?;
        let output = digest(next)?;
        let journal = self.read_journal()?;
        self.verify_prefix(&journal,&input)?;
        let ordinal = match journal.last() {
            Some(e) => e.ordinal.checked_add(1).ok_or(Error::Invalid)?,
            None => 0,
        };
        let mut entry = Entry {
            succession: next.commitment.succession.clone(), ordinal,
            previous_entry: journal.last().map(Entry::digest), input, output,
            authorization: hash(&authorization.signature), signature: vec![],
        };
        entry.sign(&self.key);
        let intent = Intent { entry, next: next.clone(), authorization: authorization.signature.clone() };
        self.atomic_write(&path,&intent)?;
        authority.consume(&intent.entry.input,next,authorization).map_err(|_| Error::Authority)?;
        self.finish(authority,&intent)
    }
    fn finish(&self, authority: &Authority, intent: &Intent) -> Result<Entry, Error> {
        let observed = authority.recover(&intent.next).map_err(|_| Error::Conflict)?;
        if digest(&observed)? != intent.entry.output
            || hash(&intent.authorization) != intent.entry.authorization {
            return Err(Error::Conflict);
        }
        let mut journal = self.read_journal()?;
        if journal.last() != Some(&intent.entry) {
            self.verify_prefix(&journal,&intent.entry.input)?;
            journal.push(intent.entry.clone());
        }
        self.verify_prefix(&journal,&intent.entry.output)?;
        self.atomic_write(&self.dir.join("journal.json"),&journal)?;
        fs::remove_file(self.dir.join("intent.json")).map_err(|_| Error::Storage)?;
        self.sync_dir()?;
        Ok(intent.entry.clone())
    }
    /// Recover only an already consumed transaction. A pre-consumption intent
    /// remains HOLD for operator review; this method never reexecutes consume.
    pub fn recover(&self, authority: &Authority) -> Result<Entry, Error> {
        let _guard = self.lock()?;
        let intent: Intent = serde_json::from_slice(&fs::read(self.dir.join("intent.json")).map_err(|_| Error::Pending)?).map_err(|_| Error::Invalid)?;
        self.finish(authority,&intent)
    }
    pub fn journal(&self, authority: &Authority) -> Result<Vec<Entry>, Error> {
        let journal = self.read_journal()?;
        self.verify_prefix(&journal,&digest(&authority.load().map_err(|_| Error::Authority)?)?)?;
        Ok(journal)
    }
    pub fn witness_key(&self) -> VerifyingKey { self.key.verifying_key() }
}
