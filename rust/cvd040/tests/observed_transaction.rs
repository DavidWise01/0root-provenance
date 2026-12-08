use cvd040_custody::{commitment_consumption::{Authority, Authorization, Record}, current_admission::State, enrollment::Epoch, retained_commitment::Commitment, observed_transaction::{Observer, Error}};
use ed25519_dalek::SigningKey;

fn fixture() -> (Record, Record, SigningKey, SigningKey, SigningKey) {
    let a = SigningKey::from_bytes(&[1;32]);
    let b = SigningKey::from_bytes(&[2;32]);
    let w = SigningKey::from_bytes(&[3;32]);
    let auth = SigningKey::from_bytes(&[4;32]);
    let observer = SigningKey::from_bytes(&[5;32]);
    let mut e = Epoch { succession: "047".into(), number: 0, previous: None, keys: [a.verifying_key().to_bytes(), b.verifying_key().to_bytes()], approvals: vec![] };
    e.approve(&a,&b);
    let state = State { history: vec![e], sequence: 0, receipt_digest: "0".repeat(64), session: "zero".into() };
    let commitment = Commitment::issue(&state,0,None,&w).unwrap();
    let old = Record { state, commitment };
    let mut state = old.state.clone();
    state.sequence = 1;
    state.session = "one".into();
    state.receipt_digest = "1".repeat(64);
    let commitment = Commitment::issue(&state,1,Some(old.commitment.digest().unwrap()),&w).unwrap();
    (old,Record { state, commitment },w,auth,observer)
}

#[test]
fn actual_consumption_readback_survives_reopen() {
    let (old,next,w,a,o) = fixture();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("authority.json");
    let obs = dir.path().join("observer");
    let pin = old.commitment.digest().unwrap();
    let authority = Authority::new(&path,w.verifying_key(),a.verifying_key()).unwrap();
    authority.provision(&old,&pin).unwrap();
    let observer = Observer::new(&obs,o.clone(),pin.clone());
    let auth = Authorization::issue(&pin,&next,&a).unwrap();
    let entry = observer.observe(&authority,&next,&auth).unwrap();
    assert_eq!(entry.input,pin);
    assert_eq!(entry.output,next.commitment.digest().unwrap());
    let reopened = Authority::new(&path,w.verifying_key(),a.verifying_key()).unwrap();
    let observer = Observer::new(&obs,o,pin);
    assert_eq!(observer.journal(&reopened).unwrap(),vec![entry]);
    assert_eq!(reopened.load().unwrap(),next);
}

#[test]
fn failed_authorization_leaves_intent_and_no_false_observation() {
    let (old,next,w,a,o) = fixture();
    let dir = tempfile::tempdir().unwrap();
    let pin = old.commitment.digest().unwrap();
    let authority = Authority::new(dir.path().join("authority.json"),w.verifying_key(),a.verifying_key()).unwrap();
    authority.provision(&old,&pin).unwrap();
    let observer = Observer::new(dir.path().join("observer"),o,pin.clone());
    let wrong = Authorization::issue(&pin,&next,&w).unwrap();
    assert_eq!(observer.observe(&authority,&next,&wrong),Err(Error::Authority));
    assert_eq!(observer.recover(&authority),Err(Error::Conflict));
    assert!(observer.journal(&authority).unwrap().is_empty());
    assert_eq!(observer.observe(&authority,&next,&Authorization::issue(&pin,&next,&a).unwrap()),Err(Error::Pending));
    assert_eq!(authority.load().unwrap(),old);
}

#[test]
fn deleted_journal_after_consumption_is_not_accepted() {
    let (old,next,w,a,o) = fixture();
    let dir = tempfile::tempdir().unwrap();
    let pin = old.commitment.digest().unwrap();
    let authority = Authority::new(dir.path().join("authority.json"),w.verifying_key(),a.verifying_key()).unwrap();
    authority.provision(&old,&pin).unwrap();
    let path = dir.path().join("observer");
    let observer = Observer::new(&path,o,pin.clone());
    observer.observe(&authority,&next,&Authorization::issue(&pin,&next,&a).unwrap()).unwrap();
    std::fs::remove_file(path.join("journal.json")).unwrap();
    assert_eq!(observer.journal(&authority),Err(Error::Conflict));
}

#[test]
fn recovery_finishes_consumed_intent_without_reexecution() {
    let (old,next,w,a,o) = fixture();
    let dir = tempfile::tempdir().unwrap();
    let pin = old.commitment.digest().unwrap();
    let authority = Authority::new(dir.path().join("authority.json"),w.verifying_key(),a.verifying_key()).unwrap();
    authority.provision(&old,&pin).unwrap();
    let path = dir.path().join("observer");
    let observer = Observer::new(&path,o,pin.clone());
    // Force journal publication to fail after the authority has consumed.
    std::fs::create_dir_all(&path).unwrap();
    std::fs::write(path.join("journal.pending"),b"blocked").unwrap();
    let auth = Authorization::issue(&pin,&next,&a).unwrap();
    assert_eq!(observer.observe(&authority,&next,&auth),Err(Error::Storage));
    assert_eq!(authority.load().unwrap(),next);
    std::fs::remove_file(path.join("journal.pending")).unwrap();
    let recovered = observer.recover(&authority).unwrap();
    assert_eq!(observer.journal(&authority).unwrap(),vec![recovered]);
    assert_eq!(authority.load().unwrap(),next);
}
