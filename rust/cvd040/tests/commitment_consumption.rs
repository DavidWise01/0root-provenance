use cvd040_custody::{commitment_consumption::{Authority, Authorization, Error, Record}, current_admission::State, enrollment::Epoch, retained_commitment::Commitment};
use ed25519_dalek::SigningKey;

fn fixture() -> (Record, Record, SigningKey, SigningKey) {
    let a = SigningKey::from_bytes(&[1;32]);
    let b = SigningKey::from_bytes(&[2;32]);
    let witness = SigningKey::from_bytes(&[3;32]);
    let authorizer = SigningKey::from_bytes(&[4;32]);
    let mut e = Epoch { succession: "045".into(), number: 0, previous: None, keys: [a.verifying_key().to_bytes(), b.verifying_key().to_bytes()], approvals: vec![] };
    e.approve(&a,&b);
    let state = State { history: vec![e], sequence: 0, receipt_digest: "0".repeat(64), session: "zero".into() };
    let commitment = Commitment::issue(&state,0,None,&witness).unwrap();
    let old = Record { state, commitment };
    let mut state = old.state.clone();
    state.sequence = 1;
    state.session = "one".into();
    state.receipt_digest = "1".repeat(64);
    let commitment = Commitment::issue(&state,1,Some(old.commitment.digest().unwrap()),&witness).unwrap();
    (old, Record { state, commitment }, witness, authorizer)
}

#[test]
fn consume_once_and_recover_after_reopen() {
    let (old,next,w,a) = fixture();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("retained.json");
    let pin = old.commitment.digest().unwrap();
    let auth = Authorization::issue(&pin,&next,&a).unwrap();
    let store = Authority::new(&path,w.verifying_key(),a.verifying_key()).unwrap();
    assert_eq!(store.load(),Err(Error::Missing));
    store.provision(&old,&pin).unwrap();
    assert_eq!(store.recover(&next),Err(Error::Stale));
    store.consume(&pin,&next,&auth).unwrap();
    let reopened = Authority::new(&path,w.verifying_key(),a.verifying_key()).unwrap();
    assert_eq!(reopened.recover(&next),Ok(next.clone()));
    assert_eq!(reopened.consume(&pin,&next,&auth),Err(Error::Stale));
    assert_eq!(reopened.recover(&old),Err(Error::Stale));
}
#[test]
fn wrong_authorization_cannot_consume() {
    let (old,next,w,a) = fixture();
    let dir = tempfile::tempdir().unwrap();
    let store = Authority::new(dir.path().join("retained.json"),w.verifying_key(),a.verifying_key()).unwrap();
    let pin = old.commitment.digest().unwrap();
    store.provision(&old,&pin).unwrap();
    let auth = Authorization::issue(&pin,&next,&w).unwrap();
    assert_eq!(store.consume(&pin,&next,&auth),Err(Error::Authorization));
    assert_eq!(store.load(),Ok(old));
}
#[test]
fn competing_branch_and_substituted_target_denied() {
    let (old,next,w,a) = fixture();
    let dir = tempfile::tempdir().unwrap();
    let store = Authority::new(dir.path().join("retained.json"),w.verifying_key(),a.verifying_key()).unwrap();
    let pin = old.commitment.digest().unwrap();
    store.provision(&old,&pin).unwrap();
    let auth = Authorization::issue(&pin,&next,&a).unwrap();
    let mut fork = next.clone();
    fork.state.session = "fork".into();
    fork.commitment = Commitment::issue(&fork.state,1,Some(pin.clone()),&w).unwrap();
    assert_eq!(store.consume(&pin,&fork,&auth),Err(Error::Authorization));
    store.consume(&pin,&next,&auth).unwrap();
    assert_eq!(store.consume(&pin,&fork,&Authorization::issue(&pin,&fork,&a).unwrap()),Err(Error::Stale));
}
#[test]
fn missing_or_tampered_pending_state_is_not_recovered() {
    let (old,mut next,w,a) = fixture();
    let dir = tempfile::tempdir().unwrap();
    let store = Authority::new(dir.path().join("retained.json"),w.verifying_key(),a.verifying_key()).unwrap();
    store.provision(&old,&old.commitment.digest().unwrap()).unwrap();
    next.state.session = "tampered".into();
    assert_eq!(store.recover(&next),Err(Error::Invalid));
}
#[test]
fn same_key_roles_denied() {
    let (_,_,w,_) = fixture();
    assert!(matches!(Authority::new("unused",w.verifying_key(),w.verifying_key()),Err(Error::Invalid)));
}
#[test]
fn interrupted_pending_file_fails_closed() {
    let (old,next,w,a) = fixture();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("retained.json");
    let store = Authority::new(&path,w.verifying_key(),a.verifying_key()).unwrap();
    let pin = old.commitment.digest().unwrap();
    store.provision(&old,&pin).unwrap();
    std::fs::write(path.with_extension("pending"),b"partial").unwrap();
    assert_eq!(store.consume(&pin,&next,&Authorization::issue(&pin,&next,&a).unwrap()),Err(Error::Storage));
    assert_eq!(store.load(),Ok(old));
}
