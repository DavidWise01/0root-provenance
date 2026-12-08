use cvd040_custody::{current_admission::State, enrollment::Epoch, retained_commitment::{Commitment, Error, verify_retained, verify_successor}};
use ed25519_dalek::SigningKey;

fn fixture() -> (State, State, SigningKey, Commitment, Commitment) {
    let key = SigningKey::from_bytes(&[55;32]);
    let a = SigningKey::from_bytes(&[12;32]);
    let b = SigningKey::from_bytes(&[13;32]);
    let mut epoch = Epoch { succession: "044".into(), number: 0, previous: None, keys: [a.verifying_key().to_bytes(),b.verifying_key().to_bytes()], approvals: vec![] };
    epoch.approve(&a,&b);
    let old = State { history: vec![epoch], sequence: 0, receipt_digest: "0".repeat(64), session: "first".into() };
    let mut next = old.clone();
    next.sequence = 1;
    next.receipt_digest = "1".repeat(64);
    next.session = "second".into();
    let c0 = Commitment::issue(&old,0,None,&key).unwrap();
    let c1 = Commitment::issue(&next,1,Some(c0.digest().unwrap()),&key).unwrap();
    (old,next,key,c0,c1)
}
#[test]
fn authentic_current_state() {
    let (_,next,key,c0,c1) = fixture();
    assert_eq!(verify_successor(&c0,&c1,&c0.digest().unwrap(),&key.verifying_key()),Ok(()));
    assert_eq!(verify_retained(&next,&c1,&c1.digest().unwrap(),&key.verifying_key()),Ok(()));
}
#[test]
fn authentic_old_snapshot_denied() {
    let (old,_,key,c0,c1) = fixture();
    assert_eq!(verify_retained(&old,&c0,&c1.digest().unwrap(),&key.verifying_key()),Err(Error::Pin));
}
#[test]
fn tampered_receipt_state_denied() {
    let (_,mut next,key,_,c1) = fixture();
    next.receipt_digest = "f".repeat(64);
    assert_eq!(verify_retained(&next,&c1,&c1.digest().unwrap(),&key.verifying_key()),Err(Error::State));
}
#[test]
fn wrong_signer_denied() {
    let (_,next,_,_,c1) = fixture();
    let other = SigningKey::from_bytes(&[56;32]);
    assert_eq!(verify_retained(&next,&c1,&c1.digest().unwrap(),&other.verifying_key()),Err(Error::Signature));
}
#[test]
fn competing_signed_branch_denied() {
    let (_,mut next,key,c0,c1) = fixture();
    next.session = "fork".into();
    let fork = Commitment::issue(&next,1,Some(c0.digest().unwrap()),&key).unwrap();
    assert_eq!(verify_retained(&next,&fork,&c1.digest().unwrap(),&key.verifying_key()),Err(Error::Pin));
}
#[test]
fn rollback_successor_denied() {
    let (old,_,key,_,c1) = fixture();
    let rollback = Commitment::issue(&old,2,Some(c1.digest().unwrap()),&key).unwrap();
    assert_eq!(verify_successor(&c1,&rollback,&c1.digest().unwrap(),&key.verifying_key()),Err(Error::Ancestry));
}
#[test]
fn reopened_snapshot_verifies_against_retained_pin() {
    let (_,next,key,_,c1) = fixture();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.json");
    std::fs::write(&path,serde_json::to_vec(&next).unwrap()).unwrap();
    let reopened: State = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    assert_eq!(verify_retained(&reopened,&c1,&c1.digest().unwrap(),&key.verifying_key()),Ok(()));
}
