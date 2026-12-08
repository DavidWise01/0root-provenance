use cvd040_custody::authorization_journal::{Entry, Error, verify_journal, reconcile};
use ed25519_dalek::SigningKey;
fn fixture() -> (Vec<Entry>, SigningKey) {
    let key = SigningKey::from_bytes(&[46;32]);
    let mut a = Entry { succession: "046".into(), ordinal: 0, previous_entry: None,
        input: "0".repeat(64), output: "1".repeat(64), authorization: "a".repeat(64), signature: vec![] };
    a.sign(&key);
    let mut b = Entry { succession: a.succession.clone(), ordinal: 1, previous_entry: Some(a.digest()),
        input: a.output.clone(), output: "2".repeat(64), authorization: "b".repeat(64), signature: vec![] };
    b.sign(&key);
    (vec![a,b],key)
}
#[test]
fn exact_input_output_recovery_after_reopen() {
    let (h,k) = fixture();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("journal.json");
    std::fs::write(&path,serde_json::to_vec(&h).unwrap()).unwrap();
    let observed: Vec<Entry> = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    assert_eq!(reconcile(&observed,&h[1],&h[0].digest(),&h[1].digest(),&k.verifying_key()),Ok(()));
}
#[test]
fn truncated_authentic_history_denied() {
    let (h,k) = fixture();
    assert_eq!(verify_journal(&h[..1],&h[0].digest(),&h[1].digest(),&k.verifying_key()),Err(Error::Pin));
}
#[test]
fn repeated_authorization_denied_even_when_signed() {
    let (mut h,k) = fixture();
    h[1].authorization = h[0].authorization.clone();
    h[1].sign(&k);
    assert_eq!(verify_journal(&h,&h[0].digest(),&h[1].digest(),&k.verifying_key()),Err(Error::Replay));
}
#[test]
fn disconnected_input_denied() {
    let (mut h,k) = fixture();
    h[1].input = "3".repeat(64);
    h[1].sign(&k);
    assert_eq!(verify_journal(&h,&h[0].digest(),&h[1].digest(),&k.verifying_key()),Err(Error::Ancestry));
}
#[test]
fn substituted_output_denied() {
    let (mut h,k) = fixture();
    let pin = h[1].digest();
    h[1].output = "3".repeat(64);
    assert_eq!(verify_journal(&h,&h[0].digest(),&pin,&k.verifying_key()),Err(Error::Signature));
}
#[test]
fn historical_recovery_denied() {
    let (h,k) = fixture();
    assert_eq!(reconcile(&h,&h[0],&h[0].digest(),&h[1].digest(),&k.verifying_key()),Err(Error::Reconciliation));
}
#[test]
fn signed_competing_output_denied() {
    let (mut h,k) = fixture();
    let pin = h[1].digest();
    h[1].output = "3".repeat(64);
    h[1].sign(&k);
    assert_eq!(verify_journal(&h,&h[0].digest(),&pin,&k.verifying_key()),Err(Error::Pin));
}
