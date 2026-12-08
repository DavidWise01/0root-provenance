use cvd040_custody::{current_admission::{Authority, Approval, Error}, enrollment::Epoch, SignedReceipt};
use ed25519_dalek::SigningKey;

#[test]
fn rotation_and_restart_reject_retired_keys() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("authority.json");
    let source = SigningKey::from_bytes(&[9; 32]);
    let a = SigningKey::from_bytes(&[10; 32]);
    let b = SigningKey::from_bytes(&[11; 32]);
    let c = SigningKey::from_bytes(&[12; 32]);
    let mut old = Epoch { succession: "043".into(), number: 0, previous: None, keys: [a.verifying_key().to_bytes(), b.verifying_key().to_bytes()], approvals: vec![] };
    old.approve(&a, &b);
    let pin = old.digest();
    let authority = Authority::new(&path, pin.clone(), source.verifying_key());
    assert_eq!(authority.load(), Err(Error::Missing));
    let r0 = SignedReceipt::issue("043", "zero", 0, None, "0".repeat(64), &source);
    authority.provision(old.clone(), &r0, &Approval::issue(&old, &r0, &a, &b).unwrap()).unwrap();
    let r1 = SignedReceipt::issue("043", "one", 1, Some(r0.digest().unwrap()), "1".repeat(64), &source);
    let stale = Approval::issue(&old, &r1, &a, &b).unwrap();
    let mut next = Epoch { succession: "043".into(), number: 1, previous: Some(pin.clone()), keys: [c.verifying_key().to_bytes(), b.verifying_key().to_bytes()], approvals: vec![] };
    next.approve(&a, &b);
    authority.rotate(&pin, next.clone()).unwrap();
    let reopened = Authority::new(&path, pin.clone(), source.verifying_key());
    assert_eq!(reopened.admit(&r1, &stale), Err(Error::Stale));
    assert_eq!(reopened.admit(&r1, &Approval::issue(&next, &r1, &a, &b).unwrap()), Err(Error::Signature));
    assert_eq!(reopened.rotate(&pin, next.clone()), Err(Error::Stale));
    let valid = Approval::issue(&next, &r1, &c, &b).unwrap();
    reopened.admit(&r1, &valid).unwrap();
    assert_eq!(reopened.admit(&r1, &valid), Err(Error::Stale));
    let state = reopened.load().unwrap();
    assert_eq!(state.sequence, 1);
    assert_eq!(state.history, vec![old, next]);
}
