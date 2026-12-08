use cvd040_custody::enrollment::{Epoch, RetainedTip, EnrollmentError, verify_history, historical_keys};
use ed25519_dalek::SigningKey;

fn fixture() -> (Vec<Epoch>, SigningKey, SigningKey, SigningKey) {
    let a = SigningKey::from_bytes(&[11;32]);
    let b = SigningKey::from_bytes(&[22;32]);
    let c = SigningKey::from_bytes(&[33;32]);
    let mut first = Epoch { succession: "042".into(), number: 0, previous: None,
        keys: [a.verifying_key().to_bytes(), b.verifying_key().to_bytes()], approvals: vec![] };
    first.approve(&a,&b);
    let mut next = Epoch { succession: first.succession.clone(), number: 1, previous: Some(first.digest()),
        keys: [c.verifying_key().to_bytes(), b.verifying_key().to_bytes()], approvals: vec![] };
    next.approve(&a,&b);
    (vec![first,next],a,b,c)
}
fn tip(h: &[Epoch]) -> RetainedTip {
    let e = h.last().unwrap();
    RetainedTip { number: e.number, digest: e.digest() }
}
#[test]
fn valid_rotation_and_historical_keys() {
    let (h,_,_,_) = fixture();
    assert_eq!(verify_history(&h,&h[0].digest(),&tip(&h)),Ok(()));
    assert_eq!(historical_keys(&h,&h[0].digest(),&tip(&h),0),Ok(h[0].keys));
}
#[test]
fn signed_stale_history_rejected() {
    let (h,_,_,_) = fixture();
    assert_eq!(verify_history(&h[..1],&h[0].digest(),&tip(&h)),Err(EnrollmentError::RetainedTip));
}
#[test]
fn missing_approval_rejected() {
    let (mut h,_,_,_) = fixture();
    h[1].approvals.pop();
    assert_eq!(verify_history(&h,&h[0].digest(),&tip(&h)),Err(EnrollmentError::Approval));
}
#[test]
fn revoked_key_cannot_return() {
    let (mut h,a,b,c) = fixture();
    let mut next = Epoch { succession: "042".into(), number: 2, previous: Some(h[1].digest()),
        keys: [a.verifying_key().to_bytes(),b.verifying_key().to_bytes()], approvals: vec![] };
    next.approve(&c,&b);
    h.push(next);
    assert_eq!(verify_history(&h,&h[0].digest(),&tip(&h)),Err(EnrollmentError::Revoked));
}
#[test]
fn substituted_ancestry_rejected() {
    let (mut h,a,b,_) = fixture();
    h[1].previous = Some("0".repeat(64));
    h[1].approve(&a,&b);
    assert_eq!(verify_history(&h,&h[0].digest(),&tip(&h)),Err(EnrollmentError::Link));
}
#[test]
fn wrong_approver_rejected() {
    let (mut h,_,b,c) = fixture();
    h[1].approve(&c,&b);
    assert_eq!(verify_history(&h,&h[0].digest(),&tip(&h)),Err(EnrollmentError::Approval));
}
#[test]
fn wrong_tip_digest_rejected() {
    let (h,_,_,_) = fixture();
    let t = RetainedTip { number: 1, digest: "0".repeat(64) };
    assert_eq!(verify_history(&h,&h[0].digest(),&t),Err(EnrollmentError::RetainedTip));
}
