use cvd040_custody::{
    advance, provision_genesis, AnchorStore, CustodyError, FileAnchorStore, MemoryAnchorStore,
    SignedHighwater, SignedReceipt,
};
use ed25519_dalek::SigningKey;

fn keys() -> (SigningKey, SigningKey) {
    (SigningKey::from_bytes(&[3u8; 32]), SigningKey::from_bytes(&[71u8; 32]))
}

fn genesis(
    store: &MemoryAnchorStore,
    source: &SigningKey,
    witness: &SigningKey,
) -> (SignedReceipt, SignedHighwater) {
    let receipt = SignedReceipt::issue("succession-A", "session-001", 0, None,
        "1".repeat(64), source);
    let highwater = SignedHighwater::issue("succession-A", "session-001", 0,
        receipt.digest().unwrap(), None, "independent-witness", witness);
    provision_genesis(store, &receipt, &highwater, &source.verifying_key(),
        &witness.verifying_key()).unwrap();
    (receipt, highwater)
}

fn next(
    source: &SigningKey,
    witness: &SigningKey,
    prior: &SignedHighwater,
    session: &str,
    seq: u64,
) -> (SignedReceipt, SignedHighwater) {
    let receipt = SignedReceipt::issue("succession-A", session, seq,
        Some(prior.receipt_sha256.clone()), format!("{:064x}", seq + 100), source);
    let highwater = SignedHighwater::issue("succession-A", session, seq,
        receipt.digest().unwrap(), Some(prior.digest().unwrap()),
        "independent-witness", witness);
    (receipt, highwater)
}

#[test]
fn independently_signed_next_session_advances_highwater() {
    let (source, witness) = keys();
    let store = MemoryAnchorStore::default();
    let (_, prior) = genesis(&store, &source, &witness);
    let (receipt, highwater) = next(&source, &witness, &prior, "session-002", 1);
    advance(&store, &receipt, &highwater, &source.verifying_key(),
        &witness.verifying_key()).unwrap();
    assert_eq!(store.load().unwrap(), highwater);
}

#[test]
fn prior_session_receipt_is_rejected_after_restart() {
    let (source, witness) = keys();
    let store = MemoryAnchorStore::default();
    let (_, prior) = genesis(&store, &source, &witness);
    let (receipt1, highwater1) = next(&source, &witness, &prior, "session-002", 1);
    advance(&store, &receipt1, &highwater1, &source.verifying_key(),
        &witness.verifying_key()).unwrap();

    // A newly constructed verifier/session sees the retained external highwater.
    let stale_receipt = SignedReceipt::issue("succession-A", "session-003", 1,
        Some(prior.receipt_sha256.clone()), "2".repeat(64), &source);
    let stale_highwater = SignedHighwater::issue("succession-A", "session-003", 1,
        stale_receipt.digest().unwrap(), Some(prior.digest().unwrap()),
        "independent-witness", &witness);
    assert!(matches!(advance(&store, &stale_receipt, &stale_highwater,
        &source.verifying_key(), &witness.verifying_key()), Err(CustodyError::SequenceMismatch)));
}

#[test]
fn same_session_cannot_extend_retained_highwater() {
    let (source, witness) = keys();
    let store = MemoryAnchorStore::default();
    let (_, prior) = genesis(&store, &source, &witness);
    let (receipt, highwater) = next(&source, &witness, &prior, "session-001", 1);
    assert!(matches!(advance(&store, &receipt, &highwater, &source.verifying_key(),
        &witness.verifying_key()), Err(CustodyError::SameSession)));
}

#[test]
fn source_receipt_tampering_fails_signature_verification() {
    let (source, witness) = keys();
    let store = MemoryAnchorStore::default();
    let (_, prior) = genesis(&store, &source, &witness);
    let (mut receipt, highwater) = next(&source, &witness, &prior, "session-002", 1);
    receipt.payload_sha256 = "f".repeat(64);
    assert!(matches!(advance(&store, &receipt, &highwater, &source.verifying_key(),
        &witness.verifying_key()), Err(CustodyError::InvalidSignature)));
}

#[test]
fn witness_signature_tampering_is_rejected() {
    let (source, witness) = keys();
    let store = MemoryAnchorStore::default();
    let (_, prior) = genesis(&store, &source, &witness);
    let (receipt, mut highwater) = next(&source, &witness, &prior, "session-002", 1);
    highwater.session_id = "substituted-session".into();
    assert!(advance(&store, &receipt, &highwater, &source.verifying_key(),
        &witness.verifying_key()).is_err());
}

#[test]
fn stale_receipt_predecessor_is_rejected() {
    let (source, witness) = keys();
    let store = MemoryAnchorStore::default();
    let (_, prior) = genesis(&store, &source, &witness);
    let receipt = SignedReceipt::issue("succession-A", "session-002", 1,
        Some("0".repeat(64)), "2".repeat(64), &source);
    let highwater = SignedHighwater::issue("succession-A", "session-002", 1,
        receipt.digest().unwrap(), Some(prior.digest().unwrap()),
        "independent-witness", &witness);
    assert!(matches!(advance(&store, &receipt, &highwater, &source.verifying_key(),
        &witness.verifying_key()), Err(CustodyError::ReceiptPredecessorMismatch)));
}

#[test]
fn receipt_and_witness_keys_must_be_distinct() {
    let same = SigningKey::from_bytes(&[5u8; 32]);
    let store = MemoryAnchorStore::default();
    let receipt = SignedReceipt::issue("succession-A", "session-001", 0, None,
        "1".repeat(64), &same);
    let highwater = SignedHighwater::issue("succession-A", "session-001", 0,
        receipt.digest().unwrap(), None, "witness", &same);
    assert!(matches!(provision_genesis(&store, &receipt, &highwater,
        &same.verifying_key(), &same.verifying_key()), Err(CustodyError::KeySeparation)));
}

#[test]
fn stale_compare_and_swap_is_rejected() {
    let (source, witness) = keys();
    let store = MemoryAnchorStore::default();
    let (_, prior) = genesis(&store, &source, &witness);
    let (receipt, highwater) = next(&source, &witness, &prior, "session-002", 1);
    advance(&store, &receipt, &highwater, &source.verifying_key(),
        &witness.verifying_key()).unwrap();
    assert!(matches!(store.compare_and_advance(&prior, &highwater),
        Err(CustodyError::ConcurrentOrStaleWrite)));
}

#[test]
fn tampered_retained_highwater_is_rejected_before_admission() {
    let (source, witness) = keys();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("external-custody/highwater.json");
    let store = FileAnchorStore::new(&path);
    let receipt0 = SignedReceipt::issue(
        "succession-A",
        "session-001",
        0,
        None,
        "1".repeat(64),
        &source,
    );
    let highwater0 = SignedHighwater::issue(
        "succession-A",
        "session-001",
        0,
        receipt0.digest().unwrap(),
        None,
        "independent-witness",
        &witness,
    );
    provision_genesis(
        &store,
        &receipt0,
        &highwater0,
        &source.verifying_key(),
        &witness.verifying_key(),
    )
    .unwrap();

    // Simulate unauthorized editing of the retained checkpoint bytes.
    let mut altered = store.load().unwrap();
    altered.session_id = "substituted-retained-session".into();
    std::fs::write(&path, serde_json::to_vec(&altered).unwrap()).unwrap();

    let (receipt1, highwater1) = next(&source, &witness, &highwater0, "session-002", 1);
    assert!(matches!(
        advance(
            &store,
            &receipt1,
            &highwater1,
            &source.verifying_key(),
            &witness.verifying_key()
        ),
        Err(CustodyError::InvalidSignature)
    ));
}

#[test]
fn unprovisioned_store_fails_closed() {
    let store = MemoryAnchorStore::default();
    assert!(matches!(store.load(), Err(CustodyError::Unprovisioned)));
}

#[test]
fn file_store_rejects_rollback_after_a_new_verifier_session() {
    let (source, witness) = keys();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("external-custody/highwater.json");
    let store = FileAnchorStore::new(&path);
    let (_, prior) = {
        let receipt = SignedReceipt::issue("succession-A", "session-001", 0, None,
            "1".repeat(64), &source);
        let anchor = SignedHighwater::issue("succession-A", "session-001", 0,
            receipt.digest().unwrap(), None, "independent-witness", &witness);
        provision_genesis(&store, &receipt, &anchor, &source.verifying_key(),
            &witness.verifying_key()).unwrap();
        (receipt, anchor)
    };
    let (receipt1, highwater1) = next(&source, &witness, &prior, "session-002", 1);
    advance(&store, &receipt1, &highwater1, &source.verifying_key(),
        &witness.verifying_key()).unwrap();

    // A fresh store adapter reloads the externally retained sequence 1.
    let restarted = FileAnchorStore::new(&path);
    assert_eq!(restarted.load().unwrap(), highwater1);
    let stale_receipt = SignedReceipt::issue("succession-A", "session-003", 1,
        Some(prior.receipt_sha256.clone()), "3".repeat(64), &source);
    let stale_highwater = SignedHighwater::issue("succession-A", "session-003", 1,
        stale_receipt.digest().unwrap(), Some(prior.digest().unwrap()),
        "independent-witness", &witness);
    assert!(matches!(advance(&restarted, &stale_receipt, &stale_highwater,
        &source.verifying_key(), &witness.verifying_key()), Err(CustodyError::SequenceMismatch)));
}
