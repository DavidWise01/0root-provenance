use cvd040_custody::dual_witness::{
    advance_dual, provision_dual, DualWitnessError, DualWitnessStore, FileDualWitnessStore,
    RetainedDualHighwater, WitnessAttestation, WitnessMember, WitnessRoster,
};
use cvd040_custody::SignedReceipt;
use cvd040_custody::SignedHighwater;
use ed25519_dalek::SigningKey;

fn keys() -> (SigningKey, SigningKey, SigningKey) {
    (
        SigningKey::from_bytes(&[13u8; 32]),
        SigningKey::from_bytes(&[31u8; 32]),
        SigningKey::from_bytes(&[73u8; 32]),
    )
}

fn roster(a: &SigningKey, b: &SigningKey) -> WitnessRoster {
    WitnessRoster {
        schema: "CVD-041-INDEPENDENT-WITNESS-ROSTER-v1".into(),
        succession_id: "succession-041".into(),
        members: vec![
            WitnessMember {
                witness_id: "witness-A".into(),
                administrator_domain: "custody-domain-alpha".into(),
                verifying_key_hex: hex::encode(a.verifying_key().as_bytes()),
            },
            WitnessMember {
                witness_id: "witness-B".into(),
                administrator_domain: "custody-domain-beta".into(),
                verifying_key_hex: hex::encode(b.verifying_key().as_bytes()),
            },
        ],
    }
}

fn make_record(
    receipt: &SignedReceipt,
    sequence: u64,
    previous_highwater: Option<String>,
    source_receipt_key: &SigningKey,
    witness_a: &SigningKey,
    witness_b: &SigningKey,
    session: &str,
) -> RetainedDualHighwater {
    let highwater = SignedHighwater::issue(
        "succession-041",
        session,
        sequence,
        receipt.digest().unwrap(),
        previous_highwater,
        "witness-A",
        witness_a,
    );
    // receipt key is used only in this helper's name to make source/witness
    // role separation visually obvious; the signed receipt already exists.
    let _ = source_receipt_key;
    let a = WitnessAttestation::issue(&highwater, "witness-A", witness_a).unwrap();
    let b = WitnessAttestation::issue(&highwater, "witness-B", witness_b).unwrap();
    RetainedDualHighwater::new(highwater, vec![a, b])
}

fn provisioned(
    path: &std::path::Path,
) -> (
    SigningKey,
    SigningKey,
    SigningKey,
    WitnessRoster,
    String,
    FileDualWitnessStore,
    SignedReceipt,
    RetainedDualHighwater,
) {
    let (source, a, b) = keys();
    let roster = roster(&a, &b);
    let pin = roster.digest().unwrap();
    let store = FileDualWitnessStore::new(path);
    let receipt = SignedReceipt::issue(
        "succession-041",
        "session-000",
        0,
        None,
        "0".repeat(64),
        &source,
    );
    let genesis = make_record(&receipt, 0, None, &source, &a, &b, "session-000");
    provision_dual(
        &store,
        &receipt,
        &genesis,
        &source.verifying_key(),
        &roster,
        &pin,
    )
    .unwrap();
    (source, a, b, roster, pin, store, receipt, genesis)
}

#[test]
fn two_distinct_enrolled_witnesses_provision_external_genesis() {
    let dir = tempfile::tempdir().unwrap();
    let (_, _, _, roster, pin, store, _, genesis) =
        provisioned(&dir.path().join("independent/highwater.json"));
    let loaded = store.load().unwrap();
    loaded.verify(&roster, &pin).unwrap();
    assert_eq!(loaded, genesis);
}

#[test]
fn two_witness_successor_advances_across_sessions() {
    let dir = tempfile::tempdir().unwrap();
    let (source, a, b, roster, pin, store, _, genesis) =
        provisioned(&dir.path().join("independent/highwater.json"));
    let receipt = SignedReceipt::issue(
        "succession-041",
        "session-001",
        1,
        Some(genesis.highwater.receipt_sha256.clone()),
        "1".repeat(64),
        &source,
    );
    let next = make_record(
        &receipt,
        1,
        Some(genesis.highwater.digest().unwrap()),
        &source,
        &a,
        &b,
        "session-001",
    );
    advance_dual(&store, &receipt, &next, &source.verifying_key(), &roster, &pin).unwrap();
    assert_eq!(store.load().unwrap(), next);
}

#[test]
fn missing_second_witness_attestation_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let (source, a, b, roster, pin, store, _, genesis) =
        provisioned(&dir.path().join("independent/highwater.json"));
    let receipt = SignedReceipt::issue(
        "succession-041",
        "session-001",
        1,
        Some(genesis.highwater.receipt_sha256.clone()),
        "1".repeat(64),
        &source,
    );
    let mut next = make_record(
        &receipt,
        1,
        Some(genesis.highwater.digest().unwrap()),
        &source,
        &a,
        &b,
        "session-001",
    );
    next.attestations.pop();
    assert!(matches!(
        advance_dual(&store, &receipt, &next, &source.verifying_key(), &roster, &pin),
        Err(DualWitnessError::MissingOrDuplicateAttestation)
    ));
}

#[test]
fn duplicate_witness_attestation_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let (source, a, b, roster, pin, store, _, genesis) =
        provisioned(&dir.path().join("independent/highwater.json"));
    let receipt = SignedReceipt::issue(
        "succession-041",
        "session-001",
        1,
        Some(genesis.highwater.receipt_sha256.clone()),
        "1".repeat(64),
        &source,
    );
    let mut next = make_record(
        &receipt,
        1,
        Some(genesis.highwater.digest().unwrap()),
        &source,
        &a,
        &b,
        "session-001",
    );
    next.attestations[1] = next.attestations[0].clone();
    assert!(matches!(
        advance_dual(&store, &receipt, &next, &source.verifying_key(), &roster, &pin),
        Err(DualWitnessError::MissingOrDuplicateAttestation)
    ));
}

#[test]
fn same_administrator_domain_is_not_independent_even_with_new_pin() {
    let (source, a, b) = keys();
    let mut roster = roster(&a, &b);
    roster.members[1].administrator_domain = roster.members[0].administrator_domain.clone();
    let pin = roster.digest().unwrap();
    assert!(matches!(
        roster.validate_pinned(&pin, "succession-041"),
        Err(DualWitnessError::WitnessesNotIndependent)
    ));
    let _ = source;
}

#[test]
fn altered_roster_bytes_fail_external_pin() {
    let (a, b) = {
        let (_, a, b) = keys();
        (a, b)
    };
    let roster = roster(&a, &b);
    let pin = roster.digest().unwrap();
    let mut substituted = roster.clone();
    substituted.members[0].administrator_domain = "substituted-domain".into();
    assert!(matches!(
        substituted.validate_pinned(&pin, "succession-041"),
        Err(DualWitnessError::RosterPinMismatch)
    ));
}

#[test]
fn source_key_cannot_be_reused_as_custody_witness() {
    let (source, witness_b, _) = keys();
    let roster = WitnessRoster {
        schema: "CVD-041-INDEPENDENT-WITNESS-ROSTER-v1".into(),
        succession_id: "succession-041".into(),
        members: vec![
            WitnessMember {
                witness_id: "witness-source".into(),
                administrator_domain: "domain-source".into(),
                verifying_key_hex: hex::encode(source.verifying_key().as_bytes()),
            },
            WitnessMember {
                witness_id: "witness-B".into(),
                administrator_domain: "domain-beta".into(),
                verifying_key_hex: hex::encode(witness_b.verifying_key().as_bytes()),
            },
        ],
    };
    let pin = roster.digest().unwrap();
    let receipt = SignedReceipt::issue(
        "succession-041", "session-000", 0, None, "0".repeat(64), &source,
    );
    let highwater = SignedHighwater::issue(
        "succession-041", "session-000", 0, receipt.digest().unwrap(), None,
        "witness-source", &source,
    );
    let record = RetainedDualHighwater::new(
        highwater.clone(),
        vec![
            WitnessAttestation::issue(&highwater, "witness-source", &source).unwrap(),
            WitnessAttestation::issue(&highwater, "witness-B", &witness_b).unwrap(),
        ],
    );
    let dir = tempfile::tempdir().unwrap();
    let store = FileDualWitnessStore::new(dir.path().join("independent/highwater.json"));
    assert!(matches!(
        provision_dual(&store, &receipt, &record, &source.verifying_key(), &roster, &pin),
        Err(DualWitnessError::SourceKeyNotIndependent)
    ));
}

#[test]
fn restart_reloads_exact_dual_signed_highwater_and_rejects_replay() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("independent/highwater.json");
    let (source, a, b, roster, pin, store, _, genesis) = provisioned(&path);
    let receipt1 = SignedReceipt::issue(
        "succession-041", "session-001", 1,
        Some(genesis.highwater.receipt_sha256.clone()), "1".repeat(64), &source,
    );
    let next1 = make_record(
        &receipt1, 1, Some(genesis.highwater.digest().unwrap()), &source, &a, &b, "session-001",
    );
    advance_dual(&store, &receipt1, &next1, &source.verifying_key(), &roster, &pin).unwrap();

    let restarted = FileDualWitnessStore::new(&path);
    assert_eq!(restarted.load().unwrap(), next1);

    let stale_receipt = SignedReceipt::issue(
        "succession-041", "session-002", 1,
        Some(genesis.highwater.receipt_sha256.clone()), "2".repeat(64), &source,
    );
    let stale = make_record(
        &stale_receipt, 1, Some(genesis.highwater.digest().unwrap()), &source, &a, &b, "session-002",
    );
    assert!(matches!(
        advance_dual(&restarted, &stale_receipt, &stale, &source.verifying_key(), &roster, &pin),
        Err(DualWitnessError::InvalidSuccessor)
    ));
}

#[test]
fn tampered_retained_attestation_is_rejected_after_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("independent/highwater.json");
    let (source, a, b, roster, pin, store, _, genesis) = provisioned(&path);
    let receipt1 = SignedReceipt::issue(
        "succession-041", "session-001", 1,
        Some(genesis.highwater.receipt_sha256.clone()), "1".repeat(64), &source,
    );
    let next1 = make_record(
        &receipt1, 1, Some(genesis.highwater.digest().unwrap()), &source, &a, &b, "session-001",
    );
    advance_dual(&store, &receipt1, &next1, &source.verifying_key(), &roster, &pin).unwrap();

    let mut tampered = store.load().unwrap();
    tampered.attestations[1].session_id = "substituted-session".into();
    std::fs::write(&path, serde_json::to_vec(&tampered).unwrap()).unwrap();
    let restarted = FileDualWitnessStore::new(&path);
    let replay = SignedReceipt::issue(
        "succession-041", "session-002", 2,
        Some(next1.highwater.receipt_sha256.clone()), "2".repeat(64), &source,
    );
    let proposed = make_record(
        &replay, 2, Some(next1.highwater.digest().unwrap()), &source, &a, &b, "session-002",
    );
    assert!(advance_dual(
        &restarted, &replay, &proposed, &source.verifying_key(), &roster, &pin
    ).is_err());
}

#[test]
fn unprovisioned_dual_witness_store_is_hold() {
    let dir = tempfile::tempdir().unwrap();
    let store = FileDualWitnessStore::new(dir.path().join("not-yet-created/highwater.json"));
    assert!(matches!(store.load(), Err(DualWitnessError::Unprovisioned)));
}
