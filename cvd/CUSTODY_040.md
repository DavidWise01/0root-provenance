# CVD 040 — Independently Retained Signed Receipt Highwater

**Purpose:** extend CVD 039's separately pinned external checkpoint into a signed, monotonic custody succession that remains effective across verifier sessions.

## Trust boundary

CVD 039 uses an external hash pin to detect replacement of an anchored witness prefix. CVD 040 adds two distinct Ed25519 roles:

1. The **source signer** signs each receipt, binding succession ID, session ID, sequence, prior receipt digest, payload digest, and source key ID.
2. The **custody witness** signs a highwater record that binds the same succession/session/sequence to the exact signed receipt digest and the previous highwater digest.

The receipt signer and custody witness public keys must be different. The witness key is supplied as an independently configured trust root; it is not learned from the source ledger. The retained highwater store must live outside the mutable source repository and must be administered independently for a stronger deployment.

## Admission rule

For an initialized succession, admission requires all of the following:

- both Ed25519 signatures verify against their separately configured public keys;
- succession ID is unchanged;
- session ID changes;
- receipt sequence is exactly retained sequence + 1;
- receipt's prior digest equals the retained receipt digest;
- the new highwater's prior digest equals the retained highwater digest;
- the new highwater binds exactly the candidate receipt digest, sequence, and session;
- the currently retained highwater signature re-verifies against the separately configured witness key; and
- the external store's compare-and-advance succeeds against the exact checkpoint read by this verifier.

A missing store is **UNPROVISIONED/HOLD**, never an implicit empty genesis. Genesis provisioning is an explicit one-time operation. A stale writer, stale lock, signature error, missing checkpoint, or branch conflict fails closed.

## Code and proofs

- `formal/CVD040.lean` proves signature-gated admission, succession identity preservation, strict highwater increase, cross-session requirement, predecessor continuity, rollback rejection, and distinct source/witness identities.
- `rust/cvd040` implements Ed25519 signatures, length-prefixed canonical signing bytes, SHA-256 receipt/checkpoint digests, file-backed atomic highwater replacement, and compare-and-swap admission.
- `rust/cvd040/tests/succession.rs` covers restart replay, stale predecessor, same-session replay, forged receipt, forged witness checkpoint, tampering of the retained checkpoint, key reuse, stale CAS, and unprovisioned stores.
- `.github/workflows/cvd040.yml` runs the Lean kernel build and Rust regression suite.

## Local commands

```bash
cd formal
lake build
cd ../rust/cvd040
cargo test --all-targets
```

## Provisioning and operations

Provision a signed sequence-0 receipt/highwater pair exactly once using `provision_genesis`. Keep the witness private key and its trusted public key outside the source repository. Configure `FileAnchorStore` with a path on independently retained storage, not inside the checked-out project. Start each new verifier process by loading that same external store; do not recreate it when missing. Back up the retained highwater independently and preserve its digest as a recovery value.

The included file adapter uses an exclusive lock file, a same-directory temporary file, `fsync`, and atomic rename. A stale lock causes HOLD and requires operator review rather than automatic lock deletion. The adapter provides local durable file semantics, not protection against a privileged administrator or storage operator who can rewrite both the file and trust configuration. Strong independence requires a separately administered witness service or offline signing device plus storage under separate control.

## Qualification boundary

Lean proves the stated protocol implications under its signature-validity predicates. Rust tests exercise the Ed25519 implementation and file adapter in-process. Neither result alone proves that production keys are independently administered, that remote storage is truly outside the attacker's control, or that a deployed Pages site or external archive retains the checkpoint. CI and deployment status must be read from actual workflow and hosting results.
