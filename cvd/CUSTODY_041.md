# CVD 041 — Dual Independent Witness Highwater

**Natural successor to CVD 040:** make the independent custody boundary require two enrolled witness identities, two distinct public keys, and two distinct administrator domains on every retained highwater transition.

## Admission contract

CVD 041 wraps the CVD 040 signed receipt and signed highwater with a second independent-retention record. Admission requires:

1. The source receipt signature verifies using the separately configured source key.
2. The two-member witness roster matches a SHA-256 pin supplied independently of the mutable source ledger.
3. The roster contains exactly two distinct witness IDs, distinct Ed25519 public keys, and distinct administrator-domain labels.
4. The retained CVD 040 highwater signature verifies using the enrolled key named by its witness ID.
5. Exactly one valid attestation from each enrolled witness signs the same succession ID, session ID, sequence, and exact highwater digest.
6. The source receipt and both custody witness keys are distinct.
7. The next receipt and highwater advance exactly one sequence, change session, and link to the exact prior receipt and highwater digests.
8. A compare-and-advance operation atomically retains the complete dual-signed checkpoint; missing or invalid stored state is HOLD.

## Independent roster trust

The roster bytes are serialized deterministically by the Rust serializer and pinned by SHA-256. The expected digest must be provided from an independent trust channel. Updating the roster requires out-of-band review and pin replacement. A repository-local roster plus a repository-local pin is not independent.

The administrator-domain labels are explicit assertions in the pinned roster. Distinct labels and keys provide a checkable configuration contract; they do not, by themselves, prove legal or organizational separation. Production provisioning must verify that the two witness operators, key stores, recovery channels, and storage administrators are actually separate.

## Implementation

- `formal/CVD041.lean`: proves that admission requires both valid witness signatures and enrollments, distinct identities/keys/admin domains, monotonic highwater, succession continuity, and cross-session rollback rejection.
- `rust/cvd040/src/dual_witness.rs`: pinned two-member roster, Ed25519 attestations, exact highwater binding, independent file retention, and compare-and-advance.
- `rust/cvd040/tests/dual_witness.rs`: roster substitution, duplicate/missing witness, source-key reuse, restart, stale replay, retained-attestation tampering, and unprovisioned-store regressions.
- `.github/workflows/cvd040.yml`: Lean 4 proof build and axiom audit first; Rust formatting, test, and Clippy stages only after Lean passes.

## Local verification

```bash
cd formal
lake build
lake env axiom-audit --root CVD041
cd ../rust/cvd040
cargo fmt --all -- --check
cargo test --all-targets
cargo clippy --all-targets -- -D warnings
```

## Deployment and limits

The included file store is a durable local adapter with exclusive lock, fsync, atomic rename, and fail-closed stale-lock behavior. It is not itself independent administration. Deploy the dual-witness store to an independently administered storage domain, pin the roster through a separate control path, and retain backups under separate authority.

The Lean model proves protocol implications under the supplied enrollment and signature-validity predicates. Rust tests validate the Ed25519 and file-adapter implementation in CI. Neither CI nor a Git commit proves actual operator independence, secure key custody, remote storage survivability, or legal authorship. Until separately administered witnesses and storage are provisioned and challenged in production, independent custody remains **HOLD**.
