import Std.Tactic

/-!
CVD 040: signed receipt succession and cross-session rollback.

The proposition fields model successful verification by a cryptographic backend.
Lean proves the protocol consequences of those verified predicates; it does
not implement Ed25519, SHA-256, or an independent storage system.
-/
namespace CVD040

abbrev SuccessionId := Nat
abbrev SessionId := Nat
abbrev Digest := Nat
abbrev WitnessId := Nat
abbrev SignerId := Nat

structure SignedReceipt where
  succession : SuccessionId
  session : SessionId
  sequence : Nat
  previousDigest : Digest
  digest : Digest
  signer : SignerId
  signatureValid : Prop

structure RetainedHighwater where
  succession : SuccessionId
  session : SessionId
  sequence : Nat
  receiptDigest : Digest
  witness : WitnessId
  signatureValid : Prop

/-- A new cross-session step, conditional on independently verified signatures. -/
structure SuccessionStep (old : RetainedHighwater)
    (receipt : SignedReceipt) (next : RetainedHighwater) : Prop where
  oldHighwaterSigned : old.signatureValid
  receiptSigned : receipt.signatureValid
  nextHighwaterSigned : next.signatureValid
  successionPreserved : receipt.succession = old.succession
  highwaterSuccessionPreserved : next.succession = old.succession
  sessionChanged : receipt.session ≠ old.session
  receiptSequenceAdvanced : receipt.sequence = old.sequence + 1
  receiptLinksPriorHead : receipt.previousDigest = old.receiptDigest
  highwaterBindsReceipt : next.receiptDigest = receipt.digest
  highwaterBindsSequence : next.sequence = receipt.sequence
  highwaterBindsSession : next.session = receipt.session
  independentWitness : (next.witness : Nat) ≠ receipt.signer

/-- Every admitted receipt depends on verified source and witness signatures. -/
theorem succession_requires_verified_signatures
    {old : RetainedHighwater} {receipt : SignedReceipt} {next : RetainedHighwater}
    (step : SuccessionStep old receipt next) :
    old.signatureValid ∧ receipt.signatureValid ∧ next.signatureValid := by
  exact ⟨step.oldHighwaterSigned, step.receiptSigned, step.nextHighwaterSigned⟩

/-- A succession transition cannot change the immutable succession identity. -/
theorem succession_identity_is_preserved
    {old : RetainedHighwater} {receipt : SignedReceipt} {next : RetainedHighwater}
    (step : SuccessionStep old receipt next) :
    receipt.succession = old.succession ∧ next.succession = old.succession := by
  exact ⟨step.successionPreserved, step.highwaterSuccessionPreserved⟩

/-- An admitted receipt strictly advances the retained highwater. -/
theorem highwater_strictly_increases
    {old : RetainedHighwater} {receipt : SignedReceipt} {next : RetainedHighwater}
    (step : SuccessionStep old receipt next) : old.sequence < next.sequence := by
  rw [step.highwaterBindsSequence, step.receiptSequenceAdvanced]
  omega

/-- A receipt at or below the prior highwater is rejected. -/
theorem cross_session_rollback_rejected
    {old : RetainedHighwater} {receipt : SignedReceipt} {next : RetainedHighwater}
    (step : SuccessionStep old receipt next) : ¬ receipt.sequence ≤ old.sequence := by
  rw [step.receiptSequenceAdvanced]
  omega

/-- A valid transition is necessarily from a different session. -/
theorem cross_session_is_required
    {old : RetainedHighwater} {receipt : SignedReceipt} {next : RetainedHighwater}
    (step : SuccessionStep old receipt next) : receipt.session ≠ old.session :=
  step.sessionChanged

/-- The next signed highwater is bound to exactly the accepted receipt. -/
theorem highwater_binds_accepted_receipt
    {old : RetainedHighwater} {receipt : SignedReceipt} {next : RetainedHighwater}
    (step : SuccessionStep old receipt next) :
    next.receiptDigest = receipt.digest ∧ next.sequence = receipt.sequence ∧
      next.session = receipt.session := by
  exact ⟨step.highwaterBindsReceipt, step.highwaterBindsSequence,
    step.highwaterBindsSession⟩

/-- The external witness must not reuse the source receipt signer's identity. -/
theorem witness_is_distinct_from_receipt_signer
    {old : RetainedHighwater} {receipt : SignedReceipt} {next : RetainedHighwater}
    (step : SuccessionStep old receipt next) : next.witness ≠ receipt.signer :=
  step.independentWitness

end CVD040
