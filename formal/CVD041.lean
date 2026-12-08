import Std.Tactic
import CVD040

/-!
CVD 041: dual independently enrolled witness attestations.

The two administrator domains and signature-validity predicates are trusted
inputs from the pinned witness roster and cryptographic verifier. Lean proves
the consequences of the gate; it does not establish real-world administrative
independence on its own.
-/
namespace CVD041

abbrev WitnessId := Nat
abbrev AdminDomain := Nat
abbrev KeyId := Nat

structure WitnessEnrollment where
  witness : WitnessId
  administrator : AdminDomain
  key : KeyId
  enrollmentValid : Prop

structure DualWitnessCheckpoint where
  succession : CVD040.SuccessionId
  session : CVD040.SessionId
  sequence : Nat
  receiptDigest : CVD040.Digest
  witnessA : WitnessEnrollment
  witnessB : WitnessEnrollment
  signatureAValid : Prop
  signatureBValid : Prop

structure DualWitnessStep (prior next : DualWitnessCheckpoint) : Prop where
  priorAValid : prior.signatureAValid
  priorBValid : prior.signatureBValid
  nextAValid : next.signatureAValid
  nextBValid : next.signatureBValid
  enrollmentAValid : next.witnessA.enrollmentValid
  enrollmentBValid : next.witnessB.enrollmentValid
  sameSuccession : next.succession = prior.succession
  newSession : next.session ≠ prior.session
  exactNextSequence : next.sequence = prior.sequence + 1
  distinctWitnessIds : next.witnessA.witness ≠ next.witnessB.witness
  distinctKeyIds : next.witnessA.key ≠ next.witnessB.key
  distinctAdministrators : next.witnessA.administrator ≠ next.witnessB.administrator

theorem both_independent_witness_signatures_required
    {prior next : DualWitnessCheckpoint} (step : DualWitnessStep prior next) :
    next.signatureAValid ∧ next.signatureBValid ∧
      next.witnessA.enrollmentValid ∧ next.witnessB.enrollmentValid := by
  exact ⟨step.nextAValid, step.nextBValid, step.enrollmentAValid, step.enrollmentBValid⟩

theorem witness_identities_are_distinct
    {prior next : DualWitnessCheckpoint} (step : DualWitnessStep prior next) :
    next.witnessA.witness ≠ next.witnessB.witness := step.distinctWitnessIds

theorem witness_keys_are_distinct
    {prior next : DualWitnessCheckpoint} (step : DualWitnessStep prior next) :
    next.witnessA.key ≠ next.witnessB.key := step.distinctKeyIds

theorem administrator_domains_are_distinct
    {prior next : DualWitnessCheckpoint} (step : DualWitnessStep prior next) :
    next.witnessA.administrator ≠ next.witnessB.administrator :=
  step.distinctAdministrators

theorem dual_witness_highwater_increases
    {prior next : DualWitnessCheckpoint} (step : DualWitnessStep prior next) :
    prior.sequence < next.sequence := by
  rw [step.exactNextSequence]
  omega

theorem dual_witness_rejects_cross_session_rollback
    {prior next : DualWitnessCheckpoint} (step : DualWitnessStep prior next) :
    ¬ next.sequence ≤ prior.sequence := by
  rw [step.exactNextSequence]
  omega

theorem dual_witness_succession_is_preserved
    {prior next : DualWitnessCheckpoint} (step : DualWitnessStep prior next) :
    next.succession = prior.succession := step.sameSuccession

theorem every_successor_requires_a_new_session
    {prior next : DualWitnessCheckpoint} (step : DualWitnessStep prior next) :
    next.session ≠ prior.session := step.newSession

end CVD041
