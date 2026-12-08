import Std.Tactic
namespace CVD043

structure State where
  epoch : Nat
  enrollmentDigest : Nat
  receiptSequence : Nat
  keyA : Nat
  keyB : Nat

structure Admission (old next : State) (claimedEpoch signerA signerB : Nat) : Prop where
  currentEpoch : claimedEpoch = old.epoch
  currentA : signerA = old.keyA
  currentB : signerB = old.keyB
  preserveEpoch : next.epoch = old.epoch
  preserveDigest : next.enrollmentDigest = old.enrollmentDigest
  preserveA : next.keyA = old.keyA
  preserveB : next.keyB = old.keyB
  advanceReceipt : next.receiptSequence = old.receiptSequence + 1

structure Rotation (old next : State) : Prop where
  advanceEpoch : next.epoch = old.epoch + 1
  preserveReceipt : next.receiptSequence = old.receiptSequence

theorem stale_epoch_denied {old next : State} {e a b : Nat}
    (h : Admission old next e a b) : ¬ e < old.epoch := by
  rw [h.currentEpoch]
  omega

theorem noncurrent_key_denied {old next : State} {e a b : Nat}
    (h : Admission old next e a b) : a = old.keyA ∧ b = old.keyB :=
  ⟨h.currentA, h.currentB⟩

theorem admission_preserves_enrollment {old next : State} {e a b : Nat}
    (h : Admission old next e a b) :
    next.epoch = old.epoch ∧ next.enrollmentDigest = old.enrollmentDigest :=
  ⟨h.preserveEpoch, h.preserveDigest⟩

theorem rotation_invalidates_prior_epoch {old next after : State} {e a b : Nat}
    (r : Rotation old next) (h : Admission next after e a b) :
    e ≠ old.epoch := by
  rw [h.currentEpoch, r.advanceEpoch]
  omega

theorem receipt_sequence_advances {old next : State} {e a b : Nat}
    (h : Admission old next e a b) : old.receiptSequence < next.receiptSequence := by
  rw [h.advanceReceipt]
  omega
end CVD043
