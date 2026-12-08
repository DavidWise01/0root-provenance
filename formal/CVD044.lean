import Std.Tactic
namespace CVD044
structure Commitment where
  revision : Nat
  digest : Nat
  epoch : Nat
  receipt : Nat

structure Admission (candidate retained : Commitment) (signed : Prop) : Prop where
  authenticated : signed
  exactRevision : candidate.revision = retained.revision
  exactDigest : candidate.digest = retained.digest
  exactEpoch : candidate.epoch = retained.epoch
  exactReceipt : candidate.receipt = retained.receipt

theorem stale_snapshot_denied {c r : Commitment} {s : Prop}
    (h : Admission c r s) : ¬ c.revision < r.revision := by
  rw [h.exactRevision]
  omega

theorem conflicting_digest_denied {c r : Commitment} {s : Prop}
    (h : Admission c r s) : c.digest = r.digest := h.exactDigest

theorem both_highwaters_bound {c r : Commitment} {s : Prop}
    (h : Admission c r s) : c.epoch = r.epoch ∧ c.receipt = r.receipt :=
  ⟨h.exactEpoch, h.exactReceipt⟩

theorem signature_required {c r : Commitment} {s : Prop}
    (h : Admission c r s) : s := h.authenticated

structure Advance (old next : Commitment) : Prop where
  revision : next.revision = old.revision + 1
  epochMonotonic : old.epoch ≤ next.epoch
  receiptMonotonic : old.receipt ≤ next.receipt

theorem advancement_monotonic {old next : Commitment} (h : Advance old next) :
    old.revision < next.revision ∧ old.epoch ≤ next.epoch ∧ old.receipt ≤ next.receipt := by
  exact ⟨by rw [h.revision]; omega, h.epochMonotonic, h.receiptMonotonic⟩
end CVD044
