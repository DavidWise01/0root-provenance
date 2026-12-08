import Std.Tactic
namespace CVD042
structure Epoch where
  number : Nat
  digest : Nat
  predecessor : Nat
  keyA : Nat
  keyB : Nat
structure Rotation (old next : Epoch) : Prop where
  exactNext : next.number = old.number + 1
  linked : next.predecessor = old.digest
  distinct : next.keyA ≠ next.keyB
  approvalA : Prop
  approvalB : Prop
  approvedA : approvalA
  approvedB : approvalB

theorem rollback_rejected {old next : Epoch} (h : Rotation old next) :
    old.number < next.number := by
  rw [h.exactNext]
  omega

theorem exact_ancestry {old next : Epoch} (h : Rotation old next) :
    next.predecessor = old.digest := h.linked

theorem both_approvals {old next : Epoch} (h : Rotation old next) :
    h.approvalA ∧ h.approvalB := ⟨h.approvedA, h.approvedB⟩

theorem stale_epoch_not_current {old next : Epoch} (h : Rotation old next) :
    old.number ≠ next.number := by
  rw [h.exactNext]
  omega
end CVD042
