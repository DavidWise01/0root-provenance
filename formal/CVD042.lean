import Std.Tactic
namespace CVD042
structure Epoch where
  number : Nat
  digest : Nat
  predecessor : Nat
  keyA : Nat
  keyB : Nat
structure Rotation (old next : Epoch) (approvalA approvalB : Prop) : Prop where
  exactNext : next.number = old.number + 1
  linked : next.predecessor = old.digest
  distinct : next.keyA ≠ next.keyB
  approvedA : approvalA
  approvedB : approvalB

theorem rollback_rejected {old next : Epoch} {approvalA approvalB : Prop} (h : Rotation old next approvalA approvalB) :
    old.number < next.number := by
  rw [h.exactNext]
  omega

theorem exact_ancestry {old next : Epoch} {approvalA approvalB : Prop} (h : Rotation old next approvalA approvalB) :
    next.predecessor = old.digest := h.linked

theorem both_approvals {old next : Epoch} {approvalA approvalB : Prop} (h : Rotation old next approvalA approvalB) :
    approvalA ∧ approvalB := ⟨h.approvedA, h.approvedB⟩

theorem stale_epoch_not_current {old next : Epoch} {approvalA approvalB : Prop} (h : Rotation old next approvalA approvalB) :
    old.number ≠ next.number := by
  rw [h.exactNext]
  omega
end CVD042
