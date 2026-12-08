import Std.Tactic
namespace CVD045
structure Head where
  revision : Nat
  digest : Nat
structure Consume (old next : Head) (expected : Nat) : Prop where
  exactPrior : expected = old.digest
  increment : next.revision = old.revision + 1
  changed : next.digest ≠ old.digest

theorem consumed_predecessor_not_current {old next : Head} {expected : Nat}
    (h : Consume old next expected) : expected ≠ next.digest := by
  rw [h.exactPrior]
  exact Ne.symm h.changed

theorem strict_revision {old next : Head} {expected : Nat}
    (h : Consume old next expected) : old.revision < next.revision := by
  rw [h.increment]
  omega

def recover (retained staged : Head) : Prop :=
  retained.revision = staged.revision ∧ retained.digest = staged.digest

theorem recovery_requires_exact_digest {r s : Head} (h : recover r s) :
    r.digest = s.digest := h.2

theorem stale_recovery_denied {r s : Head} (h : s.revision < r.revision) :
    ¬ recover r s := by
  intro hr
  have he := hr.1
  omega
end CVD045
