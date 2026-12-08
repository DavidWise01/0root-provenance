import Std.Tactic
namespace CVD046

structure Entry where
  input : Nat
  output : Nat
  authorization : Nat

def append (journal : List Entry) (e : Entry) := journal ++ [e]
def fresh (journal : List Entry) (e : Entry) : Prop :=
  ∀ x ∈ journal, x.authorization ≠ e.authorization

theorem history_preserved (journal : List Entry) (e x : Entry)
    (h : x ∈ journal) : x ∈ append journal e := by
  exact List.mem_append.mpr (Or.inl h)

theorem observation_out_retained (journal : List Entry) (e : Entry) :
    e ∈ append journal e := by
  exact List.mem_append.mpr (Or.inr (by simp))

theorem consumed_authorization_not_fresh (journal : List Entry) (e : Entry) :
    ¬ fresh (append journal e) e := by
  intro h
  exact h e (observation_out_retained journal e) rfl

theorem journal_advances (journal : List Entry) (e : Entry) :
    (append journal e).length = journal.length + 1 := by
  simp [append]

def reconcile (observed expected : Entry) : Prop := observed = expected

theorem reconciliation_binds_both_boundaries {a b : Entry} (h : reconcile a b) :
    a.input = b.input ∧ a.output = b.output := by
  cases h
  exact ⟨rfl, rfl⟩
end CVD046
