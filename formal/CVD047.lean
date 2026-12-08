import Std.Tactic
namespace CVD047
structure Observation where
  before : Nat
  after : Nat
  ordinal : Nat

structure Transition (old next : Observation) : Prop where
  linked : next.before = old.after
  advanced : next.ordinal = old.ordinal + 1
  changed : next.before ≠ next.after

theorem exact_input {old next : Observation} (h : Transition old next) :
    next.before = old.after := h.linked

theorem strict_ordinal {old next : Observation} (h : Transition old next) :
    old.ordinal < next.ordinal := by
  rw [h.advanced]
  omega

theorem output_differs {old next : Observation} (h : Transition old next) :
    next.after ≠ old.after := by
  intro eq
  exact h.changed (h.linked.trans eq.symm)

def Observed (intended readback : Observation) : Prop := intended = readback

theorem readback_binds_output {a b : Observation} (h : Observed a b) :
    a.after = b.after := by
  cases h
  rfl
end CVD047
