import Ui.Core

/-! # To prove something of a screen -/

namespace Ui

/-- `parts [view, …] at h`: what somebody can have done with a screen, one case for each unmasked interactive element. -/
syntax "parts" "[" ident,* "]" "at" ident : tactic
macro_rules
  | `(tactic| parts [] at $h) => `(tactic| simp only [ui, List.mem_cons, List.not_mem_nil, or_false, false_or, exists_eq_or_imp, exists_eq_left, exists_false, and_false, false_and, Bool.false_eq_true,
      List.map_cons, List.map_nil, List.append_nil, List.nil_append, List.cons_append, List.isEmpty_nil, List.isEmpty_cons, ite_true, ite_false, true_and, and_true, reduceCtorEq, Option.some.injEq, exists_or, or_and_right, and_assoc, or_assoc,
      exists_and_left, exists_eq_left', Bool.not_true, Bool.not_false, Bool.or_false, Bool.false_or, Bool.or_true, Bool.true_or, or_true, true_or] at $h:ident)
  | `(tactic| parts [$ds,*] at $h) => `(tactic| simp only [ui, $[$ds:ident],*, List.mem_cons, List.not_mem_nil, or_false, false_or, exists_eq_or_imp, exists_eq_left, exists_false, and_false, false_and, Bool.false_eq_true,
      List.map_cons, List.map_nil, List.append_nil, List.nil_append, List.cons_append, List.isEmpty_nil, List.isEmpty_cons, ite_true, ite_false, true_and, and_true, reduceCtorEq, Option.some.injEq, exists_or, or_and_right, and_assoc, or_assoc,
      exists_and_left, exists_eq_left', Bool.not_true, Bool.not_false, Bool.or_false, Bool.false_or, Bool.or_true, Bool.true_or, or_true, true_or] at $h:ident)

/-- `shown [view, …]`: that something can be read or acted on on a screen. -/
syntax "shown" "[" ident,* "]" : tactic
macro_rules
  | `(tactic| shown []) => `(tactic| simp [ui])
  | `(tactic| shown [$ds,*]) => `(tactic| simp [ui, $[$ds:ident],*])

end Ui
