import Ui.Core
import Ui.Read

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

/-- A text that stands in the source is safe if its letters are. -/
theorem safe_ofList {lines : Bool} (cs : List Char) (h : (cs.zip (' ' :: cs)).all (safeAfter lines) = true) : safe lines (String.ofList cs) = true := by
  rw [safe, String.toList_ofList, h]

open Lean Meta in
/-- `safeText`, `safeLines` and `safe` of a text in the source, if it is safe. `decide` shows the same, but takes the text apart byte by byte (`String.toList`), which can keep Lean busy for longer than all the rest of an app. -/
simproc safeLit (safe _ _) := fun e => do
  let_expr safe lines s := e | return .continue
  let some lit := (match ← whnfR s with | .lit (.strVal x) => some x | _ => none) | return .continue
  let some l := (match ← whnfR lines with | .const ``true _ => some true | .const ``false _ => some false | _ => none) | return .continue
  if !Ui.safe l lit then return .continue
  return .done { expr := mkConst ``true, proof? := mkApp3 (mkConst ``safe_ofList) (toExpr l) (toExpr lit.toList) (← mkEqRefl (mkConst ``true)) }

end Ui
