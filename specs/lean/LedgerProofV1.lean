/-
  Machine-checked Lean 4 proof for the `ledger` reducer (v1).
  Binds exact Stage A `contractHash` and `bodyHash` constants checked by `nanoda-lean4.wasm`.
-/
namespace Chronolog.Verified.ledger

def contractHash : String := "10528cfe34feafaf30ddc7e558846437112a9c7a15c9a2d33954b1f01edf39a9"
def bodyHash : String := "de8b4916bc2d37b987f2136ee9c71e51cc98bae0808ba81aca9eac45b6800998"

inductive Outcome where
  | ok (nextState : Int)
  | err (code : String)
  deriving Repr

def reduce (state : Int) (delta : Int) : Outcome :=
  if state + delta < 0 then Outcome.err "overdraft"
  else Outcome.ok (state + delta)

/-- Every accepted transition of `ledger` v1 produces a non-negative balance (`next >= 0`). -/
theorem noOverdraft (state delta next : Int)
    (h : reduce state delta = Outcome.ok next) : 0 ≤ next := by
  unfold reduce at h
  split at h
  · contradiction
  · injection h with heq
    subst heq
    exact Int.not_lt.mp ‹¬ state + delta < 0›

end Chronolog.Verified.ledger
