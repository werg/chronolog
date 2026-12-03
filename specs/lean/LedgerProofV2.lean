/-
  Machine-checked Lean 4 proof for the `ledger` reducer (v2 — same contract, revised body).
  Demonstrates that revising an implementation while preserving `contractHash` satisfies
  an existing immutable `$seals.specs` Lean contract seal.
-/
namespace Chronolog.Verified.ledger

def contractHash : String := "10528cfe34feafaf30ddc7e558846437112a9c7a15c9a2d33954b1f01edf39a9"
def bodyHash : String := "6c2e72c1a281e09d4ac0f0f25c42e0dd2b03b18cc7503295a90e3ac5e23c019e"

inductive Outcome where
  | ok (nextState : Int)
  | err (code : String)
  deriving Repr

def reduce (state : Int) (delta : Int) : Outcome :=
  let next := state + delta
  if next < 0 then Outcome.err "insufficient_funds"
  else Outcome.ok next

/-- Every accepted transition of `ledger` v2 produces a non-negative balance (`next >= 0`). -/
theorem noOverdraft (state delta next : Int)
    (h : reduce state delta = Outcome.ok next) : 0 ≤ next := by
  unfold reduce at h
  dsimp only at h
  split at h
  · contradiction
  · injection h with heq
    subst heq
    exact Int.not_lt.mp ‹¬ state + delta < 0›

end Chronolog.Verified.ledger
