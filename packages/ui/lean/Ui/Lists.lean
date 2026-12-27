/-! # Functions on lists and texts with native versions in a browser (`packages/ui/src/native.ts`), which a test compares with these -/

namespace Ui

private def among (q : List UInt8) : List UInt8 → Bool
  | [] => q.isEmpty
  | b :: bs => q.isPrefixOf (b :: bs) || among q bs
/-- Whether `q` stands somewhere in `s`, by their bytes. -/
def holds (s q : String) : Bool := among q.toByteArray.data.toList s.toByteArray.data.toList

private def before : List UInt8 → List UInt8 → Bool
  | [], _ => true
  | _ :: _, [] => false
  | a :: as, b :: bs => if a = b then before as bs else decide (a.toNat < b.toNat)
/-- The order of two texts by their bytes; the same comes before itself. -/
def upTo (a b : String) : Bool := before a.toByteArray.data.toList b.toByteArray.data.toList

private def put {A : Type} (le : A → A → Bool) (a : A) : List A → List A
  | [] => [a]
  | b :: bs => if le a b then a :: b :: bs else b :: put le a bs
/-- Sorts, and leaves what is as good in the order that it was in. -/
def sorted {A : Type} (le : A → A → Bool) (xs : List A) : List A := xs.foldr (put le) []

private theorem mem_put {A : Type} {le : A → A → Bool} {a x : A} : ∀ {xs : List A}, x ∈ put le a xs ↔ x = a ∨ x ∈ xs
  | [] => by simp [put]
  | b :: bs => by
    simp only [put]
    split
    · simp
    · simp only [List.mem_cons, mem_put (xs := bs)]
      constructor <;> rintro (h | h | h) <;> simp [h]
theorem mem_sorted {A : Type} {le : A → A → Bool} {x : A} {xs : List A} : x ∈ sorted le xs ↔ x ∈ xs := by
  induction xs with
  | nil => simp [sorted]
  | cons a xs ih => simp only [sorted, List.foldr_cons, List.mem_cons] at ih ⊢; rw [mem_put, ih]

end Ui
