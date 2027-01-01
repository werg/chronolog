import Mathlib.Data.Finset.Card
import Mathlib.Order.Interval.Finset.Nat
/-! What the comparison of two ways to run rests on, without the Rust: sets of people, and how many of them sit where. -/
namespace Coalitions
open scoped Classical

/-- How many of a list aren't in `o`, counted as often as they stand there. -/
noncomputable def out {α : Type} (o : List α) : List α → Nat
  | [] => 0
  | x :: l => (if x ∈ o then 0 else 1) + out o l
theorem out_none {α : Type} (o : List α) : out o [] = 0 := by simp [out]
theorem out_in {α : Type} {o : List α} {x : α} (l : List α) (h : x ∈ o) : out o (x :: l) = 0 + out o l := by simp [out, h]
theorem out_not {α : Type} {o : List α} {x : α} (l : List α) (h : x ∉ o) : out o (x :: l) = 1 + out o l := by simp [out, h]
theorem out_is {α : Type} (o : List α) : ∀ l : List α, l.Nodup → out o l = (l.toFinset \ o.toFinset).card
  | [], _ => by simp [out]
  | x :: l, h => by
    have h' := List.nodup_cons.1 h
    have ih := out_is o l h'.2
    by_cases m : x ∈ o
    · have e : (x :: l).toFinset \ o.toFinset = l.toFinset \ o.toFinset := by
        ext y; simp only [Finset.mem_sdiff, List.mem_toFinset, List.mem_cons]
        constructor
        · rintro ⟨rfl | a, b⟩
          · exact absurd m b
          · exact ⟨a, b⟩
        · rintro ⟨a, b⟩; exact ⟨Or.inr a, b⟩
      rw [out_in l m, e, ← ih, Nat.zero_add]
    · have e : (x :: l).toFinset \ o.toFinset = insert x (l.toFinset \ o.toFinset) := by
        ext y; simp only [Finset.mem_sdiff, List.mem_toFinset, List.mem_cons, Finset.mem_insert]
        constructor
        · rintro ⟨rfl | a, b⟩
          · exact Or.inl rfl
          · exact Or.inr ⟨a, b⟩
        · rintro (rfl | ⟨a, b⟩)
          · exact ⟨Or.inl rfl, m⟩
          · exact ⟨Or.inr a, b⟩
      have n : x ∉ l.toFinset \ o.toFinset := by simp [h'.1]
      rw [out_not l m, e, Finset.card_insert_of_notMem n, ← ih, Nat.add_comm]

/-- So many of `s` are in `C`. -/
noncomputable def held {α : Type} (s : Finset α) (C : α → Prop) : Nat := (s.filter C).card
theorem held_all {α : Type} (s : Finset α) : held s (fun _ => True) = s.card := by simp [held]
theorem held_none {α : Type} (s : Finset α) : held s (fun _ => False) = 0 := by simp [held]
theorem held_le {α : Type} (s : Finset α) (C : α → Prop) : held s C ≤ s.card := Finset.card_filter_le _ _

theorem held_is {α : Type} {s t : Finset α} {C : α → Prop} (h : ∀ x, x ∈ s ∧ C x ↔ x ∈ t) : held s C = t.card := by
  rw [held]; congr 1; ext x; rw [Finset.mem_filter]; exact h x
theorem held_in {α : Type} {s t : Finset α} {C : α → Prop} (h : ∀ x, x ∈ s → C x → x ∈ t) : held s C ≤ t.card := by
  rw [held]; apply Finset.card_le_card; intro x m
  have m := Finset.mem_filter.1 m
  exact h x m.1 m.2

/-- Whoever is held among `a` is held among `b`, or isn't in `b`. -/
theorem held_over {α : Type} (a b : Finset α) (C : α → Prop) : held a C ≤ held b C + (a \ b).card := by
  have sub : held a C ≤ (b.filter C ∪ (a \ b)).card := held_in (fun x m c => by
    by_cases n : x ∈ b
    · exact Finset.mem_union_left _ (Finset.mem_filter.2 ⟨n, c⟩)
    · exact Finset.mem_union_right _ (Finset.mem_sdiff.2 ⟨m, n⟩))
  exact Nat.le_trans sub (Finset.card_union_le _ _)

/-- And there are `k` of `a` of whom no more than that are in `b`. -/
theorem worst {α : Type} (a b : Finset α) {k : Nat} (h : k ≤ a.card) : ∃ C : α → Prop, held a C = k ∧ held b C ≤ k - (a \ b).card := by
  by_cases l : k ≤ (a \ b).card
  · obtain ⟨t, sub, c⟩ := Finset.exists_subset_card_eq l
    refine ⟨fun x => x ∈ t, ?_, ?_⟩
    · rw [← c]
      exact held_is (fun x => ⟨fun m => m.2, fun m => ⟨(Finset.mem_sdiff.1 (sub m)).1, m⟩⟩)
    · have none_ : held b (fun x => x ∈ t) ≤ (∅ : Finset α).card :=
        held_in (fun x m n => absurd m (Finset.mem_sdiff.1 (sub n)).2)
      rw [Finset.card_empty] at none_
      exact Nat.le_trans none_ (Nat.zero_le _)
  · have parts : (a \ b).card + (a ∩ b).card = a.card := Finset.card_sdiff_add_card_inter a b
    obtain ⟨t, sub, c⟩ := Finset.exists_subset_card_eq (show k - (a \ b).card ≤ (a ∩ b).card by omega)
    have apart : Disjoint (a \ b) t := by
      rw [Finset.disjoint_left]
      exact fun x m n => (Finset.mem_sdiff.1 m).2 (Finset.mem_inter.1 (sub n)).2
    have size : ((a \ b) ∪ t).card = k := by rw [Finset.card_union_of_disjoint apart, c]; omega
    refine ⟨fun x => x ∈ (a \ b) ∪ t, ?_, ?_⟩
    · rw [← size]
      refine held_is (fun x => ⟨fun m => m.2, fun m => ⟨?_, m⟩⟩)
      rcases Finset.mem_union.1 m with m | m
      · exact (Finset.mem_sdiff.1 m).1
      · exact (Finset.mem_inter.1 (sub m)).1
    · rw [← c]
      refine held_in (fun x m n => ?_)
      rcases Finset.mem_union.1 n with n | n
      · exact absurd m (Finset.mem_sdiff.1 n).2
      · exact n

theorem first_but [DecidableEq Nat] (n m : Nat) : (Finset.range n \ Finset.range m).card ≤ n - m := by
  have sub : Finset.range n \ Finset.range m ⊆ Finset.Ico m n := by
    intro x h
    have h := Finset.mem_sdiff.1 h
    have a := Finset.mem_range.1 h.1
    have b : ¬ x < m := fun c => h.2 (Finset.mem_range.2 c)
    exact Finset.mem_Ico.2 ⟨by omega, a⟩
  have := Finset.card_le_card sub
  rwa [Nat.card_Ico] at this
/-- With numbers compared as `held_over` does it. -/
theorem held_first (n m : Nat) (C : Nat → Prop) : held (Finset.range n) C ≤ held (Finset.range m) C + (n - m) :=
  Nat.le_trans (held_over (Finset.range n) (Finset.range m) C) (Nat.add_le_add_left (@first_but (fun a b => Classical.propDecidable (a = b)) n m) _)
/-- The last `k` of `n` places. -/
theorem last_of {n k : Nat} (h : k ≤ n) : held (Finset.range n) (fun i => n - k ≤ i ∧ i < n) = k := by
  have e : held (Finset.range n) (fun i => n - k ≤ i ∧ i < n) = (Finset.Ico (n - k) n).card :=
    held_is (fun x => ⟨fun m => Finset.mem_Ico.2 m.2, fun m => ⟨Finset.mem_range.2 (Finset.mem_Ico.1 m).2, Finset.mem_Ico.1 m⟩⟩)
  rw [e, Nat.card_Ico]; omega
theorem last_in (n k m : Nat) : held (Finset.range m) (fun i => n - k ≤ i ∧ i < n) ≤ min m n - (n - k) := by
  have e : held (Finset.range m) (fun i => n - k ≤ i ∧ i < n) ≤ (Finset.Ico (n - k) (min m n)).card :=
    held_in (fun x m c => Finset.mem_Ico.2 ⟨c.1, by have := Finset.mem_range.1 m; omega⟩)
  rwa [Nat.card_Ico] at e

#print axioms out_is
#print axioms held_over
#print axioms held_first
#print axioms worst
#print axioms last_in
end Coalitions
