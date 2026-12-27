/-
  Wasm-native proofs: what the bus says about the memory (Lean 4, core only, zero `sorry`).

  The machine (proofs/wasm-native/src/machine.rs) keeps every value in cells. An access pulls a cell's
  last value and time, `(cell, old, was)`, and pushes the new one, `(cell, new, now)`, with `was < now`
  (`Cpu::access`). The chip `cells` pushes `(cell, first, 0)` once for each cell that is used and pulls
  `(cell, last, time)` once (`cells`, with the chain that makes each cell come once). The bus argument
  shows that, with the verifier's boundary, everything pushed was pulled, as multisets: a list
  permutation here.

  Shown here: for each cell, if its accesses are ordered by the time they push, then every access reads
  what the one before it wrote (the first one the first value), and the cell's last value is what the
  last one wrote. That is, a balanced bus with times that only go up is a consistent memory history.

  What this file assumes and does not show:
  * the times of all accesses differ (every row has its own time by the chain of `STATE` tuples, and
    the accesses of a row add 0 to 15 to a multiple of 16), so the accesses of a cell can be ordered;
  * the bus argument gives multiset equality (products of fingerprints over GF(2^128), with the error of
    docs/WASM_NATIVE_SECURITY.md);
  * one push of a first value and one pull of a last value per cell (the chain of `cells`).
-/

namespace Chronolog.WasmNative

/-- An access to one cell: what it pulls (value, time) and what it pushes. -/
structure Access where
  readValue : Nat
  readTime : Nat
  writeValue : Nat
  writeTime : Nat

def Access.pull (a : Access) : Nat × Nat := (a.readValue, a.readTime)
def Access.push (a : Access) : Nat × Nat := (a.writeValue, a.writeTime)

/-- Newest first: every older access pushed at an earlier time. -/
def Newest : List Access → Prop
  | [] => True
  | a :: rest => (∀ b ∈ rest, b.writeTime < a.writeTime) ∧ Newest rest

/-- Each access reads what the next older one wrote, the oldest reads `first`, and `last` is what the
newest wrote (or `first` if there is no access). -/
def Consistent (first last : Nat × Nat) : List Access → Prop
  | [] => last = first
  | a :: rest => last = a.push ∧ Consistent first a.pull rest

theorem consistent_of_balanced (first : Nat × Nat) :
    ∀ (accesses : List Access) (last : Nat × Nat),
      Newest accesses →
      (∀ a ∈ accesses, a.readTime < a.writeTime) →
      List.Perm (first :: accesses.map Access.push) (last :: accesses.map Access.pull) →
      Consistent first last accesses
  | [], last, _, _, h => by
    have : first ∈ [last] := h.mem_iff.mp (List.mem_singleton_self first)
    simp at this
    exact this.symm
  | a :: rest, last, ⟨older, newest⟩, forward, h => by
    simp only [List.map_cons] at h
    -- The newest push is on the left; on the right only `last` can be it
    have swapped : List.Perm (a.push :: first :: rest.map Access.push)
        (last :: a.pull :: rest.map Access.pull) :=
      (List.Perm.swap first a.push _).trans h
    have here : a.push ∈ last :: a.pull :: rest.map Access.pull :=
      swapped.mem_iff.mp (List.mem_cons_self)
    have notPulled : a.push ∉ a.pull :: rest.map Access.pull := by
      intro m
      simp only [List.mem_cons, List.mem_map] at m
      rcases m with e | ⟨b, hb, e⟩
      · have : a.writeTime = a.readTime := congrArg Prod.snd e
        have := forward a List.mem_cons_self
        omega
      · have t : b.readTime = a.writeTime := congrArg Prod.snd e
        have r := forward b (List.mem_cons_of_mem a hb)
        have o := older b hb
        omega
    have isLast : last = a.push := by
      rcases List.mem_cons.mp here with e | e
      · exact e.symm
      · exact absurd e notPulled
    subst isLast
    have rest' := swapped.cons_inv
    exact ⟨rfl, consistent_of_balanced first rest a.pull newest
      (fun b hb => forward b (List.mem_cons_of_mem a hb)) rest'⟩

/-- The bus holds the tuples of all cells together; those of one cell are balanced by themselves. -/
theorem balanced_per_cell (pushed pulled : List (Nat × Nat × Nat)) (cell : Nat)
    (h : List.Perm pushed pulled) :
    List.Perm (pushed.filter (fun t => t.1 == cell)) (pulled.filter (fun t => t.1 == cell)) :=
  h.filter _

/-- An access that read a value nobody wrote: the bus doesn't balance. -/
example : ¬ List.Perm ((5, 0) :: [Access.push ⟨7, 0, 9, 16⟩]) ((9, 16) :: [Access.pull ⟨7, 0, 9, 16⟩]) := by
  intro h
  have := h.mem_iff.mp (List.mem_cons_self (a := ((5 : Nat), (0 : Nat))))
  simp [Access.pull] at this

end Chronolog.WasmNative
