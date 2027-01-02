import Aeneas
import Runs
import Coalitions
/-!
Who can read a run's input, proved about the Rust itself: `Runs` is made from `src/`, all of it but the reader of text (`form.rs`, `wasm.rs`).

`canRead` says what a set of people can do in one way things may lie (`World`): who is who, and in which order each draw puts people into seats. `no_weaker_means` is that
the Rust says yes just when nobody can read under the one who couldn't under the other, however things lie. Everything else follows from it.

Not here: that whoever holds fewer than `k` shares learns nothing (that is the sharing's, `rust/private/shares`), and that a seat tells nobody what it holds, which nothing can show.
-/
open Aeneas Aeneas.Std Result Coalitions
namespace RunsProof

theorem ok_ {α : Type} {a : α} {p : α → Prop} (h : p a) : WP.spec (ok a) p := (WP.spec_ok a).2 h
theorem told {α : Type} {x : Result α} {a : α} {p : α → Prop} (e : x = ok a) (s : WP.spec x p) : p a := by
  rw [e] at s; exact (WP.spec_ok a).1 s
theorem ends {α : Type} {x : Result α} {p : α → Prop} (s : WP.spec x p) : ∃ a, x = ok a ∧ p a := by
  cases x with
  | ret a => exact ⟨a, rfl, (WP.spec_ok a).1 s⟩
  | vis i k => simp at s
  | div => simp at s
theorem yes {P : Prop} (p : P) : (true = true ↔ P) := ⟨fun _ => p, fun _ => rfl⟩
theorem no {P : Prop} (p : ¬ P) : (false = true ↔ P) := ⟨fun h => Bool.noConfusion h, fun h => absurd h p⟩
/-- The last step, whether `ok` still stands around it or not. -/
macro "by_it " t:term : tactic => `(tactic| first | exact $t | exact ok_ $t | simpa using $t)

/-! ## Few people -/

/-- Whom a `Few` names. -/
def of (f : runs.Few) : List runs.Id := f.ids.val.take f.len.val
theorem four (f : runs.Few) : f.ids.val.length = 4 := by simp
theorem of_len (f : runs.Few) : (of f).length = min f.len.val 4 := by rw [of, List.length_take, four]
theorem next (f : runs.Few) {i : Nat} (h : i < f.len.val) (h4 : i < 4) :
    (of f).drop i = f.ids.val[i]'(by rw [four]; exact h4) :: (of f).drop (i + 1) := by
  have l : i < (of f).length := by rw [of_len]; omega
  have e : (of f)[i] = f.ids.val[i]'(by rw [four]; exact h4) := by simp [of]
  rw [List.drop_eq_getElem_cons l, e]
theorem over (f : runs.Few) {i : Nat} (h : ¬ (i < f.len.val ∧ i < 4)) : (of f).drop i = [] := by
  apply List.drop_eq_nil_of_le; rw [of_len]; omega

theorem same_says (a b : runs.Id) : runs.same a b ⦃ r => r = true ↔ a = b ⦄ := by
  obtain ⟨a1, a2⟩ := a
  obtain ⟨b1, b2⟩ := b
  unfold runs.same
  by_cases h : a1 = b1
  · simp [h]
  · simp [h]

theorem has_says (f : runs.Few) (start : Usize) (x : runs.Id) : runs.has f start x ⦃ r => r = true ↔ x ∈ (of f).drop start.val ⦄ := by
  unfold runs.has runs.has_loop
  apply loop.spec_decr_nat (measure := fun (i : Usize) => 4 - i.val) (inv := fun (i : Usize) => x ∈ (of f).drop start.val ↔ x ∈ (of f).drop i.val)
  · intro i inv
    have inv : x ∈ (of f).drop start.val ↔ x ∈ (of f).drop i.val := inv
    simp only [runs.has_loop.body]
    split
    · rename_i h1
      have h1 : i.val < f.len.val := by scalar_tac
      split
      · rename_i h2
        have h2 : i.val < 4 := by scalar_tac
        rw [next f h1 h2, List.mem_cons] at inv
        step as ⟨y, hy⟩
        have ey : f.ids.val[i.val]'(by rw [four]; exact h2) = y := by rw [hy]
        rw [ey] at inv
        step with same_says as ⟨b, hb⟩
        split
        · rename_i t
          by_it (yes (inv.2 (Or.inl (hb.1 t).symm)))
        · rename_i t
          have n : ¬ x = y := fun e => t (hb.2 e.symm)
          step as ⟨j, hj⟩
          have go : (x ∈ (of f).drop start.val ↔ x ∈ (of f).drop j.val) ∧ 4 - j.val < 4 - i.val := by
            rw [hj]
            exact ⟨⟨fun m => (inv.1 m).resolve_left n, fun m => inv.2 (Or.inr m)⟩, by omega⟩
          by_it go
      · rename_i h2
        have h2 : ¬ i.val < 4 := by scalar_tac
        rw [over f (fun h => h2 h.2)] at inv
        by_it (no (fun m => absurd (inv.1 m) List.not_mem_nil))
    · rename_i h1
      have h1 : ¬ i.val < f.len.val := by scalar_tac
      rw [over f (fun h => h1 h.1)] at inv
      by_it (no (fun m => absurd (inv.1 m) List.not_mem_nil))
  · exact Iff.rfl

theorem distinct_says (f : runs.Few) : runs.distinct f ⦃ r => r = true ↔ (of f).Nodup ⦄ := by
  unfold runs.distinct runs.distinct_loop
  apply loop.spec_decr_nat (measure := fun (i : Usize) => 4 - i.val) (inv := fun (i : Usize) => (of f).Nodup ↔ ((of f).drop i.val).Nodup)
  · intro i inv
    have inv : (of f).Nodup ↔ ((of f).drop i.val).Nodup := inv
    simp only [runs.distinct_loop.body]
    split
    · rename_i h1
      have h1 : i.val < f.len.val := by scalar_tac
      split
      · rename_i h2
        have h2 : i.val < 4 := by scalar_tac
        rw [next f h1 h2, List.nodup_cons] at inv
        step as ⟨y, hy⟩
        have ey : f.ids.val[i.val]'(by rw [four]; exact h2) = y := by rw [hy]
        rw [ey] at inv
        step as ⟨j, hj⟩
        step with has_says as ⟨b, hb⟩
        rw [hj] at hb
        split
        · rename_i t
          by_it (no (fun n => (inv.1 n).1 (hb.1 t)))
        · rename_i t
          have n : ¬ y ∈ (of f).drop (i.val + 1) := fun m => t (hb.2 m)
          have go : ((of f).Nodup ↔ ((of f).drop j.val).Nodup) ∧ 4 - j.val < 4 - i.val := by
            rw [hj]
            exact ⟨⟨fun m => (inv.1 m).2, fun m => inv.2 ⟨n, m⟩⟩, by omega⟩
          by_it go
      · rename_i h2
        have h2 : ¬ i.val < 4 := by scalar_tac
        rw [over f (fun h => h2 h.2)] at inv
        by_it (yes (inv.2 List.nodup_nil))
    · rename_i h1
      have h1 : ¬ i.val < f.len.val := by scalar_tac
      rw [over f (fun h => h1 h.1)] at inv
      by_it (yes (inv.2 List.nodup_nil))
  · simp

theorem so_many_says (f : runs.Few) (least most : Usize) :
    runs.so_many f least most ⦃ r => r = true → least.val ≤ f.len.val ∧ f.len.val ≤ most.val ∧ (of f).Nodup ⦄ := by
  unfold runs.so_many
  split
  · rename_i h1
    have h1 : least.val ≤ f.len.val := by scalar_tac
    split
    · rename_i h2
      have h2 : f.len.val ≤ most.val := by scalar_tac
      exact WP.spec_mono (distinct_says f) (fun r hr t => ⟨h1, h2, hr.1 t⟩)
    · simp
  · simp

/-! ## Shapes -/

theorem seats_val : runs.shape.MOST_SEATS.val = 31 := by simp [runs.shape.MOST_SEATS]

structure Shaped (c d : Nat) (s : runs.shape.Shape) : Prop where
  some_ : 1 ≤ c
  c_ : s.c.val = c
  d_ : s.d.val = d
  k_ : s.k.val = c + 1
  n_ : s.n.val = 2 * c + 1 + d
  most : s.n.val ≤ 31
def ShapeSays (c d : Nat) : Option runs.shape.Shape → Prop
  | some s => Shaped c d s
  | none => c = 0 ∨ 31 < 2 * c + 1 + d
/-- It gives just what was asked for, or says that it can't be. -/
theorem shape_says (w : runs.shape.Withstand) : runs.shape.shape w ⦃ r => ShapeSays w.colluders.val w.dropouts.val r ⦄ := by
  have m := seats_val
  unfold runs.shape.shape
  split
  · rename_i h
    have h : w.colluders.val = 0 := by simp [h]
    exact ok_ (Or.inl h)
  rename_i h
  have h : w.colluders.val ≠ 0 := by scalar_tac
  split
  · rename_i g
    have g : runs.shape.MOST_SEATS.val < w.colluders.val := by scalar_tac
    exact ok_ (Or.inr (by omega))
  rename_i g
  have g : w.colluders.val ≤ runs.shape.MOST_SEATS.val := by scalar_tac
  split
  · rename_i e
    have e : runs.shape.MOST_SEATS.val < w.dropouts.val := by scalar_tac
    exact ok_ (Or.inr (by omega))
  rename_i e
  have e : w.dropouts.val ≤ runs.shape.MOST_SEATS.val := by scalar_tac
  rw [m] at g e
  step as ⟨a, ha⟩
  have ha : a.val = 2 * w.colluders.val := by first | simpa using ha | scalar_tac
  step as ⟨b, hb⟩
  have hb : b.val = a.val + 1 := by first | simpa using hb | scalar_tac
  step as ⟨n, hn⟩
  split
  · rename_i o
    have o : runs.shape.MOST_SEATS.val < n.val := by scalar_tac
    exact ok_ (Or.inr (by omega))
  rename_i o
  have o : n.val ≤ runs.shape.MOST_SEATS.val := by scalar_tac
  step as ⟨k, hk⟩
  have k' : k.val = w.colluders.val + 1 := by first | simpa using hk | scalar_tac
  have n' : n.val = 2 * w.colluders.val + 1 + w.dropouts.val := by omega
  have o' : n.val ≤ 31 := by omega
  by_it (Shaped.mk (Nat.pos_of_ne_zero h) rfl rfl k' n' o')

/-- **Never fewer than `c + 1` can read,** and with `d` away there are still the `2c + 1` who compute. -/
theorem enough_to_read {w : runs.shape.Withstand} {s : runs.shape.Shape} (h : runs.shape.shape w = ok (some s)) :
    w.colluders.val + 1 ≤ s.k.val ∧ s.k.val ≤ s.n.val ∧ 2 * w.colluders.val + 1 + w.dropouts.val ≤ s.n.val := by
  have t : Shaped w.colluders.val w.dropouts.val s := told (p := ShapeSays w.colluders.val w.dropouts.val) h (shape_says w)
  have := t.k_; have := t.n_; omega

theorem cap_says (k : U32) : runs.shape.provider_cap k ⦃ r => r.val = (k.val - 1) / 2 ⦄ := by
  unfold runs.shape.provider_cap
  split
  · rename_i h
    simp [h]
  · rename_i h
    have h : k.val ≠ 0 := by scalar_tac
    step as ⟨a, ha⟩
    have ha : a.val = k.val - 1 := by scalar_tac
    step as ⟨r, hr⟩
    have hr : r.val = a.val / 2 := by first | simpa using hr | scalar_tac
    omega
/-- **No two providers can read together,** if each has no more seats than that. -/
theorem two_providers {k r : U32} (h : runs.shape.provider_cap k = ok r) (pos : 1 ≤ k.val) : 2 * r.val < k.val := by
  have := told h (cap_says k)
  omega

/-! ## What a domain offers -/

/-- The offer withstands at least that. -/
def Covers (w : runs.shape.Withstand) (o : runs.shape.Offer) : Prop := w.colluders.val ≤ o.colluders.val ∧ w.dropouts.val ≤ o.dropouts.val
theorem covers_says (o : runs.shape.Offer) (w : runs.shape.Withstand) : runs.shape.covers o w ⦃ r => r = true ↔ Covers w o ⦄ := by
  unfold runs.shape.covers
  split
  · rename_i h
    have h : o.colluders.val < w.colluders.val := by scalar_tac
    exact ok_ (no (fun c => by have := c.1; omega))
  · rename_i h
    have h : w.colluders.val ≤ o.colluders.val := by scalar_tac
    have e : w.dropouts ≤ o.dropouts ↔ Covers w o := by
      constructor
      · intro t; exact ⟨h, by scalar_tac⟩
      · intro t; have := t.2; scalar_tac
    first | exact ok_ (decide_eq_true_iff.trans e) | exact decide_eq_true_iff.trans e | simpa using e

/-- What comes of looking for the first one. -/
def First (all : List runs.shape.Offer) (w : runs.shape.Withstand) : Option Usize → Prop
  | some i => (∃ o, all[i.val]? = some o ∧ Covers w o) ∧ ∀ (n : Nat) (o : runs.shape.Offer), n < i.val → all[n]? = some o → ¬ Covers w o
  | none => ∀ (n : Nat) (o : runs.shape.Offer), all[n]? = some o → ¬ Covers w o
theorem offered_says (all : Slice runs.shape.Offer) (w : runs.shape.Withstand) : runs.shape.offered all w ⦃ r => First all.val w r ⦄ := by
  unfold runs.shape.offered runs.shape.offered_loop
  apply loop.spec_decr_nat (measure := fun (i : Usize) => all.val.length - i.val)
    (inv := fun (i : Usize) => ∀ (n : Nat) (o : runs.shape.Offer), n < i.val → all.val[n]? = some o → ¬ Covers w o)
  · intro i inv
    have inv : ∀ (n : Nat) (o : runs.shape.Offer), n < i.val → all.val[n]? = some o → ¬ Covers w o := inv
    simp only [runs.shape.offered_loop.body]
    split
    · rename_i h
      have h : i.val < all.val.length := by scalar_tac
      step as ⟨x, hx⟩
      have ex : all.val[i.val]? = some x := by rw [List.getElem?_eq_getElem h, hx]
      step with covers_says as ⟨b, hb⟩
      split
      · rename_i t
        have found : First all.val w (some i) := ⟨⟨x, ex, hb.1 t⟩, inv⟩
        by_it found
      · rename_i t
        step as ⟨j, hj⟩
        have go : (∀ (n : Nat) (o : runs.shape.Offer), n < j.val → all.val[n]? = some o → ¬ Covers w o) ∧ all.val.length - j.val < all.val.length - i.val := by
          refine ⟨fun n o hn eo c => ?_, by omega⟩
          rcases Nat.lt_or_ge n i.val with l | l
          · exact inv n o l eo c
          · have en : n = i.val := by omega
            rw [en, ex] at eo
            exact t (hb.2 (by rw [Option.some.inj eo]; exact c))
        by_it go
    · rename_i h
      have h : ¬ i.val < all.val.length := by scalar_tac
      have nobody : First all.val w none := fun n o eo => inv n o (by have := (List.getElem?_eq_some_iff.1 eo).1; omega) eo
      by_it nobody
  · intro n o hn
    exact absurd hn (by simp)

/-- **Whoever takes an offer gets at least what they wanted.** -/
theorem offer_is_enough {all : Slice runs.shape.Offer} {w : runs.shape.Withstand} {i : Usize} (h : runs.shape.offered all w = ok (some i)) :
    ∃ o, all.val[i.val]? = some o ∧ Covers w o :=
  (told (p := First all.val w) h (offered_says all w)).1
/-- **Two whose wishes no offer tells apart take the same one.** So with one offer a request says nothing of the wish but that it was no greater. -/
theorem wish_hidden {all : Slice runs.shape.Offer} {v w : runs.shape.Withstand} (alike : ∀ o ∈ all.val, (Covers v o ↔ Covers w o)) :
    runs.shape.offered all v = runs.shape.offered all w := by
  obtain ⟨a, ea, ha⟩ := ends (offered_says all v)
  obtain ⟨b, eb, hb⟩ := ends (offered_says all w)
  have same : ∀ {n : Nat} {o : runs.shape.Offer}, all.val[n]? = some o → (Covers v o ↔ Covers w o) := fun e => alike _ (List.mem_of_getElem? e)
  rw [ea, eb]
  cases a with
  | none =>
    have ha : ∀ (n : Nat) (o : runs.shape.Offer), all.val[n]? = some o → ¬ Covers v o := ha
    cases b with
    | none => rfl
    | some j =>
      obtain ⟨⟨o, eo, c⟩, _⟩ : (∃ o, all.val[j.val]? = some o ∧ Covers w o) ∧ ∀ (n : Nat) (o : runs.shape.Offer), n < j.val → all.val[n]? = some o → ¬ Covers w o := hb
      exact absurd ((same eo).2 c) (ha _ _ eo)
  | some i =>
    obtain ⟨⟨o, eo, c⟩, before⟩ : (∃ o, all.val[i.val]? = some o ∧ Covers v o) ∧ ∀ (n : Nat) (o : runs.shape.Offer), n < i.val → all.val[n]? = some o → ¬ Covers v o := ha
    cases b with
    | none =>
      have hb : ∀ (n : Nat) (o : runs.shape.Offer), all.val[n]? = some o → ¬ Covers w o := hb
      exact absurd ((same eo).1 c) (hb _ _ eo)
    | some j =>
      obtain ⟨⟨p, ep, d⟩, sooner⟩ : (∃ o, all.val[j.val]? = some o ∧ Covers w o) ∧ ∀ (n : Nat) (o : runs.shape.Offer), n < j.val → all.val[n]? = some o → ¬ Covers w o := hb
      have e : i.val = j.val := by
        rcases Nat.lt_trichotomy i.val j.val with l | l | l
        · exact absurd ((same eo).1 c) (sooner _ _ l eo)
        · exact l
        · exact absurd ((same ep).2 d) (before _ _ l ep)
      rw [UScalar.eq_of_val_eq e]

theorem is_that_says (o : runs.shape.Offer) (s : runs.shape.Shape) (redos : U32) :
    runs.shape.is_that o s redos ⦃ r => r = true → o.colluders = s.c ∧ o.dropouts = s.d ∧ o.redos = redos ⦄ := by
  unfold runs.shape.is_that
  by_cases a : o.colluders = s.c
  · by_cases b : o.dropouts = s.d
    · simp [a, b]
    · simp [a, b]
  · simp [a]
theorem on_offer_says (all : Slice runs.shape.Offer) (s : runs.shape.Shape) (redos : U32) :
    runs.shape.on_offer all s redos ⦃ r => r = true → ∃ o ∈ all.val, o.colluders = s.c ∧ o.dropouts = s.d ∧ o.redos = redos ⦄ := by
  unfold runs.shape.on_offer runs.shape.on_offer_loop
  apply loop.spec_decr_nat (measure := fun (i : Usize) => all.val.length - i.val) (inv := fun (_ : Usize) => True)
  · intro i _
    simp only [runs.shape.on_offer_loop.body]
    split
    · rename_i h
      have h : i.val < all.val.length := by scalar_tac
      step as ⟨x, hx⟩
      have m : x ∈ all.val := by rw [hx]; exact List.getElem_mem _
      step with is_that_says as ⟨b, hb⟩
      split
      · rename_i t
        by_it (fun _ => ⟨x, m, hb t⟩)
      · step as ⟨j, hj⟩
        first | omega | exact ⟨trivial, by omega⟩
    · by_it (fun (t : false = true) => Bool.noConfusion t)
  · trivial
/-- **A domain with offers takes nothing else,** so no request there shows more than which one it is. -/
theorem nothing_else {all : Slice runs.shape.Offer} {s : runs.shape.Shape} {redos : U32} (h : runs.shape.on_offer all s redos = ok true) :
    ∃ o ∈ all.val, o.colluders = s.c ∧ o.dropouts = s.d ∧ o.redos = redos := told h (on_offer_says all s redos) rfl

/-! ## Who can read -/
open scoped Classical

/-- One way things may lie. `who`: who has an id. `seat`: whom the draw `j` of a pool or an epoch puts where. Nobody has two ids, nor two seats in one draw. -/
structure World where
  People : Type
  who : runs.Id → People
  one : Function.Injective who
  seat : runs.readers.Source → Nat → Nat → People
  apart : ∀ s j, Function.Injective (seat s j)

/-- The people in `C`, working together, can read. -/
def canRead (w : World) (C : w.People → Prop) : runs.readers.Readers → Prop
  | .Nobody => False
  | .Named f k => k.val ≤ held (of f).toFinset (fun i => C (w.who i))
  | .Seats s n k r => ∃ j, j ≤ r.val ∧ k.val ≤ held (Finset.range n.val) (fun i => C (w.seat s j i))

/-- It names whom it says it does, and some of them are needed. -/
def Sound : runs.readers.Readers → Prop
  | .Nobody => True
  | .Named f k => (of f).Nodup ∧ 1 ≤ k.val ∧ k.val ≤ (of f).length
  | .Seats _ n k _ => 1 ≤ k.val ∧ k.val ≤ n.val

/-- What the Rust compares. -/
def Fits : runs.readers.Readers → runs.readers.Readers → Prop
  | .Nobody, _ => True
  | .Named f k, .Named g l => out (of g) (of f) + l.val ≤ k.val
  | .Seats s n k r, .Seats t m l q => s = t ∧ r.val ≤ q.val ∧ (n.val - m.val) + l.val ≤ k.val
  | _, _ => False

theorem fits_in_says (f g : runs.Few) (spare : U32) : runs.readers.fits_in f g spare ⦃ r => r = true ↔ out (of g) (of f) ≤ spare.val ⦄ := by
  unfold runs.readers.fits_in runs.readers.fits_in_loop
  apply loop.spec_decr_nat (measure := fun (p : U32 × Usize) => 4 - p.2.val)
    (inv := fun (p : U32 × Usize) => out (of g) (of f) ≤ spare.val ↔ out (of g) ((of f).drop p.2.val) ≤ p.1.val)
  · rintro ⟨left, i⟩ inv
    have inv : out (of g) (of f) ≤ spare.val ↔ out (of g) ((of f).drop i.val) ≤ left.val := inv
    simp only [runs.readers.fits_in_loop.body]
    split
    · rename_i h1
      have h1 : i.val < f.len.val := by scalar_tac
      split
      · rename_i h2
        have h2 : i.val < 4 := by scalar_tac
        rw [next f h1 h2] at inv
        step as ⟨y, hy⟩
        have ey : f.ids.val[i.val]'(by rw [four]; exact h2) = y := by rw [hy]
        rw [ey] at inv
        step with has_says as ⟨b, hb⟩
        have hb : b = true ↔ y ∈ of g := by simpa using hb
        have one_says : (if b then ok 0#u32 else ok 1#u32) ⦃ (o : U32) => out (of g) (y :: (of f).drop (i.val + 1)) = o.val + out (of g) ((of f).drop (i.val + 1)) ⦄ := by
          split
          · rename_i t; exact ok_ (by have := out_in ((of f).drop (i.val + 1)) (hb.1 t); simpa using this)
          · rename_i t; exact ok_ (by have := out_not ((of f).drop (i.val + 1)) (fun m => t (hb.2 m)); simpa using this)
        step with one_says as ⟨o, ho⟩
        rw [ho] at inv
        split
        · rename_i lt
          have lt : left.val < o.val := by scalar_tac
          by_it (no (fun m => by have := inv.1 m; omega))
        · rename_i lt
          have lt : o.val ≤ left.val := by scalar_tac
          step as ⟨l, hl⟩
          have hl : l.val = left.val - o.val := by scalar_tac
          step as ⟨j, hj⟩
          have go : (out (of g) (of f) ≤ spare.val ↔ out (of g) ((of f).drop j.val) ≤ l.val) ∧ 4 - j.val < 4 - i.val := by
            rw [hj]
            exact ⟨⟨fun m => by have := inv.1 m; omega, fun m => inv.2 (by omega)⟩, by omega⟩
          by_it go
      · rename_i h2
        have h2 : ¬ i.val < 4 := by scalar_tac
        rw [over f (fun h => h2 h.2), out_none] at inv
        by_it (yes (inv.2 (Nat.zero_le _)))
    · rename_i h1
      have h1 : ¬ i.val < f.len.val := by scalar_tac
      rw [over f (fun h => h1 h.1), out_none] at inv
      by_it (yes (inv.2 (Nat.zero_le _)))
  · simp

theorem reaches_says (n k m l : U32) : runs.readers.reaches n k m l ⦃ r => r = true ↔ (n.val - m.val) + l.val ≤ k.val ⦄ := by
  unfold runs.readers.reaches
  split
  · rename_i h
    have h : k.val < l.val := by scalar_tac
    exact ok_ (no (by omega))
  rename_i h
  have h : l.val ≤ k.val := by scalar_tac
  step as ⟨s, hs⟩
  have hs : s.val = k.val - l.val := by scalar_tac
  split
  · rename_i g
    have g : n.val ≤ m.val := by scalar_tac
    by_it (yes (by omega))
  · rename_i g
    have g : m.val < n.val := by scalar_tac
    step as ⟨d, hd⟩
    have hd : d.val = n.val - m.val := by scalar_tac
    have e : d ≤ s ↔ (n.val - m.val) + l.val ≤ k.val := by
      constructor
      · intro t; have : d.val ≤ s.val := by scalar_tac
        omega
      · intro t; have : d.val ≤ s.val := by omega
        scalar_tac
    first | exact e | exact ok_ (decide_eq_true_iff.trans e) | exact decide_eq_true_iff.trans e | simpa using e

theorem same_source_says (a b : runs.readers.Source) : runs.readers.same_source a b ⦃ r => r = true ↔ a = b ⦄ := by
  unfold runs.readers.same_source
  cases a with
  | Short => cases b <;> simp
  | Steady => cases b <;> simp
  | Epoch x =>
    cases b with
    | Short => simp
    | Steady => simp
    | Epoch y => exact WP.spec_mono (same_says x y) (fun r hr => by rw [hr]; simp)

theorem no_weaker_says (a b : runs.readers.Readers) : runs.readers.no_weaker a b ⦃ r => r = true ↔ Fits a b ⦄ := by
  unfold runs.readers.no_weaker
  cases a with
  | Nobody => cases b <;> exact ok_ (yes True.intro)
  | Named f k =>
    cases b with
    | Nobody => exact ok_ (no (fun h => h))
    | Seats t m l q => exact ok_ (no (fun h => h))
    | Named g l =>
      simp only [Fits]
      split
      · rename_i h
        have h : k.val < l.val := by scalar_tac
        exact ok_ (no (by omega))
      · rename_i h
        have h : l.val ≤ k.val := by scalar_tac
        step as ⟨s, hs⟩
        have hs : s.val = k.val - l.val := by scalar_tac
        exact WP.spec_mono (fits_in_says f g s) (fun r hr => ⟨fun t => by have := hr.1 t; omega, fun t => hr.2 (by omega)⟩)
  | Seats s n k r =>
    cases b with
    | Nobody => exact ok_ (no (fun h => h))
    | Named g l => exact ok_ (no (fun h => h))
    | Seats t m l q =>
      simp only [Fits]
      step with same_source_says as ⟨e, he⟩
      split
      · rename_i c
        have c := he.1 c
        split
        · rename_i h
          have h : r.val ≤ q.val := by scalar_tac
          exact WP.spec_mono (reaches_says n k m l) (fun z hz => ⟨fun t => ⟨c, h, hz.1 t⟩, fun t => hz.2 t.2.2⟩)
        · rename_i h
          have h : ¬ r.val ≤ q.val := by scalar_tac
          by_it (no (fun t => h t.2.1))
      · rename_i c
        by_it (no (fun t => c (he.2 t.1)))

theorem keeps {a b : runs.readers.Readers} (h : Fits a b) (sa : Sound a) (w : World) (C : w.People → Prop) (can : canRead w C a) : canRead w C b := by
  cases a with
  | Nobody => exact False.elim can
  | Named f k =>
    cases b with
    | Nobody => exact False.elim h
    | Seats _ _ _ _ => exact False.elim h
    | Named g l =>
      have h : out (of g) (of f) + l.val ≤ k.val := h
      have can : k.val ≤ held (of f).toFinset (fun i => C (w.who i)) := can
      have o := held_over (of f).toFinset (of g).toFinset (fun i => C (w.who i))
      have e := out_is (of g) (of f) sa.1
      show l.val ≤ held (of g).toFinset (fun i => C (w.who i))
      omega
  | Seats s n k r =>
    cases b with
    | Nobody => exact False.elim h
    | Named _ _ => exact False.elim h
    | Seats t m l q =>
      obtain ⟨st, rq, h⟩ : s = t ∧ r.val ≤ q.val ∧ (n.val - m.val) + l.val ≤ k.val := h
      subst st
      obtain ⟨j, hj, can⟩ : ∃ j, j ≤ r.val ∧ k.val ≤ held (Finset.range n.val) (fun i => C (w.seat s j i)) := can
      have o := held_first n.val m.val (fun i => C (w.seat s j i))
      exact ⟨j, Nat.le_trans hj rq, by omega⟩

/-- Where everybody is somebody else: each id, and each place of each draw. -/
def apart_ : World where
  People := runs.Id ⊕ (runs.readers.Source × Nat × Nat)
  who := Sum.inl
  one := Sum.inl_injective
  seat s j i := Sum.inr (s, j, i)
  apart s j := by
    intro x y h
    simpa using h
def ids (C : runs.Id → Prop) : runs.Id ⊕ (runs.readers.Source × Nat × Nat) → Prop
  | .inl i => C i
  | .inr _ => False
def places (C : runs.readers.Source × Nat × Nat → Prop) : runs.Id ⊕ (runs.readers.Source × Nat × Nat) → Prop
  | .inl _ => False
  | .inr x => C x

theorem needs {a b : runs.readers.Readers} (sa : Sound a) (sb : Sound b) (h : ∀ (w : World) (C : w.People → Prop), canRead w C a → canRead w C b) : Fits a b := by
  cases a with
  | Nobody => cases b <;> exact True.intro
  | Named f k =>
    obtain ⟨nodup, k1, kl⟩ : (of f).Nodup ∧ 1 ≤ k.val ∧ k.val ≤ (of f).length := sa
    rw [← List.toFinset_card_of_nodup nodup] at kl
    cases b with
    | Nobody =>
      exact h apart_ (fun _ => True) (show k.val ≤ held (of f).toFinset (fun _ => True) by rw [held_all]; exact kl)
    | Seats t m l q =>
      have l1 : 1 ≤ l.val := sb.1
      have r := h apart_ (ids (fun _ => True))
        (show k.val ≤ held (of f).toFinset (fun _ => True) by rw [held_all]; exact kl)
      obtain ⟨j, _, r⟩ : ∃ j, j ≤ q.val ∧ l.val ≤ held (Finset.range m.val) (fun _ => False) := r
      rw [held_none] at r
      exact absurd r (by omega)
    | Named g l =>
      have l1 : 1 ≤ l.val := sb.2.1
      obtain ⟨C, all, few⟩ := worst (of f).toFinset (of g).toFinset kl
      have r := h apart_ (ids C)
        (show k.val ≤ held (of f).toFinset (fun i => C i) by exact Nat.le_of_eq all.symm)
      have r : l.val ≤ held (of g).toFinset (fun i => C i) := r
      have r := Nat.le_trans r few
      show out (of g) (of f) + l.val ≤ k.val
      rw [out_is _ _ nodup]; omega
  | Seats s n k r =>
    obtain ⟨k1, kn⟩ : 1 ≤ k.val ∧ k.val ≤ n.val := sa
    have full : k.val ≤ held (Finset.range n.val) (fun _ => True) := by rw [held_all, Finset.card_range]; exact kn
    cases b with
    | Nobody => exact h apart_ (fun _ => True) ⟨0, Nat.zero_le _, full⟩
    | Named g l =>
      have l1 : 1 ≤ l.val := sb.2.1
      have z := h apart_ (places (fun _ => True)) ⟨0, Nat.zero_le _, full⟩
      have z : l.val ≤ held (of g).toFinset (fun _ => False) := z
      rw [held_none] at z
      exact absurd z (by omega)
    | Seats t m l q =>
      have l1 : 1 ≤ l.val := sb.1
      -- Everybody of the last draw of the one source
      obtain ⟨j, hj, z⟩ : ∃ j, j ≤ q.val ∧ l.val ≤ held (Finset.range m.val) (fun _ => t = s ∧ j = r.val) :=
        h apart_ (places (fun x => x.1 = s ∧ x.2.1 = r.val)) ⟨r.val, Nat.le_refl _, by
          show k.val ≤ held (Finset.range n.val) (fun _ => s = s ∧ r.val = r.val)
          simpa using full⟩
      have both : t = s ∧ j = r.val := by
        apply Classical.byContradiction
        intro c
        have e : (fun _ : Nat => t = s ∧ j = r.val) = (fun _ => False) := by funext _; exact propext ⟨fun x => c x, False.elim⟩
        rw [e, held_none] at z
        omega
      -- The last `k` places
      obtain ⟨_, _, y⟩ : ∃ j, j ≤ q.val ∧ l.val ≤ held (Finset.range m.val) (fun i => n.val - k.val ≤ i ∧ i < n.val) :=
        h apart_ (places (fun x => n.val - k.val ≤ x.2.2 ∧ x.2.2 < n.val)) ⟨0, Nat.zero_le _,
          show k.val ≤ held (Finset.range n.val) (fun i => n.val - k.val ≤ i ∧ i < n.val) from Nat.le_of_eq (last_of kn).symm⟩
      have y := Nat.le_trans y (last_in n.val k.val m.val)
      have jr := both.2
      exact ⟨both.1.symm, by omega, by omega⟩

/-- **It means just that:** the Rust says yes exactly when, however things lie, whoever can read under `a` can under `b`. -/
theorem no_weaker_means {a b : runs.readers.Readers} (sa : Sound a) (sb : Sound b) :
    runs.readers.no_weaker a b ⦃ r => r = true ↔ ∀ (w : World) (C : w.People → Prop), canRead w C a → canRead w C b ⦄ :=
  WP.spec_mono (no_weaker_says a b) (fun _ hr => hr.trans ⟨fun h => keeps h sa, needs sa sb⟩)
theorem no_weaker_refl {a : runs.readers.Readers} (sa : Sound a) : runs.readers.no_weaker a a = ok true := by
  obtain ⟨r, e, hr⟩ := ends (no_weaker_means sa sa)
  rw [e, hr.2 (fun _ _ c => c)]
theorem no_weaker_trans {a b c : runs.readers.Readers} (sa : Sound a) (sb : Sound b) (sc : Sound c)
    (ab : runs.readers.no_weaker a b = ok true) (bc : runs.readers.no_weaker b c = ok true) : runs.readers.no_weaker a c = ok true := by
  obtain ⟨r, e, hr⟩ := ends (no_weaker_means sa sc)
  have x := (told ab (no_weaker_means sa sb)).1 rfl
  have y := (told bc (no_weaker_means sb sc)).1 rfl
  rw [e, hr.2 (fun w C can => y w C (x w C can))]

/-! ## Of a way to run -/

def source : runs.Class → runs.readers.Source
  | .Short => .Short
  | .Steady => .Steady
def Keepers (k : runs.Keepers) (R : runs.readers.Readers) : Prop :=
  ∃ n l : U32, R = .Seats (.Epoch k.epoch) n l 0#u32 ∧ n.val = 3 * k.f.val + 1 ∧ l.val = k.f.val + 1
/-- Who can read, for each way to run. -/
def Of : runs.Runs → runs.readers.Readers → Prop
  | .Trusted f, R => R = .Named f 1#u32
  | .Named f _, R => R = .Named f 2#u32
  | .Drawn s c _ q, R => R = .Seats (source c) s.n s.k q
  | .Own, R => R = .Nobody
  | .Task k, R => Keepers k R
  | .Strict k, R => Keepers k R

theorem keepers_says (k : runs.Keepers) : runs.readers.of_keepers k ⦃ R => Keepers k R ⦄ := by
  unfold runs.readers.of_keepers
  have small : k.f.val ≤ 255 := by scalar_tac
  step as ⟨f, hf⟩
  have hf : f.val = k.f.val := by first | exact hf | (rw [hf]; simp) | simpa using hf | scalar_tac
  step as ⟨a, ha⟩
  have ha : a.val = 3 * f.val := by first | simpa using ha | scalar_tac
  step as ⟨n, hn⟩
  step as ⟨l, hl⟩
  have n' : n.val = 3 * k.f.val + 1 := by omega
  have l' : l.val = k.f.val + 1 := by omega
  by_it (⟨n, l, rfl, n', l'⟩ : Keepers k _)
theorem readers_says (r : runs.Runs) : runs.readers.readers r ⦃ R => Of r R ⦄ := by
  unfold runs.readers.readers
  cases r with
  | Trusted f => exact ok_ rfl
  | Named f q => exact ok_ rfl
  | Drawn s c w q => cases c <;> exact ok_ rfl
  | Own => exact ok_ rfl
  | Task k => exact keepers_says k
  | Strict k => exact keepers_says k

theorem readers_are (r : runs.Runs) : runs.readers.readers r ⦃ R => runs.readers.readers r = ok R ∧ Of r R ⦄ := by
  obtain ⟨R, e, o⟩ := ends (readers_says r)
  rw [e]; exact ok_ ⟨rfl, o⟩

/-- What `valid` sees to. -/
def Good : runs.Runs → Prop
  | .Trusted f => 1 ≤ f.len.val ∧ f.len.val ≤ 4 ∧ (of f).Nodup
  | .Named f _ => 3 ≤ f.len.val ∧ f.len.val ≤ 3 ∧ (of f).Nodup
  | .Drawn s _ _ _ => s.k.val = s.c.val + 1 ∧ s.n.val = 2 * s.c.val + 1 + s.d.val
  | _ => True
theorem shaped_says (s : runs.shape.Shape) : runs.shaped s ⦃ r => r = true → s.k.val = s.c.val + 1 ∧ s.n.val = 2 * s.c.val + 1 + s.d.val ⦄ := by
  unfold runs.shaped
  apply WP.spec_bind (shape_says _)
  intro o ho
  cases o with
  | none => simp
  | some t =>
    have ho : Shaped s.c.val s.d.val t := ho
    have k := ho.k_
    have n := ho.n_
    simp only []
    split
    · rename_i e
      refine ok_ (fun h => ?_)
      have h : t.k = s.k := of_decide_eq_true h
      rw [← e, ← h]
      exact ⟨k, n⟩
    · simp
theorem kept_ends (k : runs.Keepers) : runs.kept k ⦃ b => b = b ⦄ := by
  unfold runs.kept
  split <;> simp
theorem valid_says (r : runs.Runs) : runs.valid r ⦃ v => v = true → Good r ⦄ := by
  unfold runs.valid
  cases r with
  | Trusted f => exact WP.spec_mono (so_many_says f _ _) (fun _ h t => by obtain ⟨x, y, z⟩ := h t; exact ⟨by scalar_tac, by scalar_tac, z⟩)
  | Named f q =>
    simp only []
    split
    · exact WP.spec_mono (so_many_says f _ _) (fun _ h t => by obtain ⟨x, y, z⟩ := h t; exact ⟨by scalar_tac, by scalar_tac, z⟩)
    · simp
  | Drawn s c w q =>
    simp only []
    split
    · split
      · exact WP.spec_mono (shaped_says s) (fun _ h t => h t)
      · simp
    · simp
  | Own => exact ok_ (fun _ => trivial)
  | Task k => exact WP.spec_mono (kept_ends k) (fun _ _ _ => trivial)
  | Strict k => exact WP.spec_mono (kept_ends k) (fun _ _ _ => trivial)

theorem sound {r : runs.Runs} {R : runs.readers.Readers} (v : Good r) (o : Of r R) : Sound R := by
  cases r with
  | Trusted f =>
    have o : R = .Named f 1#u32 := o
    have v : 1 ≤ f.len.val ∧ f.len.val ≤ 4 ∧ (of f).Nodup := v
    subst o
    have one : (1#u32 : U32).val = 1 := by simp
    refine ⟨v.2.2, ?_, ?_⟩
    · exact Nat.le_of_eq one.symm
    · rw [one, of_len]; omega
  | Named f q =>
    have o : R = .Named f 2#u32 := o
    have v : 3 ≤ f.len.val ∧ f.len.val ≤ 3 ∧ (of f).Nodup := v
    subst o
    have two : (2#u32 : U32).val = 2 := by simp
    refine ⟨v.2.2, ?_, ?_⟩
    · rw [two]; omega
    · rw [two, of_len]; omega
  | Drawn s c w q =>
    have o : R = .Seats (source c) s.n s.k q := o
    have v : s.k.val = s.c.val + 1 ∧ s.n.val = 2 * s.c.val + 1 + s.d.val := v
    subst o
    exact ⟨by omega, by omega⟩
  | Own =>
    have o : R = .Nobody := o
    subst o; trivial
  | Task k =>
    obtain ⟨n, l, o, hn, hl⟩ : Keepers k R := o
    subst o; exact ⟨by omega, by omega⟩
  | Strict k =>
    obtain ⟨n, l, o, hn, hl⟩ : Keepers k R := o
    subst o; exact ⟨by omega, by omega⟩

/-- Whoever can read the input of a run done as `r`. -/
def reads (w : World) (C : w.People → Prop) (r : runs.Runs) : Prop := ∃ R, runs.readers.readers r = ok R ∧ canRead w C R
/-- Nobody reads under `a` who couldn't under `b`. -/
def NoneNew (a b : runs.Runs) : Prop := ∀ (w : World) (C : w.People → Prop), reads w C a → reads w C b

theorem under_says (a b : runs.Runs) : runs.readers.under a b ⦃ r => r = true → NoneNew a b ∧ Good a ∧ Good b ⦄ := by
  unfold runs.readers.under
  step with valid_says as ⟨va, ha⟩
  split
  · rename_i ta
    have ga := ha ta
    step with valid_says as ⟨vb, hb⟩
    split
    · rename_i tb
      have gb := hb tb
      step with readers_are as ⟨A, ea, oa⟩
      step with readers_are as ⟨B, eb, ob⟩
      refine WP.spec_mono (no_weaker_means (sound ga oa) (sound gb ob)) (fun r hr t => ⟨?_, ga, gb⟩)
      rintro w C ⟨A', ea', can⟩
      have e : A = A' := told (p := fun x => A = x) ea' (by rw [ea]; exact ok_ rfl)
      subst e
      exact ⟨B, eb, hr.1 t w C can⟩
    · simp
  · simp

/-! ## What goes on, and what is sealed -/

/-- A redo, a replacement, a resharing or a child, as `may_follow` lets them be. -/
inductive Chain : runs.Runs → runs.Runs → Prop
  | start (r) : Chain r r
  | step {a b c} : Chain a b → runs.readers.may_follow b c = ok true → Chain a c

theorem spares_are (r : runs.Runs) : runs.readers.spares r ⦃ n => runs.readers.spares r = ok n ⦄ := by
  obtain ⟨n, e⟩ : ∃ n, runs.readers.spares r = ok n := by
    unfold runs.readers.spares
    cases r <;> exact ⟨_, rfl⟩
  rw [e]; exact ok_ rfl
theorem follow_says (a b : runs.Runs) : runs.readers.may_follow a b ⦃ r => r = true → NoneNew b a ⦄ := by
  unfold runs.readers.may_follow
  step with under_says as ⟨u, hu⟩
  split
  · rename_i t
    step with spares_are as ⟨n, _⟩
    step with spares_are as ⟨m, _⟩
    by_it (fun _ => (hu t).1)
  · simp
/-- **However often it goes on, nobody can read who couldn't at first.** -/
theorem always_kept {a b : runs.Runs} (h : Chain a b) : NoneNew b a := by
  induction h with
  | start => exact fun _ _ c => c
  | step _ s ih => exact fun w C c => ih w C (told s (follow_says _ _) rfl w C c)

theorem within_says (floor : Slice runs.Runs) (r : runs.Runs) : runs.readers.within floor r ⦃ y => y = true → ∃ f ∈ floor.val, NoneNew r f ⦄ := by
  unfold runs.readers.within runs.readers.within_loop
  apply loop.spec_decr_nat (measure := fun (i : Usize) => floor.val.length - i.val) (inv := fun (_ : Usize) => True)
  · intro i _
    simp only [runs.readers.within_loop.body]
    split
    · rename_i h
      have h : i.val < floor.val.length := by scalar_tac
      step as ⟨f, hf⟩
      have m : f ∈ floor.val := by rw [hf]; exact List.getElem_mem _
      step with under_says as ⟨b, hb⟩
      split
      · rename_i t
        by_it (fun _ => ⟨f, m, (hb t).1⟩)
      · step as ⟨j, hj⟩
        first | omega | exact ⟨trivial, by omega⟩
    · by_it (fun (t : false = true) => Bool.noConfusion t)
  · trivial
def Within (floor : Slice runs.Runs) (r : runs.Runs) (draft : runs.Id) : Option runs.readers.SealFor → Prop
  | some s => s.draft = draft ∧ ∃ f ∈ floor.val, NoneNew r f
  | none => True
theorem seal_says (floor : Slice runs.Runs) (r : runs.Runs) (draft : runs.Id) : runs.readers.seal_for floor r draft ⦃ o => Within floor r draft o ⦄ := by
  unfold runs.readers.seal_for
  step with within_says as ⟨b, hb⟩
  split
  · rename_i t
    by_it (⟨rfl, hb t⟩ : Within floor r draft (some ⟨draft⟩))
  · by_it (True.intro : Within floor r draft none)
/-- **Nothing is sealed below somebody's floor:** there is something to seal with only for that request, and only if nobody can read who couldn't under one of the ways they allow.
The floor goes in and doesn't come out, so no answer of anybody changes it. -/
theorem sealed_within {floor : Slice runs.Runs} {r : runs.Runs} {draft : runs.Id} {s : runs.readers.SealFor}
    (h : runs.readers.seal_for floor r draft = ok (some s)) : s.draft = draft ∧ ∃ f ∈ floor.val, NoneNew r f :=
  told (p := Within floor r draft) h (seal_says floor r draft)

/-- **A claim counts only in the mode that was asked for.** -/
theorem counts_says (r : runs.Runs) (m : runs.Mode) : runs.counts r m = ok true ↔
    (match r with | .Trusted _ => m = .Trusted | .Named _ _ => m = .Split | .Drawn _ _ _ _ => m = .Split | .Own => m = .Keyed | .Task _ => m = .Keyed | .Strict _ => m = .Strict) := by
  cases r <;> cases m <;> simp [runs.counts, Result.ok.injEq]

#print axioms shape_says
#print axioms enough_to_read
#print axioms two_providers
#print axioms offer_is_enough
#print axioms wish_hidden
#print axioms nothing_else
#print axioms no_weaker_means
#print axioms no_weaker_refl
#print axioms no_weaker_trans
#print axioms readers_says
#print axioms under_says
#print axioms always_kept
#print axioms sealed_within
#print axioms counts_says
end RunsProof
