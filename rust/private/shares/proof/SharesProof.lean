import Aeneas
import GaloisRing
import Sharing
import ChronologShares
/-!
What the Rust gives, proved about the Rust itself: `ChronologShares` is made from `src`. Everything here holds for each of the three kinds of word that `src/word.rs` has,
since it is proved for any that is `Lawful`, and each of them is shown to be (`lawful64`, `lawful128`, `lawfulBits`).
-/
open Aeneas Aeneas.Std Result
open chronolog_shares
open Shares (Gal Apart lam through)
namespace SharesProof

/-- What a specification says, without it: it ended, and with this. -/
theorem ran {α : Type} {x : Result α} {p : α → Prop} (h : WP.spec x p) : ∃ y, x = ok y ∧ p y := by
  cases x <;> simp_all [WP.spec_ok, WP.spec_vis, WP.spec_div]
theorem spec_here {α : Type} {a : α} {p : α → Prop} (h : p a) : WP.spec (ok a) p := by rw [WP.spec_ok]; exact h
theorem told {α : Type} {x : Result α} {a : α} {p : α → Prop} (e : x = ok a) (s : WP.spec x p) : p a := by
  rw [e] at s; simpa using s
theorem spec_of {α : Type} {x : Result α} {p : α → Prop} (h : ∃ y, x = ok y ∧ p y) : WP.spec x p := by
  obtain ⟨y, e, k⟩ := h
  rw [e]; simpa using k
/-- If a chain of steps ended well, the first step did. -/
theorem step_one {α β : Type} {x : Result α} {f : α → Result β} {y : β} (h : (do let a ← x; f a) = ok y) : ∃ a, x = ok a ∧ f a = ok y := by
  cases x with
  | ret a => exact ⟨a, rfl, by simpa using h⟩
  | vis _ _ => simp at h
  | div => simp at h
theorem ok_inj {α : Type} {a b : α} (h : ok a = ok b) : a = b := by simpa using h
theorem deref_val {α : Type} (v : alloc.vec.Vec α) : (alloc.vec.Vec.deref v).val = v.val := by
  first | rfl | simp [alloc.vec.Vec.deref] | (simp [alloc.vec.Vec.deref, Slice.val, alloc.vec.Vec.val])
theorem bv_eq {ty} {a b : UScalar ty} : a = b ↔ a.bv = b.bv :=
  ⟨fun h => by rw [h], fun h => by cases a; cases b; simp_all⟩

/-! ## Words -/

/-- The Rust counts as the ring `R` does, and always ends. -/
structure Lawful {W : Type} (i : word.Word W) (R : Type) [CommRing R] where
  φ : W → R
  zero : ∃ z, i.zero = ok z ∧ φ z = 0
  one : ∃ z, i.one = ok z ∧ φ z = 1
  plus : ∀ a b, ∃ c, i.plus a b = ok c ∧ φ c = φ a + φ b
  minus : ∀ a b, ∃ c, i.minus a b = ok c ∧ φ c = φ a - φ b
  times : ∀ a b, ∃ c, i.times a b = ok c ∧ φ c = φ a * φ b
  same : ∀ a b, ∃ t, i.same a b = ok t ∧ (t = true ↔ φ a = φ b)
  two : (2 : R) ^ 128 = 0

open Lean Meta Elab Term in
/-- The instance of `Word` that the translation made for a type, whatever it called it. -/
elab "words_of% " t:term : term => do
  let want ← instantiateMVars (← elabType (← `(chronolog_shares.word.Word $t)))
  let mut found : Array Name := #[]
  for (n, c) in (← getEnv).constants.map₁ do
    if n.getRoot == `chronolog_shares && c.isDefinition && !c.type.isForall then
      if ← withNewMCtxDepth (isDefEq c.type want) then found := found.push n
  match found.toList with
  | [n] => return mkConst n
  | _ => throwError "{found.size} instances of Word for this type: {found}"

/-- `u64`: numbers modulo 2^64. -/
def lawful64 : Lawful (words_of% U64) (BitVec 64) where
  φ x := x.bv
  zero := ⟨0#u64, rfl, by first | rfl | simp⟩
  one := ⟨1#u64, rfl, by first | rfl | simp⟩
  plus a b := ⟨core.num.U64.wrapping_add a b, rfl, by first | rfl | simp⟩
  minus a b := ⟨core.num.U64.wrapping_sub a b, rfl, by first | rfl | simp⟩
  times a b := ⟨core.num.U64.wrapping_mul a b, rfl, by first | rfl | simp⟩
  same a b := ⟨decide (a = b), rfl, by rw [decide_eq_true_eq]; exact bv_eq⟩
  two := by decide +kernel
/-- `u128`: numbers modulo 2^128. -/
def lawful128 : Lawful (words_of% U128) (BitVec 128) where
  φ x := x.bv
  zero := ⟨0#u128, rfl, by first | rfl | simp⟩
  one := ⟨1#u128, rfl, by first | rfl | simp⟩
  plus a b := ⟨core.num.U128.wrapping_add a b, rfl, by first | rfl | simp⟩
  minus a b := ⟨core.num.U128.wrapping_sub a b, rfl, by first | rfl | simp⟩
  times a b := ⟨core.num.U128.wrapping_mul a b, rfl, by first | rfl | simp⟩
  same a b := ⟨decide (a = b), rfl, by rw [decide_eq_true_eq]; exact bv_eq⟩
  two := by decide +kernel

/-- A bit as a number modulo 2. -/
def num2 (b : Bool) : ZMod 2 := if b then 1 else 0
theorem num2_xor : ∀ a b, num2 (a ^^ b) = num2 a + num2 b := by decide
theorem num2_xor' : ∀ a b, num2 (a ^^ b) = num2 a - num2 b := by decide
theorem num2_and : ∀ a b, num2 (a && b) = num2 a * num2 b := by decide
theorem num2_inj : ∀ a b, num2 a = num2 b → a = b := by decide
/-- `Bits`: 64 numbers modulo 2. -/
def lawfulBits : Lawful (words_of% word.Bits) (Fin 64 → ZMod 2) where
  φ x := fun k => num2 (x.lanes.bv.getLsbD k.val)
  zero := ⟨⟨0#u64⟩, rfl, by funext k; simp [num2]⟩
  one := ⟨⟨18446744073709551615#u64⟩, rfl, by
    funext k
    have h : ∀ k : Fin 64, num2 ((18446744073709551615#u64).bv.getLsbD k.val) = 1 := by decide +kernel
    exact h k⟩
  plus a b := ⟨⟨a.lanes ^^^ b.lanes⟩, by
    show word.Bits.Insts.Chronolog_sharesWordWord.plus a b = _
    simp only [word.Bits.Insts.Chronolog_sharesWordWord.plus, lift, bind_ok, bind_tc_ok], by funext k; simp [num2_xor]⟩
  minus a b := ⟨⟨a.lanes ^^^ b.lanes⟩, by
    show word.Bits.Insts.Chronolog_sharesWordWord.minus a b = _
    simp only [word.Bits.Insts.Chronolog_sharesWordWord.minus, lift, bind_ok, bind_tc_ok], by funext k; simp [num2_xor']⟩
  times a b := ⟨⟨a.lanes &&& b.lanes⟩, by
    show word.Bits.Insts.Chronolog_sharesWordWord.times a b = _
    simp only [word.Bits.Insts.Chronolog_sharesWordWord.times, lift, bind_ok, bind_tc_ok], by funext k; simp [num2_and]⟩
  same a b := ⟨decide (a.lanes = b.lanes), rfl, by
    rw [decide_eq_true_eq]
    refine ⟨fun h => by rw [h], fun h => bv_eq.2 (BitVec.eq_of_getLsbD_eq fun k hk => ?_)⟩
    exact num2_inj _ _ (congrFun h ⟨k, hk⟩)⟩
  two := by
    funext k
    show (2 : ZMod 2) ^ 128 = 0
    decide +kernel

section
variable {W : Type} {i : word.Word W} {R : Type} [CommRing R] (L : Lawful i R)

/-! ## The ring -/

/-- The element that five words are. -/
def Lawful.val (e : ring.Elem W) : Gal R := ⟨L.φ e.c0, L.φ e.c1, L.φ e.c2, L.φ e.c3, L.φ e.c4⟩

theorem zero_ok : ∃ c, ring.zero i = ok c ∧ L.val c = 0 := by
  obtain ⟨z, hz, vz⟩ := L.zero
  simp only [ring.zero, hz, bind_ok, bind_tc_ok]
  refine ⟨_, rfl, ?_⟩
  ext <;> simp only [Lawful.val, vz, Gal.zero_def]
theorem one_ok : ∃ c, ring.one i = ok c ∧ L.val c = 1 := by
  obtain ⟨z, hz, vz⟩ := L.zero
  obtain ⟨o, ho, vo⟩ := L.one
  simp only [ring.one, hz, ho, bind_ok, bind_tc_ok]
  refine ⟨_, rfl, ?_⟩
  ext <;> simp only [Lawful.val, vz, vo, Gal.one_def]
theorem embed_ok (w : W) : ∃ c, ring.embed i w = ok c ∧ L.val c = ⟨L.φ w, 0, 0, 0, 0⟩ := by
  obtain ⟨z, hz, vz⟩ := L.zero
  simp only [ring.embed, hz, bind_ok, bind_tc_ok]
  refine ⟨_, rfl, ?_⟩
  ext <;> simp only [Lawful.val, vz]
theorem add_ok (a b : ring.Elem W) : ∃ c, ring.add i a b = ok c ∧ L.val c = L.val a + L.val b := by
  choose p hp vp using L.plus
  simp only [ring.add, hp, bind_ok, bind_tc_ok]
  refine ⟨_, rfl, ?_⟩
  ext <;> simp only [Lawful.val, vp, Gal.add_def]
theorem sub_ok (a b : ring.Elem W) : ∃ c, ring.sub i a b = ok c ∧ L.val c = L.val a - L.val b := by
  choose m hm vm using L.minus
  simp only [ring.sub, hm, bind_ok, bind_tc_ok]
  refine ⟨_, rfl, ?_⟩
  ext <;> simp only [Lawful.val, vm, Gal.sub_def]
theorem scale_ok (a : ring.Elem W) (w : W) : ∃ c, ring.scale i a w = ok c ∧ L.val c = L.val a * ⟨L.φ w, 0, 0, 0, 0⟩ := by
  choose t ht vt using L.times
  simp only [ring.scale, ht, bind_ok, bind_tc_ok]
  refine ⟨_, rfl, ?_⟩
  ext <;> simp only [Lawful.val, vt, Gal.mul_def] <;> ring
set_option maxHeartbeats 4000000 in
/-- **The Rust's product is the ring's.** -/
theorem mul_ok (a b : ring.Elem W) : ∃ c, ring.mul i a b = ok c ∧ L.val c = L.val a * L.val b := by
  choose p hp vp using L.plus
  choose m hm vm using L.minus
  choose t ht vt using L.times
  simp only [ring.mul, hp, hm, ht, bind_ok, bind_tc_ok]
  refine ⟨_, rfl, ?_⟩
  ext <;> simp only [Lawful.val, vp, vm, vt, Gal.mul_def] <;> ring

theorem bit_ok (b : Bool) : ∃ w, ring.bit i b = ok w ∧ L.φ w = if b = true then 1 else 0 := by
  obtain ⟨z, hz, vz⟩ := L.zero
  obtain ⟨o, ho, vo⟩ := L.one
  cases b
  · exact ⟨z, by simp [ring.bit, hz], by simp [vz]⟩
  · exact ⟨o, by simp [ring.bit, ho], by simp [vo]⟩
theorem bit_says (b : Bool) : ring.bit i b ⦃ w => L.φ w = if b = true then 1 else 0 ⦄ := spec_of (bit_ok L b)
theorem bit_num (r : U8) (n : ℕ) (h : r.val = n % 2) : (if decide (r = 1#u8) = true then (1 : R) else 0) = (((n % 2 : ℕ) : ℤ) : R) := by
  rcases Nat.mod_two_eq_zero_or_one n with e | e
  · have : ¬ r = 1#u8 := by intro k; rw [k] at h; simp [e] at h
    simp [this, e]
  · have : r = 1#u8 := by scalar_tac
    simp [this, e]
theorem point_says (s : U8) : ring.point i s ⦃ e => L.val e = Gal.pt s.val ⦄ := by
  unfold ring.point
  step as ⟨r0, h0⟩
  step with bit_says L as ⟨w0, k0⟩
  step as ⟨q1, g1⟩
  step as ⟨r1, h1⟩
  step with bit_says L as ⟨w1, k1⟩
  step as ⟨q2, g2⟩
  step as ⟨r2, h2⟩
  step with bit_says L as ⟨w2, k2⟩
  step as ⟨q3, g3⟩
  step as ⟨r3, h3⟩
  step with bit_says L as ⟨w3, k3⟩
  step as ⟨q4, g4⟩
  step as ⟨r4, h4⟩
  step with bit_says L as ⟨w4, k4⟩
  have e0 : r0.val = s.val % 2 := by scalar_tac
  have e1 : r1.val = s.val / 2 % 2 := by scalar_tac
  have e2 : r2.val = s.val / 4 % 2 := by scalar_tac
  have e3 : r3.val = s.val / 8 % 2 := by scalar_tac
  have e4 : r4.val = s.val / 16 % 2 := by scalar_tac
  apply Gal.ext
  · exact k0.trans (bit_num r0 _ e0)
  · exact k1.trans (bit_num r1 _ e1)
  · exact k2.trans (bit_num r2 _ e2)
  · exact k3.trans (bit_num r3 _ e3)
  · exact k4.trans (bit_num r4 _ e4)

theorem zero_says : ring.zero i ⦃ c => L.val c = 0 ⦄ := spec_of (zero_ok L)
theorem one_says : ring.one i ⦃ c => L.val c = 1 ⦄ := spec_of (one_ok L)
theorem add_says (a b : ring.Elem W) : ring.add i a b ⦃ c => L.val c = L.val a + L.val b ⦄ := spec_of (add_ok L a b)
theorem sub_says (a b : ring.Elem W) : ring.sub i a b ⦃ c => L.val c = L.val a - L.val b ⦄ := spec_of (sub_ok L a b)
theorem mul_says (a b : ring.Elem W) : ring.mul i a b ⦃ c => L.val c = L.val a * L.val b ⦄ := spec_of (mul_ok L a b)

theorem closer_ok (a y : ring.Elem W) : ∃ c, ring.closer i a y = ok c ∧ L.val c = L.val y * (1 + 1 - L.val a * L.val y) := by
  obtain ⟨o, ho, vo⟩ := one_ok L
  choose p hp vp using add_ok L
  choose m hm vm using sub_ok L
  choose t ht vt using mul_ok L
  simp only [ring.closer, ho, hp, hm, ht, bind_ok, bind_tc_ok]
  refine ⟨_, rfl, ?_⟩
  simp only [vp, vm, vt, vo]
/-- **The Rust's inverse is one,** for all that isn't 0 modulo 2. -/
theorem inverse_ok (a : ring.Elem W) {n : ℕ} (l : n < 32) (n0 : n ≠ 0) (h : Gal.Near (L.val a) n) :
    ∃ y, ring.inverse i a = ok y ∧ L.val a * L.val y = 1 := by
  choose t ht vt using mul_ok L
  choose c hc vc using closer_ok L
  simp only [ring.inverse, ht, hc, bind_ok, bind_tc_ok]
  refine ⟨_, rfl, ?_⟩
  have closer_to : ∀ y P, (∃ e, L.val a * L.val y = 1 + P * e) → ∃ e, L.val a * L.val (c a y) = 1 + P * P * e := by
    rintro y P ⟨e, k⟩; rw [vc]; exact Gal.double k
  have s := Gal.start h l n0 (vt a a) (vt _ _) (vt _ _) (vt _ _)
  rw [← vt, ← vt, ← vt] at s
  obtain ⟨e, k⟩ := closer_to _ _ (closer_to _ _ (closer_to _ _ (closer_to _ _ (closer_to _ _ (closer_to _ _ (closer_to _ _ s))))))
  refine k.trans ?_
  linear_combination e * Gal.two_ends L.two

theorem same_ok (a b : ring.Elem W) : ∃ t, ring.same i a b = ok t ∧ (t = true ↔ L.val a = L.val b) := by
  choose s hs vs using L.same
  refine ⟨s a.c0 b.c0 && (s a.c1 b.c1 && (s a.c2 b.c2 && (s a.c3 b.c3 && s a.c4 b.c4))), ?_, ?_⟩
  · simp only [ring.same, hs, bind_ok, bind_tc_ok]
    cases s a.c0 b.c0 <;> cases s a.c1 b.c1 <;> cases s a.c2 b.c2 <;> cases s a.c3 b.c3 <;> simp
  · simp only [Bool.and_eq_true, vs, Lawful.val, Gal.mk.injEq]
theorem same_says (a b : ring.Elem W) : ring.same i a b ⦃ t => t = true ↔ L.val a = L.val b ⦄ := spec_of (same_ok L a b)
/-- **Whether it is a word.** -/
theorem is_word_ok (a : ring.Elem W) : ∃ t, ring.is_word i a = ok t ∧ (t = true ↔ L.val a ∈ Gal.Words) := by
  obtain ⟨z, hz, vz⟩ := L.zero
  choose s hs vs using L.same
  refine ⟨s a.c1 z && (s a.c2 z && (s a.c3 z && s a.c4 z)), ?_, ?_⟩
  · simp only [ring.is_word, hz, hs, bind_ok, bind_tc_ok]
    cases s a.c1 z <;> cases s a.c2 z <;> cases s a.c3 z <;> simp
  · simp only [Bool.and_eq_true, vs, vz]; rfl

/-! ## Seats and weights -/

/-- The number of the seat at a place of the list. -/
def seat (l : List U8) (k : ℕ) : ℕ := match l[k]? with | some x => x.val | none => 0
theorem seat_at {l : List U8} {k : ℕ} (h : k < l.length) : seat l k = (l[k]).val := by simp [seat, List.getElem?_eq_getElem h]
/-- The element at a place of the list. -/
def Lawful.at' (l : List (ring.Elem W)) (k : ℕ) : Gal R := match l[k]? with | some e => L.val e | none => 0
theorem at_here {l : List (ring.Elem W)} {k : ℕ} (h : k < l.length) : L.at' l k = L.val l[k] := by simp [Lawful.at', List.getElem?_eq_getElem h]
/-- The first `n` seats are there, and are different numbers below 32. -/
def Good (l : List U8) (n : ℕ) : Prop := n ≤ l.length ∧ (∀ k < n, seat l k < 32) ∧ ∀ k < n, ∀ j < n, k ≠ j → seat l k ≠ seat l j
/-- Their points. -/
def points (R : Type) [CommRing R] (l : List U8) (k : ℕ) : Gal R := Gal.pt (seat l k)
theorem good_apart (two : (2 : R) ^ 128 = 0) {l : List U8} {n : ℕ} (g : Good l n) : Apart (points R l) n :=
  fun k hk j hj ne => Gal.unit_diff two (g.2.1 k hk) (g.2.1 j hj) (g.2.2 k hk j hj ne)

theorem fresh_says (seats : Slice U8) (n : Usize) (h : n.val < seats.val.length) :
    shamir.fresh seats n ⦃ b => b = true ↔ ∀ j < n.val, seat seats.val j ≠ seat seats.val n.val ⦄ := by
  unfold shamir.fresh shamir.fresh_loop
  apply loop.spec_decr_nat (measure := fun (j : Usize) => n.val - j.val)
    (inv := fun (j : Usize) => j.val ≤ n.val ∧ ∀ k < j.val, seat seats.val k ≠ seat seats.val n.val)
  · rintro j ⟨hj, hi⟩
    simp only [shamir.fresh_loop.body]
    split
    · rename_i lt
      have lt : j.val < n.val := by scalar_tac
      step as ⟨a, ha⟩
      step as ⟨b, hb⟩
      have ea : seat seats.val j.val = a.val := by rw [seat_at (by omega), ha]
      have eb : seat seats.val n.val = b.val := by rw [seat_at h, hb]
      split
      · rename_i e
        have e : a.val = b.val := by scalar_tac
        simp only [WP.spec_ok]
        constructor
        · intro c; cases c
        · intro c; exact absurd (by rw [ea, eb, e]) (c j.val lt)
      · rename_i ne
        have ne : a.val ≠ b.val := by scalar_tac
        step as ⟨j', hj'⟩
        refine ⟨by omega, fun k hk => ?_, by omega⟩
        by_cases e : k = j.val
        · rw [e, ea, eb]; exact ne
        · exact hi k (by omega)
    · rename_i ge
      have ge : j.val = n.val := by scalar_tac
      simp only [WP.spec_ok, true_iff]
      rw [← ge] at hi ⊢; exact hi
  · exact ⟨by simp, fun k hk => by simp at hk⟩

theorem fit_says (seats : Slice U8) (need : Usize) : shamir.fit seats need ⦃ b => b = true ↔ Good seats.val need.val ⦄ := by
  unfold shamir.fit
  simp only
  split
  · rename_i gt
    have gt : seats.val.length < need.val := by scalar_tac
    simp only [WP.spec_ok]
    exact ⟨fun c => (by cases c), fun g => absurd g.1 (by omega)⟩
  rename_i le
  have le : need.val ≤ seats.val.length := by scalar_tac
  unfold shamir.fit_loop
  apply loop.spec_decr_nat (measure := fun (k : Usize) => need.val - k.val) (inv := fun (k : Usize) => k.val ≤ need.val ∧ Good seats.val k.val)
  · rintro k ⟨hk, g⟩
    simp only [shamir.fit_loop.body]
    split
    · rename_i lt
      have lt : k.val < need.val := by scalar_tac
      step as ⟨a, ha⟩
      have ea : seat seats.val k.val = a.val := by rw [seat_at (by omega), ha]
      split
      · rename_i big
        have big : 31 < a.val := by scalar_tac
        simp only [WP.spec_ok]
        refine ⟨fun c => (by cases c), fun g' => ?_⟩
        have := g'.2.1 k.val lt
        omega
      rename_i small
      have small : a.val < 32 := by scalar_tac
      step with fresh_says seats k (by omega) as ⟨b, hb⟩
      split
      · rename_i t
        have t := hb.1 t
        step as ⟨k', hk'⟩
        refine ⟨by omega, ⟨by omega, fun j hj => ?_, fun j hj l hl ne => ?_⟩, by omega⟩
        · by_cases e : j = k.val
          · rw [e, ea]; exact small
          · exact g.2.1 j (by omega)
        · by_cases e : j = k.val
          · rw [e]; exact fun q => t l (by omega) q.symm
          by_cases e' : l = k.val
          · rw [e']; exact t j (by omega)
          · exact g.2.2 j (by omega) l (by omega) ne
      · rename_i f
        simp only [WP.spec_ok]
        refine ⟨fun c => (by cases c), fun g' => absurd (hb.2 fun j hj => ?_) f⟩
        exact g'.2.2 j (by omega) k.val lt (by omega)
    · rename_i ge
      have ge : k.val = need.val := by scalar_tac
      simp only [WP.spec_ok, true_iff]
      rw [← ge]; exact g
  · exact ⟨by simp, by simp, fun k hk => by simp at hk, fun k hk => by simp at hk⟩

/-- One factor of a weight. -/
theorem ratio_says {seats : Slice U8} {n : ℕ} (g : Good seats.val n) (k j : Usize) (x : U8) (hk : k.val < n) (hj : j.val < n) :
    shamir.ratio i seats k j x ⦃ e => L.val e = if k.val = j.val then 1 else
      (Gal.pt x.val - points R seats.val j.val) * Ring.inverse (points R seats.val k.val - points R seats.val j.val) ⦄ := by
  have len := g.1
  unfold shamir.ratio
  split
  · rename_i e
    have e : k.val = j.val := by rw [e]
    apply WP.spec_mono (one_says L)
    intro r hr; rw [hr, if_pos e]
  rename_i ne
  have ne : k.val ≠ j.val := by scalar_tac
  step as ⟨sj, hsj⟩
  step with point_says L as ⟨other, ho⟩
  step with point_says L as ⟨there, ht⟩
  step with sub_says L as ⟨top, htop⟩
  step as ⟨sk, hsk⟩
  step with point_says L as ⟨mine, hm⟩
  step with sub_says L as ⟨low, hlow⟩
  have ej : points R seats.val j.val = L.val other := by rw [points, seat_at (by omega), ho, hsj]
  have ek : points R seats.val k.val = L.val mine := by rw [points, seat_at (by omega), hm, hsk]
  obtain ⟨m, lm, m0, near⟩ := Gal.near_diff (R := R) (g.2.1 k.val hk) (g.2.1 j.val hj) (g.2.2 _ hk _ hj ne)
  have near : Gal.Near (L.val low) m := by rw [hlow, ← ej, ← ek]; exact near
  step with spec_of (inverse_ok L low lm m0 near) as ⟨y, hy⟩
  apply WP.spec_mono (mul_says L _ _)
  intro r hr
  have u : IsUnit (L.val low) := Gal.unit_of_near L.two lm m0 near
  have iy : L.val y = Ring.inverse (L.val low) := by
    calc L.val y = Ring.inverse (L.val low) * L.val low * L.val y := by rw [Ring.inverse_mul_cancel _ u, one_mul]
      _ = Ring.inverse (L.val low) := by rw [mul_assoc, hy, mul_one]
  rw [hr, if_neg ne, htop, iy, hlow, ej, ek, ht]

theorem weight_says {seats : Slice U8} {need : Usize} (g : Good seats.val need.val) (k : Usize) (x : U8) (hk : k.val < need.val) :
    shamir.weight i seats need k x ⦃ e => L.val e = lam (points R seats.val) need.val k.val (Gal.pt x.val) ⦄ := by
  unfold shamir.weight
  step with one_says L as ⟨o, ho⟩
  unfold shamir.weight_loop
  apply loop.spec_decr_nat (measure := fun (s : ring.Elem W × Usize) => need.val - s.2.val)
    (inv := fun (s : ring.Elem W × Usize) => s.2.val ≤ need.val ∧ L.val s.1 = lam (points R seats.val) s.2.val k.val (Gal.pt x.val))
  · rintro ⟨all, j⟩ ⟨hj, ha⟩
    simp only at hj ha
    simp only [shamir.weight_loop.body]
    split
    · rename_i lt
      have lt : j.val < need.val := by scalar_tac
      step with ratio_says L g k j x hk lt as ⟨r, hr⟩
      step with mul_says L as ⟨all', ha'⟩
      step as ⟨j', hj'⟩
      refine ⟨by omega, ?_, by omega⟩
      rw [ha', ha, hr, hj']
      unfold lam
      rw [Finset.prod_range_succ]
    · rename_i ge
      have ge : j.val = need.val := by scalar_tac
      simp only [WP.spec_ok]
      rw [ha, ge]
  · refine ⟨by simp, ?_⟩
    simp only [ho, lam]; simp

theorem at_last (l : List (ring.Elem W)) (e : ring.Elem W) : L.at' (l ++ [e]) l.length = L.val e := by simp [Lawful.at']
theorem at_before {l : List (ring.Elem W)} (e : ring.Elem W) {k : ℕ} (h : k < l.length) : L.at' (l ++ [e]) k = L.at' l k := by
  simp [Lawful.at', List.getElem?_append_left h]
theorem weights_loop_says {seats : Slice U8} {need : Usize} (g : Good seats.val need.val) (x : U8) :
    shamir.weights_loop i seats need x (alloc.vec.Vec.new (ring.Elem W)) 0#usize ⦃ ws =>
      ws.val.length = need.val ∧ ∀ k < need.val, L.at' ws.val k = lam (points R seats.val) need.val k (Gal.pt x.val) ⦄ := by
  have room := seats.property
  have fits := g.1
  unfold shamir.weights_loop
  apply loop.spec_decr_nat (measure := fun (s : alloc.vec.Vec (ring.Elem W) × Usize) => need.val - s.2.val)
    (inv := fun (s : alloc.vec.Vec (ring.Elem W) × Usize) => s.2.val ≤ need.val ∧ s.1.val.length = s.2.val ∧
      ∀ k < s.2.val, L.at' s.1.val k = lam (points R seats.val) need.val k (Gal.pt x.val))
  · rintro ⟨out, k⟩ ⟨hk, len, h⟩
    simp only at hk len h
    simp only [shamir.weights_loop.body]
    split
    · rename_i lt
      have lt : k.val < need.val := by scalar_tac
      step with weight_says L g k x lt as ⟨e, he⟩
      step as ⟨out', ho⟩
      step as ⟨k', hk'⟩
      have lo : out'.val.length = k.val + 1 := by simp [ho, len]
      refine ⟨by omega, by omega, fun j hj => ?_, by omega⟩
      by_cases c : j = k.val
      · have q := at_last L out.val e
        rw [len] at q
        rw [ho, c, q, he]
      · rw [ho, at_before L e (by omega)]
        exact h j (by omega)
    · rename_i ge
      have ge : k.val = need.val := by scalar_tac
      simp only [WP.spec_ok]
      exact ⟨by omega, fun j hj => h j (by omega)⟩
  · exact ⟨by simp, by simp, fun k hk => by simp at hk⟩

/-- **The weights are those of the polynomial through the seats' points,** and are there just if the seats are good. -/
theorem weights_says (seats : Slice U8) (need : Usize) (x : U8) :
    shamir.weights i seats need x ⦃ r => (Good seats.val need.val → x.val < 32 → ∃ ws, r = some ws) ∧ ∀ ws, r = some ws →
      Good seats.val need.val ∧ x.val < 32 ∧ ws.val.length = need.val ∧ ∀ k < need.val, L.at' ws.val k = lam (points R seats.val) need.val k (Gal.pt x.val) ⦄ := by
  unfold shamir.weights
  split
  · rename_i big
    have big : 31 < x.val := by scalar_tac
    exact spec_here ⟨fun _ l => absurd l (by omega), fun _ h => (by cases h)⟩
  rename_i small
  have small : x.val < 32 := by scalar_tac
  step with fit_says as ⟨b, hb⟩
  split
  swap
  · rename_i f
    exact spec_here ⟨fun g _ => absurd (hb.2 g) f, fun _ h => (by cases h)⟩
  rename_i t
  have g := hb.1 t
  obtain ⟨out, eo, len, h⟩ := ran (weights_loop_says L g x)
  simp only [eo, bind_ok, bind_tc_ok]
  refine spec_here ⟨fun _ _ => ⟨out, rfl⟩, fun ws w => ?_⟩
  obtain rfl := Option.some.inj w
  exact ⟨g, small, len, h⟩

/-! ## Sums -/

def Lawful.total (ws vs : List (ring.Elem W)) : Gal R := ∑ k ∈ Finset.range ws.length, L.at' ws k * L.at' vs k

theorem dot_loop_says {ws vs : Slice (ring.Elem W)} (le : ws.val.length ≤ vs.val.length) {z : ring.Elem W} (hz : L.val z = 0) :
    shamir.dot_loop i ws vs z 0#usize ⦃ s => L.val s = L.total ws.val vs.val ⦄ := by
  unfold shamir.dot_loop
  apply loop.spec_decr_nat (measure := fun (s : ring.Elem W × Usize) => ws.val.length - s.2.val)
    (inv := fun (s : ring.Elem W × Usize) => s.2.val ≤ ws.val.length ∧ L.val s.1 = ∑ k ∈ Finset.range s.2.val, L.at' ws.val k * L.at' vs.val k)
  · rintro ⟨sum, k⟩ ⟨hk, h⟩
    simp only at hk h
    simp only [shamir.dot_loop.body]
    split
    · rename_i lt
      have lt : k.val < ws.val.length := by scalar_tac
      step as ⟨a, ha⟩
      step as ⟨b, hb⟩
      step with mul_says L as ⟨p, hp⟩
      step with add_says L as ⟨sum', hs⟩
      step as ⟨k', hk'⟩
      refine ⟨by omega, ?_, by omega⟩
      rw [hk', Finset.sum_range_succ, ← h, hs, hp, at_here L lt, at_here L (by omega), ha, hb]
    · rename_i ge
      have ge : k.val = ws.val.length := by scalar_tac
      simp only [WP.spec_ok]
      unfold Lawful.total
      rw [h, ge]
  · exact ⟨by simp, by simp [hz]⟩
theorem dot_says (ws vs : Slice (ring.Elem W)) :
    shamir.dot i ws vs ⦃ r => (ws.val.length ≤ vs.val.length → ∃ e, r = some e) ∧
      ∀ e, r = some e → ws.val.length ≤ vs.val.length ∧ L.val e = L.total ws.val vs.val ⦄ := by
  unfold shamir.dot
  simp only
  split
  · rename_i gt
    have gt : vs.val.length < ws.val.length := by scalar_tac
    exact spec_here ⟨fun h => absurd h (by omega), fun _ h => (by cases h)⟩
  rename_i le
  have le : ws.val.length ≤ vs.val.length := by scalar_tac
  step with zero_says L as ⟨z, hz⟩
  obtain ⟨sum, es, h⟩ := ran (dot_loop_says L le hz)
  simp only [es, bind_ok, bind_tc_ok]
  refine spec_here ⟨fun _ => ⟨sum, rfl⟩, fun e w => ?_⟩
  obtain rfl := Option.some.inj w
  exact ⟨le, h⟩

/-- Whether opened shares fit together: each after the first `need` is what the first ones give for its seat. -/
def Lawful.Fits (others : List (alloc.vec.Vec (ring.Elem W))) (need : ℕ) (shares : List (ring.Elem W)) (n : ℕ) : Prop :=
  ∀ k, ∀ h : k < others.length, k < n → (others[k]).val.length ≤ shares.length ∧ L.total (others[k]).val shares = L.at' shares (need + k)

/-- **Opening gives the word just if all shares fit together.** -/
theorem opened_says (row : Slice (ring.Elem W)) (others : Slice (alloc.vec.Vec (ring.Elem W))) (need : Usize) (shares : Slice (ring.Elem W)) :
    shamir.opened i row others need shares ⦃ r =>
      (shares.val.length = need.val + others.val.length → row.val.length ≤ shares.val.length → L.Fits others.val need.val shares.val others.val.length → ∃ e, r = some e) ∧
      ∀ e, r = some e → shares.val.length = need.val + others.val.length ∧ L.Fits others.val need.val shares.val others.val.length ∧ L.val e = L.total row.val shares.val ⦄ := by
  unfold shamir.opened
  simp only
  split
  · rename_i lt
    have lt : shares.val.length < need.val := by scalar_tac
    simp only [WP.spec_ok]
    exact ⟨fun h _ _ => absurd h (by omega), fun _ h => (by cases h)⟩
  rename_i ge
  have ge : need.val ≤ shares.val.length := by scalar_tac
  step as ⟨d, hd⟩
  split
  · rename_i ne
    have ne : d.val ≠ others.val.length := by scalar_tac
    have hd : d.val = shares.val.length - need.val := by scalar_tac
    simp only [WP.spec_ok]
    exact ⟨fun h _ _ => absurd h (by omega), fun _ h => (by cases h)⟩
  rename_i eq
  have len : shares.val.length = need.val + others.val.length := by scalar_tac
  have room := shares.property
  unfold shamir.opened_loop
  apply loop.spec_decr_nat (measure := fun (k : Usize) => others.val.length - k.val)
    (inv := fun (k : Usize) => k.val ≤ others.val.length ∧ L.Fits others.val need.val shares.val k.val)
  · rintro k ⟨hk, h⟩
    simp only [shamir.opened_loop.body]
    split
    · rename_i lt
      have lt : k.val < others.val.length := by scalar_tac
      step as ⟨v, hv⟩
      step with dot_says L as ⟨o, ho, ho'⟩
      rw [deref_val, hv] at ho ho'
      cases o with
      | none =>
        simp only [WP.spec_ok]
        refine ⟨fun _ _ f => ?_, fun _ h => (by cases h)⟩
        obtain ⟨e, he⟩ := ho (f k.val lt lt).1
        cases he
      | some e =>
        obtain ⟨l1, he⟩ := ho' e rfl
        try simp only
        step as ⟨p, hp⟩
        step as ⟨b, hb⟩
        step with same_says L as ⟨t, ht⟩
        have eb : L.at' shares.val (need.val + k.val) = L.val b := by
          rw [at_here L (by omega), hb]; simp only [hp]
        split
        · rename_i y
          have y := ht.1 y
          step as ⟨k', hk'⟩
          refine ⟨by omega, fun j hj lj => ?_, by omega⟩
          by_cases c : j = k.val
          · subst c; exact ⟨l1, by rw [← he, y, eb]⟩
          · exact h j hj (by omega)
        · rename_i y
          simp only [WP.spec_ok]
          refine ⟨fun _ _ f => absurd (ht.2 ?_) y, fun _ h => (by cases h)⟩
          rw [he, ← eb]; exact (f k.val lt lt).2
    · rename_i nlt
      have e : k.val = others.val.length := by scalar_tac
      rw [e] at h
      step with dot_says L as ⟨o, ho, ho'⟩
      exact ⟨fun _ r _ => ho r, fun e he => ⟨len, h, (ho' e he).2⟩⟩
  · exact ⟨by simp, fun k _ c => by simp at c⟩

def pick (l : List Bool) (k : ℕ) : Bool := match l[k]? with | some b => b | none => false
theorem more_ok (b : Bool) (s e : ring.Elem W) : ∃ c, shamir.more i b s e = ok c ∧ L.val c = L.val s + if b = true then L.val e else 0 := by
  obtain ⟨z, hz, vz⟩ := zero_ok L
  cases b
  · obtain ⟨c, hc, vc⟩ := add_ok L s z
    exact ⟨c, by simp [shamir.more, hz, hc], by rw [vc, vz]; simp⟩
  · obtain ⟨c, hc, vc⟩ := add_ok L s e
    exact ⟨c, by simp [shamir.more, hc], by rw [vc]; simp⟩
theorem more_says (b : Bool) (s e : ring.Elem W) : shamir.more i b s e ⦃ c => L.val c = L.val s + if b = true then L.val e else 0 ⦄ := spec_of (more_ok L b s e)
theorem combined_loop_says {picks : Slice Bool} {shares : Slice (ring.Elem W)} (eq : picks.val.length = shares.val.length) {cover s0 : ring.Elem W}
    (h0 : L.val s0 = L.val cover) : shamir.combined_loop i picks shares s0 0#usize ⦃ s =>
      L.val s = L.val cover + ∑ k ∈ Finset.range shares.val.length, if pick picks.val k = true then L.at' shares.val k else 0 ⦄ := by
  unfold shamir.combined_loop
  apply loop.spec_decr_nat (measure := fun (s : ring.Elem W × Usize) => picks.val.length - s.2.val)
    (inv := fun (s : ring.Elem W × Usize) => s.2.val ≤ picks.val.length ∧
      L.val s.1 = L.val cover + ∑ k ∈ Finset.range s.2.val, if pick picks.val k = true then L.at' shares.val k else 0)
  · rintro ⟨sum, k⟩ ⟨hk, h⟩
    simp only at hk h
    simp only [shamir.combined_loop.body]
    split
    · rename_i lt
      have lt : k.val < picks.val.length := by scalar_tac
      step as ⟨b, hb⟩
      step as ⟨e, he⟩
      step with more_says L as ⟨sum', hs⟩
      step as ⟨k', hk'⟩
      refine ⟨by omega, ?_, by omega⟩
      have pb : pick picks.val k.val = b := by rw [hb]; simp [pick, List.getElem?_eq_getElem lt]
      rw [hk', Finset.sum_range_succ, ← add_assoc, ← h, hs, pb, at_here L (by omega), he]
    · rename_i ge
      have ge : k.val = picks.val.length := by scalar_tac
      simp only [WP.spec_ok]
      rw [h, ge, eq]
  · exact ⟨by simp, by simp [h0]⟩
/-- **A line of the check is the cover and the words that were picked.** -/
theorem combined_says (picks : Slice Bool) (shares : Slice (ring.Elem W)) (cover : ring.Elem W) :
    shamir.combined i picks shares cover ⦃ r => (picks.val.length = shares.val.length → ∃ e, r = some e) ∧
      ∀ e, r = some e → picks.val.length = shares.val.length ∧
        L.val e = L.val cover + ∑ k ∈ Finset.range shares.val.length, if pick picks.val k = true then L.at' shares.val k else 0 ⦄ := by
  unfold shamir.combined
  simp only
  split
  · rename_i ne
    have ne : picks.val.length ≠ shares.val.length := by scalar_tac
    exact spec_here ⟨fun h => absurd h ne, fun _ h => (by cases h)⟩
  rename_i eq
  have eq : picks.val.length = shares.val.length := by scalar_tac
  step with zero_says L as ⟨z, hz⟩
  step with add_says L as ⟨s0, h0⟩
  obtain ⟨sum, es, h⟩ := ran (combined_loop_says L eq (cover := cover) (s0 := s0) (by rw [h0, hz, add_zero]))
  simp only [es, bind_ok, bind_tc_ok]
  refine spec_here ⟨fun _ => ⟨sum, rfl⟩, fun e w => ?_⟩
  obtain rfl := Option.some.inj w
  exact ⟨eq, h⟩

/-- **What is over is the difference between what the first holders say of a holder's share and what it dealt.** -/
theorem excess_says (row dealt : Slice (ring.Elem W)) (k : Usize) :
    shamir.excess i row dealt k ⦃ r => ∀ e, r = some e → L.val e = L.total row.val dealt.val - L.at' dealt.val k.val ⦄ := by
  unfold shamir.excess
  simp only
  split
  · simp
  rename_i lt
  have lt : k.val < dealt.val.length := by scalar_tac
  step with dot_says L as ⟨o, ho, ho'⟩
  cases o with
  | none => simp
  | some v =>
    obtain ⟨_, hv⟩ := ho' v rfl
    try simp only
    step as ⟨b, hb⟩
    step with sub_says L as ⟨r, hr⟩
    have key : L.val r = L.total row.val dealt.val - L.at' dealt.val k.val := by rw [hr, hv, at_here L lt, hb]
    first
      | exact key
      | (intro e w; obtain rfl := Option.some.inj w; exact key)

/-! ## What that means -/

/-- With weights for seat `x` of the first `need` seats, the values `vs` give `e`. All dealing, opening and resharing is this. -/
def Gives (i : word.Word W) (seats : Slice U8) (need : Usize) (x : U8) (vs : Slice (ring.Elem W)) (e : ring.Elem W) : Prop :=
  ∃ ws, shamir.weights i seats need x = ok (some ws) ∧ shamir.dot i (alloc.vec.Vec.deref ws) vs = ok (some e)
/-- **It is the value of the polynomial through them.** -/
theorem gives_says {seats need x vs e} (h : Gives i seats need x vs e) :
    Good seats.val need.val ∧ L.val e = through (points R seats.val) need.val (L.at' vs.val) (Gal.pt x.val) := by
  obtain ⟨ws, hw, hd⟩ := h
  obtain ⟨g, _, len, lw⟩ := (told hw (weights_says L seats need x)).2 ws rfl
  have v := ((told hd (dot_says L _ vs)).2 e rfl).2
  rw [deref_val] at v
  refine ⟨g, v.trans ?_⟩
  unfold Lawful.total through
  rw [len]
  exact Finset.sum_congr rfl fun k hk => by rw [lw k (Finset.mem_range.1 hk)]

/-- **Any `t` shares say nothing.** Dealt is from seat 0, which has the word, and `t` more, which have what the dealer drew. Whoever holds the shares of the seats in `B`,
fewer than `need = t + 1`, sees the same for every word: for each other word there is one shift of what was drawn (`w`, for all draws the same) that leaves them as
they are. -/
theorem few_say_nothing {seats : Slice U8} {need : Usize} (g : Good seats.val need.val) (s0 : seat seats.val 0 = 0)
    (B : Finset ℕ) (c : B.card < need.val) (hB : ∀ b ∈ B, 0 < b ∧ b < 32) (d : Gal R) :
    ∃ w : ℕ → Gal R, w 0 = d ∧ ∀ vs vs' : Slice (ring.Elem W), (∀ k < need.val, L.at' vs'.val k = L.at' vs.val k + w k) →
      ∀ x : U8, x.val ∈ B → ∀ e e', Gives i seats need x vs e → Gives i seats need x vs' e' → L.val e' = L.val e := by
  obtain ⟨t, ht⟩ : ∃ t, need.val = t + 1 := ⟨need.val - 1, by omega⟩
  have a := good_apart L.two g
  rw [ht] at a
  obtain ⟨w, w0, h⟩ := Shares.hides (p := fun b => (Gal.pt b : Gal R)) (B := B) a (by rw [points, s0, Gal.pt_zero]) (t := t) (by omega)
    (fun b hb => by rw [← Gal.pt_zero]; exact Gal.unit_diff L.two (by omega) (hB b hb).2 (by have := (hB b hb).1; omega)) d
  refine ⟨w, w0, fun vs vs' hv x hx e e' he he' => ?_⟩
  rw [(gives_says L he).2, (gives_says L he').2, ht, ← h (L.at' vs.val) _ hx]
  exact Shares.through_congr (fun k hk => hv k (by omega)) _

/-- **Any `t + 1` shares give the word.** -/
theorem enough_give_it {seats others : Slice U8} {need : Usize} {vs shares : Slice (ring.Elem W)} {zero : U8} {e : ring.Elem W}
    (g : Good seats.val need.val) (s0 : seat seats.val 0 = 0) (n0 : 0 < need.val) (z : zero.val = 0)
    (dealt : ∀ k < need.val, L.at' shares.val k = through (points R seats.val) need.val (L.at' vs.val) (points R others.val k))
    (h : Gives i others need zero shares e) : L.val e = L.at' vs.val 0 := by
  obtain ⟨g', v⟩ := gives_says L h
  have a := good_apart L.two g
  rw [v, Shares.through_congr dealt, Shares.opens a (good_apart L.two g') _ _, z]
  obtain ⟨f, _, ef, vf⟩ := Shares.exists_poly a (L.at' vs.val)
  rw [← vf 0 n0, ← ef, points, s0]

/-- **Opened shares that fit together lie on one polynomial, and what comes out is its value at 0.** -/
theorem opened_is_one {seats : Slice U8} {need : Usize} {zero : U8} (z : zero.val = 0) {row : alloc.vec.Vec (ring.Elem W)} {others : Slice (alloc.vec.Vec (ring.Elem W))}
    {shares : Slice (ring.Elem W)} {e : ring.Elem W} (hr : shamir.weights i seats need zero = ok (some row))
    (ho : ∀ k, ∀ h : k < others.val.length, ∃ x : U8, x.val = seat seats.val (need.val + k) ∧ shamir.weights i seats need x = ok (some others.val[k]))
    (h : shamir.opened i (alloc.vec.Vec.deref row) others need shares = ok (some e)) :
    ∃ f : Polynomial (Gal R), f.degree < (need.val : WithBot ℕ) ∧ L.val e = f.eval 0 ∧ ∀ k < shares.val.length, L.at' shares.val k = f.eval (points R seats.val k) := by
  obtain ⟨len, fits, v⟩ := (told h (opened_says L _ _ _ _)).2 e rfl
  rw [deref_val] at v
  have value : ∀ (x : U8) ws, shamir.weights i seats need x = ok (some ws) →
      Good seats.val need.val ∧ L.total ws.val shares.val = through (points R seats.val) need.val (L.at' shares.val) (Gal.pt x.val) := by
    intro x ws hw
    obtain ⟨g, _, lw, w⟩ := (told hw (weights_says L seats need x)).2 ws rfl
    refine ⟨g, ?_⟩
    unfold Lawful.total through
    rw [lw]
    exact Finset.sum_congr rfl fun k hk => by rw [w k (Finset.mem_range.1 hk)]
  obtain ⟨g, v0⟩ := value zero row hr
  obtain ⟨f, df, ef, vf⟩ := Shares.exists_poly (good_apart L.two g) (L.at' shares.val)
  refine ⟨f, df, by rw [v, v0, z, Gal.pt_zero, ef], fun k hk => ?_⟩
  by_cases c : k < need.val
  · exact (vf k c).symm
  · obtain ⟨j, rfl⟩ : ∃ j, k = need.val + j := ⟨k - need.val, by omega⟩
    have hj : j < others.val.length := by omega
    obtain ⟨x, hx, hw⟩ := ho j hj
    rw [← (fits j hj hj).2, (value x _ hw).2, ef, points, hx]

/-- **Resharing keeps the word and gives shares of the new degree.** `f` is the old polynomial, and the holder at place `k` of the list deals `gs k`. -/
theorem renewed {holders : Slice U8} {need : Usize} {zero : U8} (z : zero.val = 0) (g : Good holders.val need.val) {m : ℕ}
    (f : Polynomial (Gal R)) (df : f.degree < (need.val : WithBot ℕ)) (gs : ℕ → Polynomial (Gal R)) (dg : ∀ k < need.val, (gs k).degree < (m : WithBot ℕ))
    (own : ∀ k < need.val, (gs k).eval 0 = f.eval (points R holders.val k)) :
    ∃ h : Polynomial (Gal R), h.degree < (m : WithBot ℕ) ∧ h.eval 0 = f.eval 0 ∧ ∀ p (dealt : Slice (ring.Elem W)) e,
      (∀ k < need.val, L.at' dealt.val k = (gs k).eval p) → Gives i holders need zero dealt e → L.val e = h.eval p := by
  obtain ⟨h, dh, h0, eh⟩ := Shares.reshare_keeps (good_apart L.two g) f df gs dg own
  refine ⟨h, dh, h0, fun p dealt e hd he => ?_⟩
  rw [(gives_says L he).2, z, Gal.pt_zero, eh]
  exact Shares.through_congr hd _

/-- **What the seats open of a line is `Shares.line`,** so `Shares.wrong_passes_rarely` is about the Rust: `v l j` is seat `j`'s share of word `l`. -/
theorem lines_are {S : Type} {n : ℕ} (v : Fin n → S → Gal R) (cover : S → Gal R) (c : Fin n → Bool) (j : S) {picks : Slice Bool} {shares : Slice (ring.Elem W)}
    {mine e : ring.Elem W} (ln : shares.val.length = n) (hc : ∀ l : Fin n, pick picks.val l.val = c l) (hv : ∀ l : Fin n, L.at' shares.val l.val = v l j)
    (hm : L.val mine = cover j) (h : shamir.combined i picks shares mine = ok (some e)) : L.val e = Shares.line v cover c j := by
  rw [((told h (combined_says L _ _ _)).2 e rfl).2, hm, ln, Finset.sum_range]
  unfold Shares.line
  rw [Pi.add_apply, Finset.sum_apply]
  congr 1
  refine Finset.sum_congr rfl fun l _ => ?_
  rw [hc l, hv l]
  cases c l <;> simp

/-! ## Three seats -/

theorem last_ok (x a b : W) : ∃ c, rep3.last i x a b = ok c ∧ L.φ c = L.φ x - L.φ a - L.φ b := by
  choose m hm vm using L.minus
  simp only [rep3.last, hm, bind_ok, bind_tc_ok]
  exact ⟨_, rfl, by simp only [vm]⟩
/-- **What the three open is the sum of the parts, and each part came twice alike.** -/
theorem three_open (a b c : rep3.Pair W) :
    rep3.opened i a b c ⦃ r => ∀ x, r = some x → L.φ a.next = L.φ b.own ∧ L.φ b.next = L.φ c.own ∧ L.φ c.next = L.φ a.own ∧ L.φ x = L.φ a.own + L.φ b.own + L.φ c.own ⦄ := by
  choose s hs vs using L.same
  choose p hp vp using L.plus
  simp only [rep3.opened, hs, hp, bind_ok, bind_tc_ok]
  split
  · rename_i h1
    split
    · rename_i h2
      split
      · rename_i h3
        simp only [WP.spec_ok, Option.some.injEq]
        rintro x rfl
        exact ⟨(vs _ _).1 h1, (vs _ _).1 h2, (vs _ _).1 h3, by simp only [vp]⟩
      · simp
    · simp
  · simp
end

/-- The three parts of `x`, from the two that are drawn. -/
def parts {R : Type} [CommRing R] (x : R) (m : R × R) : Fin 3 → R := ![m.1, m.2, x - m.1 - m.2]
/-- **One seat's two parts say nothing.** -/
theorem one_says_nothing {R : Type} [CommRing R] (x x' : R) (k : Fin 3) :
    ∃ e : R × R ≃ R × R, ∀ m, parts x' (e m) k = parts x m k ∧ parts x' (e m) (k + 1) = parts x m (k + 1) := by
  fin_cases k
  · exact ⟨Equiv.refl _, fun m => ⟨rfl, rfl⟩⟩
  · refine ⟨Equiv.addRight (x' - x, 0), fun m => ⟨?_, ?_⟩⟩
    · show m.2 + 0 = m.2; ring
    · show x' - (m.1 + (x' - x)) - (m.2 + 0) = x - m.1 - m.2; ring
  · refine ⟨Equiv.addRight (0, x' - x), fun m => ⟨?_, ?_⟩⟩
    · show x' - (m.1 + 0) - (m.2 + (x' - x)) = x - m.1 - m.2; ring
    · show m.1 + 0 = m.1; ring

section held
variable {T K P : Type} {j : rep3.Ways T K P}
theorem held_says {ways : T} {s : U8} {own nxt : K} {h : rep3.Pair P} (e : rep3.held j ways s own nxt = ok (some h)) :
    ∃ n, rep3.after s = ok n ∧ j.fits ways s own = ok true ∧ j.fits ways n nxt = ok true ∧ j.part ways s own = ok (some h.own) ∧
      j.part ways n nxt = ok (some h.next) := by
  unfold rep3.held at e
  split at e
  · simp at e
  split at e
  · simp at e
  obtain ⟨n, hn, e⟩ := step_one e
  obtain ⟨b, hb, e⟩ := step_one e
  cases b
  · simp at e
  simp only [if_true] at e
  obtain ⟨b', hb', e⟩ := step_one e
  cases b'
  · simp at e
  simp only [if_true] at e
  obtain ⟨o, ho, e⟩ := step_one e
  cases o with
  | none => simp at e
  | some a =>
    simp only at e
    obtain ⟨o', ho', e⟩ := step_one e
    cases o' with
    | none => simp at e
    | some b =>
      have e := ok_inj e
      simp only [Option.some.injEq] at e
      subst e
      exact ⟨n, hn, hb, hb', ho, ho'⟩
open Classical in
/-- **No two seats get different parts,** whatever the dealer made: there is one part under each number, and whoever takes anything takes that. Assumed is only that no two
keys fit one name of the dealing, which are SHA-256 hashes (`bind`). -/
theorem one_dealing (ways : T) (bind : ∀ p k k', j.fits ways p k = ok true → j.fits ways p k' = ok true → k = k') :
    ∃ f : U8 → Option P, ∀ s own nxt h n, rep3.held j ways s own nxt = ok (some h) → rep3.after s = ok n → some h.own = f s ∧ some h.next = f n := by
  let f : U8 → Option P := fun p => if h : ∃ a, ∃ k, j.fits ways p k = ok true ∧ j.part ways p k = ok (some a) then some h.choose else none
  have one : ∀ p k a, j.fits ways p k = ok true → j.part ways p k = ok (some a) → some a = f p := by
    intro p k a hk ha
    have h : ∃ a, ∃ k, j.fits ways p k = ok true ∧ j.part ways p k = ok (some a) := ⟨a, k, hk, ha⟩
    obtain ⟨k', hk', ha'⟩ := h.choose_spec
    rw [bind p k' k hk' hk, ha] at ha'
    show some a = if h : _ then _ else _
    rw [dif_pos h]
    exact ok_inj ha'
  refine ⟨f, fun s own nxt h n e hn => ?_⟩
  obtain ⟨n', hn', f1, f2, p1, p2⟩ := held_says e
  rw [hn] at hn'
  obtain rfl := ok_inj hn'
  exact ⟨one _ _ _ f1 p1, one _ _ _ f2 p2⟩
end held
end SharesProof

#print axioms SharesProof.lawful64
#print axioms SharesProof.lawful128
#print axioms SharesProof.lawfulBits
#print axioms SharesProof.mul_ok
#print axioms SharesProof.inverse_ok
#print axioms SharesProof.few_say_nothing
#print axioms SharesProof.enough_give_it
#print axioms SharesProof.opened_says
#print axioms SharesProof.opened_is_one
#print axioms SharesProof.renewed
#print axioms SharesProof.excess_says
#print axioms SharesProof.lines_are
#print axioms SharesProof.three_open
#print axioms SharesProof.one_says_nothing
#print axioms SharesProof.one_dealing
