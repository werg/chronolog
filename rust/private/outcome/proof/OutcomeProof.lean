import Aeneas
import Outcome
/-!
Prepared secrets, proved about the Rust itself: `Outcome` is made from `src/lib.rs`. Each function always ends with an answer, whatever somebody posts.

The hashes aren't here. `Hashing` says only that they are functions, so each law holds for any. What is asked of them stands in the laws themselves: that a list of leaves has one
at each place (`bound`), and a pair of texts with one hash is an outcome of `accepted_is_the_circuits_word`. That a secret which nobody opened can't be shown is its `opened`.
-/
open Aeneas Aeneas.Std Result
namespace OutcomeProof

abbrev Key := Array U8 32#usize

theorem told {α : Type} {x : Result α} {a : α} {p : α → Prop} (e : x = ok a) (s : WP.spec x p) : p a := by
  rw [e] at s; simpa using s
theorem ends {α : Type} {x : Result α} {p : α → Prop} (h : WP.spec x p) : ∃ y, x = ok y ∧ p y := by
  cases x <;> simp_all [WP.spec_ok, WP.spec_vis, WP.spec_div]
theorem go {α β : Type} (a : α) (f : α → Result β) : (do let b ← ok a; f b) = f a := by simp
theorem deref_val {α : Type} (v : alloc.vec.Vec α) : (alloc.vec.Vec.deref v).val = v.val := by
  first | rfl | simp [alloc.vec.Vec.deref] | (simp [alloc.vec.Vec.deref, Slice.val, alloc.vec.Vec.val])
theorem len_val {α : Type} (v : alloc.vec.Vec α) : (alloc.vec.Vec.len v).val = v.val.length := by first | simp | scalar_tac
theorem at_eq {α : Type} {l : List α} {i j : Nat} (hi : i < l.length) (hj : j < l.length) (e : i = j) : l[i] = l[j] := by subst e; rfl
theorem ne_yes {a b : Usize} (h : (a != b) = true) : a.val ≠ b.val := by
  intro k
  have e : a = b := UScalar.eq_of_val_eq k
  subst e
  simp at h
theorem ne_no {a b : Usize} (h : ¬ (a != b) = true) : a.val = b.val := by simpa using h

/-! ## Which secrets go into a run -/

/-- There are secrets for this slot and attempt. -/
structure Has (b : outcome.Batch) (slot attempt : Nat) : Prop where
  slots : b.slots.val ≤ 65536
  attempts : b.attempts.val ≤ 8
  from_ : b.first.val ≤ slot
  upto : slot - b.first.val < b.slots.val
  again : attempt < b.attempts.val

theorem index_says (b : outcome.Batch) (slot attempt : U64) :
    outcome.index b slot attempt ⦃ r => match r with
      | some j => Has b slot.val attempt.val ∧ j.val = (slot.val - b.first.val) * b.attempts.val + attempt.val
      | none => ¬ Has b slot.val attempt.val ⦄ := by
  have c1 : outcome.MOST_SLOTS.val = 65536 := by simp [outcome.MOST_SLOTS]
  have c2 : outcome.MOST_ATTEMPTS.val = 8 := by simp [outcome.MOST_ATTEMPTS]
  simp only [outcome.index]
  split
  · rename_i g
    have g : ¬ b.slots.val ≤ 65536 := by scalar_tac
    simp only [WP.spec_ok]
    exact fun k => g k.slots
  rename_i g1
  have g1 : b.slots.val ≤ 65536 := by scalar_tac
  split
  · rename_i g
    have g : ¬ b.attempts.val ≤ 8 := by scalar_tac
    simp only [WP.spec_ok]
    exact fun k => g k.attempts
  rename_i g2
  have g2 : b.attempts.val ≤ 8 := by scalar_tac
  split
  · rename_i g
    have g : ¬ b.first.val ≤ slot.val := by scalar_tac
    simp only [WP.spec_ok]
    exact fun k => g k.from_
  rename_i g3
  have g3 : b.first.val ≤ slot.val := by scalar_tac
  step as ⟨o, ho⟩
  have ho : o.val = slot.val - b.first.val := by scalar_tac
  split
  · rename_i g
    have g : ¬ o.val < b.slots.val := by scalar_tac
    simp only [WP.spec_ok]
    exact fun k => g (by rw [ho]; exact k.upto)
  rename_i g4
  have g4 : o.val < b.slots.val := by scalar_tac
  split
  · rename_i g
    have g : ¬ attempt.val < b.attempts.val := by scalar_tac
    simp only [WP.spec_ok]
    exact fun k => g k.again
  rename_i g5
  have g5 : attempt.val < b.attempts.val := by scalar_tac
  have small : o.val * b.attempts.val ≤ 65536 * 8 := Nat.mul_le_mul (by omega) g2
  step as ⟨m, hm⟩
  have hm : m.val = o.val * b.attempts.val := by first | exact hm | simpa using hm
  have small : m.val ≤ 524288 := by rw [hm]; omega
  step as ⟨j, hj⟩
  have hj : j.val = m.val + attempt.val := by first | exact hj | scalar_tac
  exact ⟨⟨g1, g2, g3, by omega, g5⟩, by rw [hj, hm, ho]⟩

theorem pair_one {x y a c n : Nat} (ha : a < n) (hc : c < n) (h : x * n + a = y * n + c) : x = y ∧ a = c := by
  rcases Nat.lt_trichotomy x y with l | l | l
  · have k : (x + 1) * n ≤ y * n := Nat.mul_le_mul_right _ l
    rw [Nat.add_mul, Nat.one_mul] at k
    exfalso; omega
  · subst l; exact ⟨rfl, by omega⟩
  · have k : (y + 1) * n ≤ x * n := Nat.mul_le_mul_right _ l
    rw [Nat.add_mul, Nat.one_mul] at k
    exfalso; omega
/-- **Each run has secrets of its own:** two with one index are the same slot and the same attempt. -/
theorem index_once {b : outcome.Batch} {s a t c j : U64} (x : outcome.index b s a = ok (some j)) (y : outcome.index b t c = ok (some j)) : s = t ∧ a = c := by
  have x := told x (index_says b s a)
  have y := told y (index_says b t c)
  obtain ⟨hx, ex⟩ : Has b s.val a.val ∧ j.val = (s.val - b.first.val) * b.attempts.val + a.val := x
  obtain ⟨hy, ey⟩ : Has b t.val c.val ∧ j.val = (t.val - b.first.val) * b.attempts.val + c.val := y
  obtain ⟨e1, e2⟩ := pair_one hx.again hy.again (ex.symm.trans ey)
  have f1 := hx.from_
  have f2 := hy.from_
  exact ⟨UScalar.eq_of_val_eq (by omega), UScalar.eq_of_val_eq e2⟩

/-! ## The text of a leaf -/

theorem usize_big : 4294967295 ≤ Usize.max := by
  first
  | scalar_tac
  | skip
    have := System.Platform.numBits_eq
    simp only [Usize.max, UScalarTy.numBits, Usize.numBits] at *
    rcases this with h | h <;> simp [h]

theorem add21_says (out : alloc.vec.Vec U8) (b : Array U8 21#usize) (fits : out.val.length + 21 ≤ 4294967295) :
    outcome.add21 out b ⦃ r => r.val = out.val ++ b.val ∧ r.val.length = out.val.length + 21 ⦄ := by
  unfold outcome.add21 outcome.add21_loop
  have lb : b.val.length = 21 := by simp
  have big := usize_big
  apply loop.spec_decr_nat (measure := fun (s : alloc.vec.Vec U8 × Usize) => 21 - s.2.val)
    (inv := fun (s : alloc.vec.Vec U8 × Usize) => s.1.val = out.val ++ b.val.take s.2.val ∧ s.2.val ≤ 21)
  · rintro ⟨o, i⟩ ⟨ho, hi⟩
    simp only at ho hi
    simp only [outcome.add21_loop.body]
    have lo : o.val.length = out.val.length + i.val := by rw [ho, List.length_append, List.length_take, lb]; omega
    split
    · rename_i g
      have g : i.val < b.val.length := by rw [lb]; scalar_tac
      have room : o.val.length < Usize.max := by omega
      step as ⟨x, hx⟩
      have ex : b.val[i.val]'g = x := by rw [hx]
      step as ⟨o1, h1⟩
      step as ⟨j, hj⟩
      have one : o1.val = out.val ++ b.val.take j.val := by
        rw [h1, ho, hj, List.take_succ_eq_append_getElem g, ex, List.append_assoc]
      have two : j.val ≤ 21 := by omega
      have three : 21 - j.val < 21 - i.val := by omega
      first | exact ⟨one, two, three⟩ | exact ⟨⟨one, two⟩, three⟩
    · rename_i g
      have g : 21 ≤ i.val := by scalar_tac
      simp only [WP.spec_ok]
      have all : o.val = out.val ++ b.val := by rw [ho, List.take_of_length_le (by omega)]
      exact ⟨all, by omega⟩
  · simp
theorem add32_says (out : alloc.vec.Vec U8) (b : Array U8 32#usize) (fits : out.val.length + 32 ≤ 4294967295) :
    outcome.add32 out b ⦃ r => r.val = out.val ++ b.val ∧ r.val.length = out.val.length + 32 ⦄ := by
  unfold outcome.add32 outcome.add32_loop
  have lb : b.val.length = 32 := by simp
  have big := usize_big
  apply loop.spec_decr_nat (measure := fun (s : alloc.vec.Vec U8 × Usize) => 32 - s.2.val)
    (inv := fun (s : alloc.vec.Vec U8 × Usize) => s.1.val = out.val ++ b.val.take s.2.val ∧ s.2.val ≤ 32)
  · rintro ⟨o, i⟩ ⟨ho, hi⟩
    simp only at ho hi
    simp only [outcome.add32_loop.body]
    have lo : o.val.length = out.val.length + i.val := by rw [ho, List.length_append, List.length_take, lb]; omega
    split
    · rename_i g
      have g : i.val < b.val.length := by rw [lb]; scalar_tac
      have room : o.val.length < Usize.max := by omega
      step as ⟨x, hx⟩
      have ex : b.val[i.val]'g = x := by rw [hx]
      step as ⟨o1, h1⟩
      step as ⟨j, hj⟩
      have one : o1.val = out.val ++ b.val.take j.val := by
        rw [h1, ho, hj, List.take_succ_eq_append_getElem g, ex, List.append_assoc]
      have two : j.val ≤ 32 := by omega
      have three : 32 - j.val < 32 - i.val := by omega
      first | exact ⟨one, two, three⟩ | exact ⟨⟨one, two⟩, three⟩
    · rename_i g
      have g : 32 ≤ i.val := by scalar_tac
      simp only [WP.spec_ok]
      have all : o.val = out.val ++ b.val := by rw [ho, List.take_of_length_le (by omega)]
      exact ⟨all, by omega⟩
  · simp
theorem add8_says (out : alloc.vec.Vec U8) (b : Array U8 8#usize) (fits : out.val.length + 8 ≤ 4294967295) :
    outcome.add8 out b ⦃ r => r.val = out.val ++ b.val ∧ r.val.length = out.val.length + 8 ⦄ := by
  unfold outcome.add8 outcome.add8_loop
  have lb : b.val.length = 8 := by simp
  have big := usize_big
  apply loop.spec_decr_nat (measure := fun (s : alloc.vec.Vec U8 × Usize) => 8 - s.2.val)
    (inv := fun (s : alloc.vec.Vec U8 × Usize) => s.1.val = out.val ++ b.val.take s.2.val ∧ s.2.val ≤ 8)
  · rintro ⟨o, i⟩ ⟨ho, hi⟩
    simp only at ho hi
    simp only [outcome.add8_loop.body]
    have lo : o.val.length = out.val.length + i.val := by rw [ho, List.length_append, List.length_take, lb]; omega
    split
    · rename_i g
      have g : i.val < b.val.length := by rw [lb]; scalar_tac
      have room : o.val.length < Usize.max := by omega
      step as ⟨x, hx⟩
      have ex : b.val[i.val]'g = x := by rw [hx]
      step as ⟨o1, h1⟩
      step as ⟨j, hj⟩
      have one : o1.val = out.val ++ b.val.take j.val := by
        rw [h1, ho, hj, List.take_succ_eq_append_getElem g, ex, List.append_assoc]
      have two : j.val ≤ 8 := by omega
      have three : 8 - j.val < 8 - i.val := by omega
      first | exact ⟨one, two, three⟩ | exact ⟨⟨one, two⟩, three⟩
    · rename_i g
      have g : 8 ≤ i.val := by scalar_tac
      simp only [WP.spec_ok]
      have all : o.val = out.val ++ b.val := by rw [ho, List.take_of_length_le (by omega)]
      exact ⟨all, by omega⟩
  · simp

/-- A number as its 8 bytes. -/
def bytes (n : U64) : List U8 := (core.num.U64.to_be_bytes n).val
theorem bytes_length (n : U64) : (bytes n).length = 8 := by simp [bytes]
theorem bytes_says (n : U64) : lift (core.num.U64.to_be_bytes n) ⦃ r => r.val = bytes n ⦄ := by simp [lift, bytes]
/-- No two numbers have the same. -/
theorem bytes_one {n m : U64} (h : bytes n = bytes m) : n = m := by
  have is : ∀ x : U64, bytes x = x.bv.toBEBytes.map (@UScalar.mk UScalarTy.U8) := fun x =>
    told (a := core.num.U64.to_be_bytes x) rfl (core.num.U64.to_be_bytes.step_spec x)
  rw [is, is] at h
  have inj : ∀ a b : BitVec UScalarTy.U8.numBits, (UScalar.mk a : U8) = UScalar.mk b → a = b := fun a b e => by injection e
  have k : n.bv.toBEBytes = m.bv.toBEBytes := (List.map_inj_right inj).1 h
  have k : n.bv.toLEBytes = m.bv.toLEBytes := by first | exact List.reverse_inj.1 k | simpa [BitVec.toBEBytes] using k
  have back : ∀ x : U64, (BitVec.fromLEBytes x.bv.toLEBytes).toNat = x.val := fun x =>
    (congrArg BitVec.toNat (BitVec.fromLEBytes_toLEBytes (by simp) x.bv)).trans (by simp)
  apply UScalar.eq_of_val_eq
  rw [← back n, ← back m, k]

theorem key_length (x : Key) : x.val.length = 32 := by simp
/-- Names, one after another. -/
def flat : List Key → List U8
  | [] => []
  | x :: l => x.val ++ flat l
theorem flat_append (a b : List Key) : flat (a ++ b) = flat a ++ flat b := by
  induction a with
  | nil => rfl
  | cons x a ih => rw [List.cons_append, flat, flat, ih, List.append_assoc]
theorem flat_length (a : List Key) : (flat a).length = 32 * a.length := by
  induction a with
  | nil => rfl
  | cons x a ih => rw [flat, List.length_append, key_length, ih, List.length_cons]; omega
/-- No two lists of names have one text. -/
theorem flat_one : ∀ {a b : List Key}, flat a = flat b → a = b
  | [], [], _ => rfl
  | [], y :: b, h => by
    have h := congrArg List.length h
    rw [flat_length, flat_length, List.length_cons, List.length_nil] at h
    omega
  | x :: a, [], h => by
    have h := congrArg List.length h
    rw [flat_length, flat_length, List.length_cons, List.length_nil] at h
    omega
  | x :: a, y :: b, h => by
    rw [flat, flat] at h
    obtain ⟨h1, h2⟩ := List.append_inj h (by rw [key_length, key_length])
    have e : x = y := (Aeneas.Std.Array.eq_iff _ _).2 h1
    rw [e, flat_one h2]

/-- What stands in a leaf before the names. -/
def head (draft owner : Key) (j : U64) : List U8 := outcome.LEAF_TAG.val ++ draft.val ++ owner.val ++ bytes j
theorem start_says (draft owner : Key) (j : U64) : outcome.leaf_start draft owner j ⦃ r => r.val = head draft owner j ∧ r.val.length = 93 ⦄ := by
  have none_ : (alloc.vec.Vec.new U8).val = [] := by simp
  unfold outcome.leaf_start
  have f0 : (alloc.vec.Vec.new U8).val.length + 21 ≤ 4294967295 := by rw [none_]; simp
  step with add21_says as ⟨o0, h0, n0⟩
  have h0 : o0.val = outcome.LEAF_TAG.val := by simpa using h0
  have n0 : o0.val.length = 21 := by simpa using n0
  have f1 : o0.val.length + 32 ≤ 4294967295 := by omega
  step with add32_says as ⟨o1, h1, n1⟩
  have f2 : o1.val.length + 32 ≤ 4294967295 := by omega
  step with add32_says as ⟨o2, h2, n2⟩
  step with bytes_says as ⟨a, ha⟩
  have f3 : o2.val.length + 8 ≤ 4294967295 := by omega
  step with add8_says as ⟨o3, h3, n3⟩
  refine ⟨?_, by omega⟩
  unfold head
  rw [h3, ha, h2, h1, h0]

theorem leaf_says (draft owner : Key) (j : U64) (names : Slice Key) (few : names.val.length ≤ 1000000) :
    outcome.leaf_text draft owner j names ⦃ r => r.val = head draft owner j ++ flat names.val ⦄ := by
  obtain ⟨st, e, hst, lst⟩ := ends (start_says draft owner j)
  simp only [outcome.leaf_text, e, go]
  unfold outcome.leaf_text_loop
  apply loop.spec_decr_nat (measure := fun (s : alloc.vec.Vec U8 × Usize) => names.val.length - s.2.val)
    (inv := fun (s : alloc.vec.Vec U8 × Usize) => s.1.val = head draft owner j ++ flat (names.val.take s.2.val) ∧ s.2.val ≤ names.val.length)
  · rintro ⟨o, i⟩ ⟨ho, hi⟩
    simp only at ho hi
    simp only [outcome.leaf_text_loop.body]
    have size : o.val.length = 93 + 32 * i.val := by
      rw [ho, List.length_append, ← hst, lst, flat_length, List.length_take]; omega
    split
    · rename_i g
      have g : i.val < names.val.length := by scalar_tac
      step as ⟨x, hx⟩
      have fit : o.val.length + 32 ≤ 4294967295 := by omega
      obtain ⟨o1, e1, h1, _⟩ := ends (add32_says o x fit)
      simp only [e1, go]
      step as ⟨k, hk⟩
      have one : o1.val = head draft owner j ++ flat (names.val.take k.val) := by
        rw [h1, ho, hk, List.take_succ_eq_append_getElem g, ← hx, flat_append, List.append_assoc]
        simp [flat]
      have two : k.val ≤ names.val.length := by omega
      have three : names.val.length - k.val < names.val.length - i.val := by omega
      first | exact ⟨one, two, three⟩ | exact ⟨⟨one, two⟩, three⟩
    · rename_i g
      have g : i.val = names.val.length := by scalar_tac
      simp only [WP.spec_ok]
      rw [ho, g, List.take_length]
  · simp [hst, flat]

/-! ## The bits of a word -/

def byte (w : List U8) (i : Nat) : Nat := match w[i]? with
  | some b => b.val
  | none => 0
theorem byte_is {w : List U8} {i : Nat} (h : i < w.length) : byte w i = w[i].val := by
  simp only [byte, List.getElem?_eq_getElem h]
/-- The bit at place `p`: lowest first in each byte. -/
def on (w : List U8) (p : Nat) : Bool := decide (byte w (p / 8) / 2 ^ (p % 8) % 2 = 1)

theorem apart {a b : Usize} (h : ¬ a = b) : a.val ≠ b.val := fun k => h (UScalar.eq_of_val_eq k)
theorem power_says (i : Usize) (h : i.val < 8) : outcome.power i ⦃ r => r.val = 2 ^ i.val ⦄ := by
  unfold outcome.power
  split
  · rename_i e; simp [e]
  rename_i n0
  split
  · rename_i e; simp [e]
  rename_i n1
  split
  · rename_i e; simp [e]
  rename_i n2
  split
  · rename_i e; simp [e]
  rename_i n3
  split
  · rename_i e; simp [e]
  rename_i n4
  split
  · rename_i e; simp [e]
  rename_i n5
  split
  · rename_i e; simp [e]
  rename_i n6
  have n0 : i.val ≠ 0 := by simpa using apart n0
  have n1 : i.val ≠ 1 := by simpa using apart n1
  have n2 : i.val ≠ 2 := by simpa using apart n2
  have n3 : i.val ≠ 3 := by simpa using apart n3
  have n4 : i.val ≠ 4 := by simpa using apart n4
  have n5 : i.val ≠ 5 := by simpa using apart n5
  have n6 : i.val ≠ 6 := by simpa using apart n6
  have e : i.val = 7 := by omega
  simp [e]

theorem bit_says (word : Slice U8) (p : Usize) (h : p.val / 8 < word.val.length) : outcome.bit word p ⦃ r => r = on word.val p.val ⦄ := by
  unfold outcome.bit
  step as ⟨i, hi⟩
  have hi : i.val = p.val / 8 := by first | simpa using hi | scalar_tac
  have g : i.val < word.val.length := by rw [hi]; exact h
  step as ⟨x, hx⟩
  have hx : x = word.val[p.val / 8] := hx.trans (at_eq _ _ hi)
  step as ⟨r, hr⟩
  have hr : r.val = p.val % 8 := by first | simpa using hr | scalar_tac
  obtain ⟨way, e, hw⟩ := ends (power_says r (by rw [hr]; omega))
  simp only [e, go]
  have pos : way.val ≠ 0 := by rw [hw]; exact Nat.ne_of_gt (Nat.pow_pos (by omega))
  step as ⟨a, ha⟩
  have ha : a.val = x.val / way.val := by first | exact ha | simpa using ha
  step as ⟨b, hb⟩
  have hb : b.val = a.val % 2 := by first | simpa using hb | scalar_tac
  have same : b.val = byte word.val (p.val / 8) / 2 ^ (p.val % 8) % 2 := by rw [hb, ha, hw, hr, byte_is h, hx]
  try simp only [WP.spec_ok]
  unfold on
  rw [← same]
  refine decide_eq_decide.2 ⟨fun k => by rw [k]; simp, fun k => UScalar.eq_of_val_eq (by rw [k]; simp)⟩

theorem half {a b : Nat} (h : a % 2 = 1 ↔ b % 2 = 1) : a % 2 = b % 2 := by omega
theorem byte_one {x y : Nat} (hx : x < 256) (hy : y < 256) (h : ∀ j, j < 8 → (x / 2 ^ j % 2 = 1 ↔ y / 2 ^ j % 2 = 1)) : x = y := by
  have m0 : x / 1 % 2 = y / 1 % 2 := half (h 0 (by omega))
  have m1 : x / 2 % 2 = y / 2 % 2 := half (h 1 (by omega))
  have m2 : x / 4 % 2 = y / 4 % 2 := half (h 2 (by omega))
  have m3 : x / 8 % 2 = y / 8 % 2 := half (h 3 (by omega))
  have m4 : x / 16 % 2 = y / 16 % 2 := half (h 4 (by omega))
  have m5 : x / 32 % 2 = y / 32 % 2 := half (h 5 (by omega))
  have m6 : x / 64 % 2 = y / 64 % 2 := half (h 6 (by omega))
  have m7 : x / 128 % 2 = y / 128 % 2 := half (h 7 (by omega))
  have e7 : x / 128 = y / 128 := by clear m0 m1 m2 m3 m4 m5 m6; omega
  have e6 : x / 64 = y / 64 := by clear m0 m1 m2 m3 m4 m5 m7; omega
  have e5 : x / 32 = y / 32 := by clear m0 m1 m2 m3 m4 m6 m7 e7; omega
  have e4 : x / 16 = y / 16 := by clear m0 m1 m2 m3 m5 m6 m7 e7 e6; omega
  have e3 : x / 8 = y / 8 := by clear m0 m1 m2 m4 m5 m6 m7 e7 e6 e5; omega
  have e2 : x / 4 = y / 4 := by clear m0 m1 m3 m4 m5 m6 m7 e7 e6 e5 e4; omega
  have e1 : x / 2 = y / 2 := by clear m0 m2 m3 m4 m5 m6 m7 e7 e6 e5 e4 e3; omega
  clear m1 m2 m3 m4 m5 m6 m7 e7 e6 e5 e4 e3 e2
  omega
theorem on_at {w : List U8} {i j : Nat} (hi : i < w.length) (hj : j < 8) : on w (8 * i + j) = decide (w[i].val / 2 ^ j % 2 = 1) := by
  have e1 : (8 * i + j) / 8 = i := by omega
  have e2 : (8 * i + j) % 8 = j := by omega
  unfold on
  rw [e1, e2, byte_is hi]
/-- A word is its bits. -/
theorem word_one {a b : List U8} (len : a.length = b.length) (h : ∀ p, p < 8 * a.length → on a p = on b p) : a = b := by
  apply List.ext_getElem len
  intro i h1 h2
  apply UScalar.eq_of_val_eq
  have x : a[i].val < 256 := by scalar_tac
  have y : b[i].val < 256 := by scalar_tac
  refine byte_one x y fun j hj => ?_
  have k := h (8 * i + j) (by omega)
  rw [on_at h1 hj, on_at h2 hj] at k
  exact decide_eq_decide.1 k

/-! ## The names that an act speaks of -/

def zero : Key := Array.repeat 32#usize 0#u8
def nth (l : List Key) (p : Nat) : Key := (l[p]?).getD zero
theorem nth_is {l : List Key} {p : Nat} (h : p < l.length) : nth l p = l[p] := by
  unfold nth; rw [List.getElem?_eq_getElem h]; rfl
theorem nth_left {a b : List Key} {p : Nat} (h : p < a.length) : nth (a ++ b) p = nth a p := by
  unfold nth; rw [List.getElem?_append_left h]
theorem nth_right (a b : List Key) (k : Nat) : nth (a ++ b) (a.length + k) = nth b k := by
  unfold nth; rw [List.getElem?_append_right (Nat.le_add_right _ _), Nat.add_sub_cancel_left]

/-- The name for 0, then that for 1. `own` is the one of the secret that was shown. -/
def pair (b : Bool) (own other : Key) : List Key := if b then [other, own] else [own, other]
/-- The names of the first `n` places, if the shown secrets are those that the word says. -/
def named (σ : Key → Key) (word : List U8) (s o : Nat → Key) : Nat → List Key
  | 0 => []
  | p + 1 => named σ word s o p ++ pair (on word p) (σ (s p)) (o p)
theorem named_next (σ word s o p) : named σ word s o (p + 1) = named σ word s o p ++ pair (on word p) (σ (s p)) (o p) := rfl
theorem named_length (σ word s o n) : (named σ word s o n).length = 2 * n := by
  induction n with
  | zero => rfl
  | succ n ih =>
    have two : (pair (on word n) (σ (s n)) (o n)).length = 2 := by unfold pair; split <;> rfl
    rw [named_next, List.length_append, ih, two]; omega
/-- Of the two names of a place, the one for the word's bit is that of the shown secret. -/
theorem named_at (σ word s o) : ∀ n p, p < n → nth (named σ word s o n) (2 * p + (on word p).toNat) = σ (s p) := by
  intro n
  induction n with
  | zero => intro p h; exact absurd h (Nat.not_lt_zero _)
  | succ n ih =>
    intro p h
    have b : (on word p).toNat ≤ 1 := by cases on word p <;> simp
    rw [named_next]
    rcases Nat.lt_or_ge p n with c | c
    · rw [nth_left (by rw [named_length]; omega)]
      exact ih p c
    · have e : p = n := by omega
      subst e
      have l : 2 * p + (on word p).toNat = (named σ word s o p).length + (on word p).toNat := by rw [named_length]
      rw [l, nth_right]
      cases on word p <;> rfl

/-- What the caller's hashes are: some functions. -/
structure Hashing {T : Type} (i : outcome.Hashes T) (w : T) (σ : Key → Key) (τ : List U8 → Key) (υ : Key → U64 → Key → List U8 → Bool) : Prop where
  secret : ∀ x : Key, i.secret w x = ok (σ x)
  text : ∀ x : Slice U8, i.text w x = ok (τ x.val)
  under : ∀ (r : Key) (j : U64) (l : Key) (p : Slice U8), i.under w r j l p = ok (υ r j l p.val)

theorem placed_says (out : alloc.vec.Vec U8) (b : Bool) (own other : Key) (room : out.val.length + 64 ≤ 4294967295) :
    outcome.placed out b own other ⦃ r => r.val = out.val ++ flat (pair b own other) ⦄ := by
  have r1 : out.val.length + 32 ≤ 4294967295 := by omega
  unfold outcome.placed
  cases b with
  | true =>
    obtain ⟨o1, e1, h1, n1⟩ := ends (add32_says out other r1)
    obtain ⟨o2, e2, h2, _⟩ := ends (add32_says o1 own (by omega))
    simp only [if_true, e1, go, e2, WP.spec_ok]
    rw [h2, h1]
    simp [pair, flat]
  | false =>
    obtain ⟨o1, e1, h1, n1⟩ := ends (add32_says out own r1)
    obtain ⟨o2, e2, h2, _⟩ := ends (add32_says o1 other (by omega))
    simp only [Bool.false_eq_true, if_false, e1, go, e2, WP.spec_ok]
    rw [h2, h1]
    simp [pair, flat]

section
variable {T : Type} {i : outcome.Hashes T} {w : T} {σ : Key → Key} {τ : List U8 → Key} {υ : Key → U64 → Key → List U8 → Bool}

theorem text_of_says (h : Hashing i w σ τ υ) (start : alloc.vec.Vec U8) (word : Slice U8) (S O : Slice Key) (room : start.val.length ≤ 1000)
    (few : S.val.length ≤ 1056) (names : O.val.length = S.val.length) (long : S.val.length = 8 * word.val.length) :
    outcome.text_of i w start word S O ⦃ r => r.val = start.val ++ flat (named σ word.val (nth S.val) (nth O.val) S.val.length) ⦄ := by
  unfold outcome.text_of outcome.text_of_loop
  apply loop.spec_decr_nat (measure := fun (s : alloc.vec.Vec U8 × Usize) => S.val.length - s.2.val)
    (inv := fun (s : alloc.vec.Vec U8 × Usize) => s.1.val = start.val ++ flat (named σ word.val (nth S.val) (nth O.val) s.2.val) ∧ s.2.val ≤ S.val.length)
  · rintro ⟨o, p⟩ ⟨ho, hp⟩
    simp only at ho hp
    simp only [outcome.text_of_loop.body]
    have size : o.val.length = start.val.length + 64 * p.val := by
      rw [ho, List.length_append, flat_length, named_length]; omega
    split
    · rename_i g
      have g : p.val < S.val.length := by scalar_tac
      have gO : p.val < O.val.length := by omega
      step as ⟨s, hs⟩
      step as ⟨t, ht⟩
      have es : nth S.val p.val = s := by rw [nth_is g, hs]
      have et : nth O.val p.val = t := by rw [nth_is gO, ht]
      obtain ⟨b, eb, hb⟩ := ends (bit_says word p (by omega))
      obtain ⟨o1, e1, h1⟩ := ends (placed_says o b (σ s) t (by omega))
      simp only [h.secret, go, eb, e1]
      step as ⟨k, hk⟩
      have one : o1.val = start.val ++ flat (named σ word.val (nth S.val) (nth O.val) k.val) := by
        rw [hk, named_next, flat_append, h1, ho, es, et, hb, List.append_assoc]
      have two : k.val ≤ S.val.length := by omega
      have three : S.val.length - k.val < S.val.length - p.val := by omega
      first | exact ⟨one, two, three⟩ | exact ⟨⟨one, two⟩, three⟩
    · rename_i g
      have g : p.val = S.val.length := by scalar_tac
      simp only [WP.spec_ok]
      rw [ho, g]
  · simp [named, flat]

/-- The text that an act says an owner's leaf has. -/
def said (σ : Key → Key) (draft owner : Key) (j : U64) (word : List U8) (s : outcome.Shown) : List U8 :=
  head draft owner j ++ flat (named σ word (nth s.secrets.val) (nth s.others.val) (8 * word.length))
/-- The secrets shown are this owner's for just this word. -/
structure Fits (σ : Key → Key) (τ : List U8 → Key) (υ : Key → U64 → Key → List U8 → Bool) (draft : Key) (o : outcome.Owner) (j : U64) (word : List U8) (s : outcome.Shown) : Prop where
  short : word.length ≤ 132
  long : s.secrets.val.length = 8 * word.length
  names : s.others.val.length = s.secrets.val.length
  under : υ o.root j (τ (said σ draft o.id j word s)) s.path.val = true

theorem fits_says (h : Hashing i w σ τ υ) (draft : Key) (o : outcome.Owner) (j : U64) (word : Slice U8) (s : outcome.Shown) :
    outcome.fits i w draft o j word s ⦃ r => r = true ↔ Fits σ τ υ draft o j word.val s ⦄ := by
  have most : outcome.MOST_WORD.val = 132 := by simp [outcome.MOST_WORD]
  simp only [outcome.fits]
  split
  · rename_i g
    have g : 132 < word.val.length := by scalar_tac
    simp only [WP.spec_ok, Bool.false_eq_true, false_iff]
    exact fun f => by have := f.short; omega
  rename_i g
  have short : word.val.length ≤ 132 := by scalar_tac
  step as ⟨n, hn⟩
  have hn : n.val = 8 * word.val.length := by first | simpa using hn | scalar_tac
  split
  · rename_i c
    have c : (alloc.vec.Vec.len s.secrets).val ≠ n.val := by first | exact ne_yes c | exact apart c
    rw [len_val, hn] at c
    simp only [WP.spec_ok, Bool.false_eq_true, false_iff]
    exact fun f => c f.long
  rename_i c
  have long : (alloc.vec.Vec.len s.secrets).val = n.val := by first | exact ne_no c | scalar_tac
  rw [len_val, hn] at long
  split
  · rename_i c
    have c : (alloc.vec.Vec.len s.others).val ≠ (alloc.vec.Vec.len s.secrets).val := by first | exact ne_yes c | exact apart c
    rw [len_val, len_val] at c
    simp only [WP.spec_ok, Bool.false_eq_true, false_iff]
    exact fun f => c f.names
  rename_i c
  have names : (alloc.vec.Vec.len s.others).val = (alloc.vec.Vec.len s.secrets).val := by first | exact ne_no c | scalar_tac
  rw [len_val, len_val] at names
  obtain ⟨st, e1, hst, lst⟩ := ends (start_says draft o.id j)
  obtain ⟨tx, e2, htx⟩ := ends (text_of_says h st word (alloc.vec.Vec.deref s.secrets) (alloc.vec.Vec.deref s.others) (by omega)
    (by rw [deref_val]; omega) (by rw [deref_val, deref_val]; exact names) (by rw [deref_val]; exact long))
  have et : (alloc.vec.Vec.deref tx).val = said σ draft o.id j word.val s := by
    rw [deref_val, htx, hst, deref_val, deref_val, long]; rfl
  simp only [e1, go, e2, h.text, h.under, WP.spec_ok]
  rw [et, deref_val]
  exact ⟨fun u => ⟨short, long, names, u⟩, fun f => f.under⟩

theorem all_fit_says (h : Hashing i w σ τ υ) (draft : Key) (owners : Slice outcome.Owner) (j : U64) (word : Slice U8) (shown : Slice outcome.Shown)
    (count : shown.val.length = owners.val.length) {wl : List U8} (hw : word.val = wl) {sl : List outcome.Shown} (hs : shown.val = sl) :
    outcome.all_fit i w draft owners j word shown ⦃ r => r = true ↔
      ∀ (k : Nat) (a : k < owners.val.length) (b : k < sl.length), Fits σ τ υ draft owners.val[k] j wl sl[k] ⦄ := by
  subst hw
  subst hs
  unfold outcome.all_fit outcome.all_fit_loop
  apply loop.spec_decr_nat (measure := fun (k : Usize) => owners.val.length - k.val)
    (inv := fun (k : Usize) => k.val ≤ owners.val.length ∧
      ∀ (q : Nat) (a : q < owners.val.length) (b : q < shown.val.length), q < k.val → Fits σ τ υ draft owners.val[q] j word.val shown.val[q])
  · rintro k ⟨hk, all⟩
    simp only [outcome.all_fit_loop.body]
    split
    · rename_i g
      have g : k.val < owners.val.length := by scalar_tac
      have g2 : k.val < shown.val.length := by omega
      step as ⟨o, ho⟩
      step as ⟨s, hs⟩
      obtain ⟨b, e, hb⟩ := ends (fits_says h draft o j word s)
      rw [ho, hs] at hb
      simp only [e, go]
      cases b with
      | false =>
        simp only [Bool.false_eq_true, Bool.not_false, not_false_eq_true, if_true, if_false, WP.spec_ok, false_iff]
        intro f
        exact Bool.false_ne_true (hb.2 (f k.val g g2))
      | true =>
        simp only [Bool.not_true, Bool.false_eq_true, not_true_eq_false, if_true, if_false]
        step as ⟨n, hn⟩
        refine ⟨by omega, fun q a b l => ?_, by omega⟩
        rcases Nat.lt_or_ge q k.val with c | c
        · exact all q a b c
        · have e : q = k.val := by omega
          subst e
          exact hb.1 rfl
    · rename_i g
      have g : k.val = owners.val.length := by scalar_tac
      simp only [WP.spec_ok, true_iff]
      exact fun q a b => all q a b (by omega)
  · have z : (0#usize : Usize).val = 0 := by simp
    exact ⟨by omega, fun q a b l => by omega⟩

/-! ## The slot in the word -/

def slotOf (w : List U8) : Nat := byte w 0 + 256 * byte w 1 + 65536 * (byte w 2 + 256 * byte w 3)
theorem number_says (a b c d : U8) : outcome.number a b c d ⦃ r => r.val = a.val + 256 * b.val + 65536 * (c.val + 256 * d.val) ⦄ := by
  have la : a.val < 256 := by scalar_tac
  have lb : b.val < 256 := by scalar_tac
  have lc : c.val < 256 := by scalar_tac
  have ld : d.val < 256 := by scalar_tac
  simp only [outcome.number]
  step as ⟨x, hx⟩
  have hx : x.val = a.val := by first | simpa using hx | (rw [hx]; simp) | scalar_tac
  step as ⟨y, hy⟩
  have hy : y.val = b.val := by first | simpa using hy | (rw [hy]; simp) | scalar_tac
  step as ⟨y1, hy1⟩
  have hy1 : y1.val = 256 * b.val := by rw [← hy]; first | simpa using hy1 | scalar_tac
  step as ⟨low, hl⟩
  have hl : low.val = a.val + 256 * b.val := by rw [← hx, ← hy1]; first | exact hl | scalar_tac
  step as ⟨z, hz⟩
  have hz : z.val = c.val := by first | simpa using hz | (rw [hz]; simp) | scalar_tac
  step as ⟨u, hu⟩
  have hu : u.val = d.val := by first | simpa using hu | (rw [hu]; simp) | scalar_tac
  step as ⟨u1, hu1⟩
  have hu1 : u1.val = 256 * d.val := by rw [← hu]; first | simpa using hu1 | scalar_tac
  step as ⟨high, hh⟩
  have hh : high.val = c.val + 256 * d.val := by rw [← hz, ← hu1]; first | exact hh | scalar_tac
  step as ⟨h1, e1⟩
  have e1 : h1.val = 65536 * (c.val + 256 * d.val) := by rw [← hh]; first | simpa using e1 | scalar_tac
  step as ⟨r, hr⟩
  have hr : r.val = low.val + h1.val := by first | exact hr | scalar_tac
  rw [hr, hl, e1]

theorem says_says (word : Slice U8) (slot : U64) : outcome.says word slot ⦃ r => r = true ↔ 4 ≤ word.val.length ∧ slotOf word.val = slot.val ⦄ := by
  simp only [outcome.says]
  split
  · rename_i g
    have g : word.val.length < 4 := by scalar_tac
    simp only [WP.spec_ok, Bool.false_eq_true, false_iff]
    rintro ⟨k, _⟩
    omega
  rename_i g
  have g : 4 ≤ word.val.length := by scalar_tac
  step as ⟨a, ha⟩
  step as ⟨b, hb⟩
  step as ⟨c, hc⟩
  step as ⟨d, hd⟩
  have ea : a.val = byte word.val 0 := by rw [byte_is (by omega)]; exact congrArg (fun x : U8 => x.val) (ha.trans (at_eq _ _ (by simp)))
  have eb : b.val = byte word.val 1 := by rw [byte_is (by omega)]; exact congrArg (fun x : U8 => x.val) (hb.trans (at_eq _ _ (by simp)))
  have ec : c.val = byte word.val 2 := by rw [byte_is (by omega)]; exact congrArg (fun x : U8 => x.val) (hc.trans (at_eq _ _ (by simp)))
  have ed : d.val = byte word.val 3 := by rw [byte_is (by omega)]; exact congrArg (fun x : U8 => x.val) (hd.trans (at_eq _ _ (by simp)))
  obtain ⟨n, e, hn⟩ := ends (number_says a b c d)
  rw [ea, eb, ec, ed] at hn
  simp only [e, go, WP.spec_ok, decide_eq_true_eq]
  constructor
  · intro k
    subst k
    exact ⟨g, hn.symm⟩
  · rintro ⟨_, k⟩
    exact UScalar.eq_of_val_eq (hn.trans k)

/-! ## Whether an act counts -/

structure Counts (σ : Key → Key) (τ : List U8 → Key) (υ : Key → U64 → Key → List U8 → Bool) (draft : Key) (owners : List outcome.Owner) (slot : U64) (acted used : Bool)
    (act : outcome.Act) : Prop where
  slotNew : acted = false
  indexNew : used = false
  slot : 4 ≤ act.word.val.length ∧ slotOf act.word.val = slot.val
  some : owners.length ≠ 0
  count : act.shown.val.length = owners.length
  fit : ∀ (k : Nat) (a : k < owners.length) (b : k < act.shown.val.length), Fits σ τ υ draft owners[k] act.index act.word.val act.shown.val[k]

/-- It counts if all of this holds, and only then. -/
theorem accepted_says (h : Hashing i w σ τ υ) (draft : Key) (owners : Slice outcome.Owner) (slot : U64) (acted used : Bool) (act : outcome.Act) :
    outcome.accepted i w draft owners slot acted used act ⦃ r => r = true ↔ Counts σ τ υ draft owners.val slot acted used act ⦄ := by
  cases acted with
  | true =>
    simp only [outcome.accepted, if_true, WP.spec_ok, Bool.false_eq_true, false_iff]
    exact fun c => absurd c.slotNew (by simp)
  | false =>
  cases used with
  | true =>
    simp only [outcome.accepted, if_true, if_false, WP.spec_ok, Bool.false_eq_true, false_iff]
    exact fun c => absurd c.indexNew (by simp)
  | false =>
  obtain ⟨b, e, hb⟩ := ends (says_says (alloc.vec.Vec.deref act.word) slot)
  rw [deref_val] at hb
  simp only [outcome.accepted, Bool.false_eq_true, if_false, e, go]
  cases b with
  | false =>
    simp only [Bool.false_eq_true, Bool.not_false, not_false_eq_true, if_true, if_false, WP.spec_ok, false_iff]
    exact fun c => Bool.false_ne_true (hb.2 c.slot)
  | true =>
  simp only [Bool.not_true, Bool.false_eq_true, not_true_eq_false, if_true, if_false]
  split
  · rename_i c
    have c : owners.val.length = 0 := by first | scalar_tac | simpa using congrArg UScalar.val c
    simp only [WP.spec_ok, Bool.false_eq_true, false_iff]
    exact fun k => k.some c
  rename_i c
  have some_ : owners.val.length ≠ 0 := by
    have c := apart c
    intro k
    exact c (by first | scalar_tac | simpa using k)
  split
  · rename_i c
    have c : (alloc.vec.Vec.len act.shown).val ≠ (Slice.len owners).val := by first | exact ne_yes c | exact apart c
    have c : act.shown.val.length ≠ owners.val.length := by rw [len_val] at c; simpa using c
    simp only [WP.spec_ok, Bool.false_eq_true, false_iff]
    exact fun k => c k.count
  rename_i c
  have count : (alloc.vec.Vec.len act.shown).val = (Slice.len owners).val := by first | exact ne_no c | scalar_tac
  have count : act.shown.val.length = owners.val.length := by rw [len_val] at count; simpa using count
  refine WP.spec_mono (all_fit_says h draft owners act.index (alloc.vec.Vec.deref act.word) (alloc.vec.Vec.deref act.shown) (by rw [deref_val]; exact count)
    (deref_val _) (deref_val _)) fun r hr => hr.trans ?_
  exact ⟨fun f => ⟨rfl, rfl, hb.1 rfl, some_, count, f⟩, fun k => k.fit⟩

/-- **An act that counts is the circuit's word, if one owner is honest.** That owner named the secrets `names` for this index, and their leaf is the only one that stands there under
their root (`bound`). Whoever posted the act could show only secrets that the run had opened, which are those for the bits of `word` (`opened`). Then the act says `word`, or somebody has found two texts
with one hash. Nothing is asked of the other owners, of the seats, or of who posts. -/
theorem accepted_is_the_circuits_word (h : Hashing i w σ τ υ) {draft : Key} {owners : Slice outcome.Owner} {slot : U64} {acted used : Bool} {act : outcome.Act}
    (yes : outcome.accepted i w draft owners slot acted used act = ok true)
    {k : Nat} (a : k < owners.val.length) {names : Slice Key} {v : alloc.vec.Vec U8} (few : names.val.length ≤ 1000000)
    (made : outcome.leaf_text draft owners.val[k].id act.index names = ok v)
    (bound : ∀ (l : Key) (path : List U8), υ owners.val[k].root act.index l path = true → l = τ v.val)
    {word : List U8} (long : names.val.length = 16 * word.length)
    (opened : ∀ x ∈ act.shown.val, ∀ s ∈ x.secrets.val, ∀ (p : Nat) (b : Bool), p < 8 * word.length → σ s = nth names.val (2 * p + b.toNat) → b = on word p) :
    act.word.val = word ∨ ∃ t : List U8, t ≠ v.val ∧ τ t = τ v.val := by
  have c : Counts σ τ υ draft owners.val slot acted used act := (told yes (accepted_says h draft owners slot acted used act)).1 rfl
  have b : k < act.shown.val.length := by rw [c.count]; exact a
  have f := c.fit k a b
  have leaf := bound _ _ f.under
  by_cases same : said σ draft owners.val[k].id act.index act.word.val act.shown.val[k] = v.val
  · left
    have hv := told made (leaf_says draft owners.val[k].id act.index names few)
    rw [hv] at same
    unfold said at same
    have n := flat_one (List.append_cancel_left same)
    have len := congrArg List.length n
    rw [named_length, long] at len
    refine word_one (by omega) fun p hp => ?_
    have here := named_at σ act.word.val (nth act.shown.val[k].secrets.val) (nth act.shown.val[k].others.val) (8 * act.word.val.length) p hp
    rw [n] at here
    have q : p < act.shown.val[k].secrets.val.length := by rw [f.long]; exact hp
    exact opened _ (List.getElem_mem b) _ (by rw [nth_is q]; exact List.getElem_mem q) p _ (by omega) here.symm
  · exact Or.inr ⟨_, same, leaf⟩

/-- **A held-back act is worth nothing at another slot.** -/
theorem one_slot (h : Hashing i w σ τ υ) {draft : Key} {owners : Slice outcome.Owner} {s t : U64} {x y x1 y1 : Bool} {act : outcome.Act}
    (one : outcome.accepted i w draft owners s x y act = ok true) (two : outcome.accepted i w draft owners t x1 y1 act = ok true) : s = t := by
  have a := ((told one (accepted_says h draft owners s x y act)).1 rfl).slot.2
  have b := ((told two (accepted_says h draft owners t x1 y1 act)).1 rfl).slot.2
  exact UScalar.eq_of_val_eq (a.symm.trans b)

/-- The acts of one request, each its slot and its index. The program has a row for each of both, and says so. -/
inductive Acts (i : outcome.Hashes T) (w : T) (draft : Key) (owners : Slice outcome.Owner) : List (U64 × U64) → Prop
  | none : Acts i w draft owners []
  | act {h} (slot : U64) (act : outcome.Act) (acted used : Bool) : Acts i w draft owners h → (acted = true ↔ slot ∈ h.map (·.1)) → (used = true ↔ act.index ∈ h.map (·.2)) →
      outcome.accepted i w draft owners slot acted used act = ok true → Acts i w draft owners (h ++ [(slot, act.index)])
theorem one_more {l : List U64} {x : U64} (h : l.Nodup) (new : x ∉ l) : (l ++ [x]).Nodup := by
  rw [List.nodup_append]
  refine ⟨h, by simp, fun a ha b hb e => ?_⟩
  have k : b = x := by simpa using hb
  exact new (by rw [← k, ← e]; exact ha)
/-- **Each index once,** whoever asks for it and however often, and each slot too. -/
theorem acts_once (h : Hashing i w σ τ υ) {draft : Key} {owners : Slice outcome.Owner} {l} (a : Acts i w draft owners l) : (l.map (·.2)).Nodup ∧ (l.map (·.1)).Nodup := by
  induction a with
  | none => simp
  | act slot act acted used _ row1 row2 yes ih =>
    have c := (told yes (accepted_says h draft owners slot acted used act)).1 rfl
    have n1 := mt row1.2 (by simp [c.slotNew])
    have n2 := mt row2.2 (by simp [c.indexNew])
    rw [List.map_append, List.map_append]
    exact ⟨one_more ih.1 n2, one_more ih.2 n1⟩
end

#print axioms index_says
#print axioms index_once
#print axioms leaf_says
#print axioms flat_one
#print axioms bit_says
#print axioms word_one
#print axioms says_says
#print axioms accepted_says
#print axioms accepted_is_the_circuits_word
#print axioms one_slot
#print axioms acts_once
end OutcomeProof
