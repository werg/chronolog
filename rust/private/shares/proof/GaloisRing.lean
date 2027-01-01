import Mathlib
/-!
The ring of the shares, over any ring of words: `R[X] / (X^5 + X^2 + 1)`, written out in five coefficients. It is a commutative ring, and where a power of 2 is 0 in `R`,
the points of the 31 seats and of the word differ by units. Nothing here speaks of the Rust. `SharesProof` says that the Rust counts in this ring.
-/
namespace Shares

@[ext] structure Gal (R : Type) where
  c0 : R
  c1 : R
  c2 : R
  c3 : R
  c4 : R

namespace Gal
variable {R : Type} [CommRing R]

instance : Zero (Gal R) := ⟨⟨0, 0, 0, 0, 0⟩⟩
instance : One (Gal R) := ⟨⟨1, 0, 0, 0, 0⟩⟩
instance : Add (Gal R) := ⟨fun a b => ⟨a.c0 + b.c0, a.c1 + b.c1, a.c2 + b.c2, a.c3 + b.c3, a.c4 + b.c4⟩⟩
instance : Neg (Gal R) := ⟨fun a => ⟨-a.c0, -a.c1, -a.c2, -a.c3, -a.c4⟩⟩
instance : Mul (Gal R) := ⟨fun a b => ⟨
  a.c0 * b.c0 - (a.c1 * b.c4 + a.c2 * b.c3 + a.c3 * b.c2 + a.c4 * b.c1) + a.c4 * b.c4,
  a.c0 * b.c1 + a.c1 * b.c0 - (a.c2 * b.c4 + a.c3 * b.c3 + a.c4 * b.c2),
  a.c0 * b.c2 + a.c1 * b.c1 + a.c2 * b.c0 - (a.c1 * b.c4 + a.c2 * b.c3 + a.c3 * b.c2 + a.c4 * b.c1) - (a.c3 * b.c4 + a.c4 * b.c3) + a.c4 * b.c4,
  a.c0 * b.c3 + a.c1 * b.c2 + a.c2 * b.c1 + a.c3 * b.c0 - (a.c2 * b.c4 + a.c3 * b.c3 + a.c4 * b.c2) - a.c4 * b.c4,
  a.c0 * b.c4 + a.c1 * b.c3 + a.c2 * b.c2 + a.c3 * b.c1 + a.c4 * b.c0 - (a.c3 * b.c4 + a.c4 * b.c3)⟩⟩

theorem zero_def : (0 : Gal R) = ⟨0, 0, 0, 0, 0⟩ := rfl
theorem one_def : (1 : Gal R) = ⟨1, 0, 0, 0, 0⟩ := rfl
theorem add_def (a b : Gal R) : a + b = ⟨a.c0 + b.c0, a.c1 + b.c1, a.c2 + b.c2, a.c3 + b.c3, a.c4 + b.c4⟩ := rfl
theorem neg_def (a : Gal R) : -a = ⟨-a.c0, -a.c1, -a.c2, -a.c3, -a.c4⟩ := rfl
theorem mul_def (a b : Gal R) : a * b = ⟨
  a.c0 * b.c0 - (a.c1 * b.c4 + a.c2 * b.c3 + a.c3 * b.c2 + a.c4 * b.c1) + a.c4 * b.c4,
  a.c0 * b.c1 + a.c1 * b.c0 - (a.c2 * b.c4 + a.c3 * b.c3 + a.c4 * b.c2),
  a.c0 * b.c2 + a.c1 * b.c1 + a.c2 * b.c0 - (a.c1 * b.c4 + a.c2 * b.c3 + a.c3 * b.c2 + a.c4 * b.c1) - (a.c3 * b.c4 + a.c4 * b.c3) + a.c4 * b.c4,
  a.c0 * b.c3 + a.c1 * b.c2 + a.c2 * b.c1 + a.c3 * b.c0 - (a.c2 * b.c4 + a.c3 * b.c3 + a.c4 * b.c2) - a.c4 * b.c4,
  a.c0 * b.c4 + a.c1 * b.c3 + a.c2 * b.c2 + a.c3 * b.c1 + a.c4 * b.c0 - (a.c3 * b.c4 + a.c4 * b.c3)⟩ := rfl

set_option maxHeartbeats 1600000 in
/-- **It is a commutative ring.** -/
instance : CommRing (Gal R) := CommRing.ofMinimalAxioms
  (by intro a b c; ext <;> simp only [add_def] <;> ring)
  (by intro a; ext <;> simp only [add_def, zero_def] <;> ring)
  (by intro a; ext <;> simp only [add_def, zero_def, neg_def] <;> ring)
  (by intro a b c; ext <;> simp only [mul_def] <;> ring)
  (by intro a b; ext <;> simp only [mul_def] <;> ring)
  (by intro a; ext <;> simp only [mul_def, one_def] <;> ring)
  (by intro a b c; ext <;> simp only [mul_def, add_def] <;> ring)

theorem sub_def (a b : Gal R) : a - b = ⟨a.c0 - b.c0, a.c1 - b.c1, a.c2 - b.c2, a.c3 - b.c3, a.c4 - b.c4⟩ := by
  rw [sub_eq_add_neg]; ext <;> simp only [add_def, neg_def] <;> ring

/-- **And it is the one that the scheme names:** `X^5 + X^2 + 1 = 0`. -/
theorem modulus : (⟨0, 1, 0, 0, 0⟩ : Gal R) ^ 5 + (⟨0, 1, 0, 0, 0⟩ : Gal R) ^ 2 + 1 = 0 := by
  -- One power at a time: expanding all of them at once is too much for `ring`
  have h2 : (⟨0, 1, 0, 0, 0⟩ : Gal R) ^ 2 = ⟨0, 0, 1, 0, 0⟩ := by
    rw [sq]; ext <;> simp only [mul_def] <;> ring
  have h3 : (⟨0, 1, 0, 0, 0⟩ : Gal R) ^ 3 = ⟨0, 0, 0, 1, 0⟩ := by
    rw [pow_succ, h2]; ext <;> simp only [mul_def] <;> ring
  have h4 : (⟨0, 1, 0, 0, 0⟩ : Gal R) ^ 4 = ⟨0, 0, 0, 0, 1⟩ := by
    rw [pow_succ, h3]; ext <;> simp only [mul_def] <;> ring
  have h5 : (⟨0, 1, 0, 0, 0⟩ : Gal R) ^ 5 = ⟨-1, 0, -1, 0, 0⟩ := by
    rw [pow_succ, h4]; ext <;> simp only [mul_def] <;> ring
  rw [h5, h2]
  ext <;> simp only [add_def, one_def, zero_def] <;> ring

theorem two_mul_def (a : Gal R) : 2 * a = ⟨2 * a.c0, 2 * a.c1, 2 * a.c2, 2 * a.c3, 2 * a.c4⟩ := by
  rw [two_mul]; ext <;> simp only [add_def] <;> ring

theorem two_pow (n : ℕ) : (2 : Gal R) ^ n = ⟨2 ^ n, 0, 0, 0, 0⟩ := by
  induction n with
  | zero => rw [pow_zero, pow_zero]; rfl
  | succ n ih => rw [pow_succ', ih, two_mul_def]; ext <;> simp only [pow_succ'] <;> ring
theorem two_ends (h : (2 : R) ^ 128 = 0) : (2 : Gal R) ^ 128 = 0 := by rw [two_pow, h]; rfl

/-! ## From whole numbers -/

def cast (a : Gal ℤ) : Gal R := ⟨(a.c0 : R), (a.c1 : R), (a.c2 : R), (a.c3 : R), (a.c4 : R)⟩
theorem cast_mul (a b : Gal ℤ) : (cast (a * b) : Gal R) = cast a * cast b := by
  ext <;> simp only [cast, mul_def] <;> push_cast <;> ring
theorem cast_add (a b : Gal ℤ) : (cast (a + b) : Gal R) = cast a + cast b := by
  ext <;> simp only [cast, add_def] <;> push_cast <;> ring
theorem cast_sub (a b : Gal ℤ) : (cast (a - b) : Gal R) = cast a - cast b := by
  ext <;> simp only [cast, sub_def] <;> push_cast <;> ring
theorem cast_two_mul (a : Gal ℤ) : (cast (2 * a) : Gal R) = 2 * cast a := by rw [two_mul, cast_add, two_mul]

/-- The five bits of a number. -/
def bits (n : ℕ) : Gal ℤ := ⟨((n % 2 : ℕ) : ℤ), ((n / 2 % 2 : ℕ) : ℤ), ((n / 4 % 2 : ℕ) : ℤ), ((n / 8 % 2 : ℕ) : ℤ), ((n / 16 % 2 : ℕ) : ℤ)⟩
/-- The point of seat `n`. -/
def pt (n : ℕ) : Gal R := cast (bits n)
theorem pt_zero : (pt 0 : Gal R) = 0 := by ext <;> simp [pt, bits, cast, zero_def]
theorem pt_one : (pt 1 : Gal R) = 1 := by ext <;> simp [pt, bits, cast, one_def]

/-- The number whose bits an element has modulo 2. -/
def low (a : Gal ℤ) : ℕ := (a.c0 % 2).toNat + 2 * (a.c1 % 2).toNat + 4 * (a.c2 % 2).toNat + 8 * (a.c3 % 2).toNat + 16 * (a.c4 % 2).toNat
theorem digit (x : ℤ) : ∃ r : ℕ, (x % 2).toNat = r ∧ (r : ℤ) = x % 2 ∧ r < 2 := by
  have h := Int.toNat_of_nonneg (Int.emod_nonneg x (by norm_num : (2 : ℤ) ≠ 0))
  have k := Int.emod_lt_of_pos x (by norm_num : (0 : ℤ) < 2)
  exact ⟨(x % 2).toNat, rfl, h, by omega⟩
theorem low_lt (a : Gal ℤ) : low a < 32 := by
  obtain ⟨r0, e0, _, _⟩ := digit a.c0
  obtain ⟨r1, e1, _, _⟩ := digit a.c1
  obtain ⟨r2, e2, _, _⟩ := digit a.c2
  obtain ⟨r3, e3, _, _⟩ := digit a.c3
  obtain ⟨r4, e4, _, _⟩ := digit a.c4
  rw [low, e0, e1, e2, e3, e4]; omega
theorem low_says (a : Gal ℤ) : ∃ e, a = bits (low a) + 2 * e := by
  obtain ⟨r0, e0, h0, l0⟩ := digit a.c0
  obtain ⟨r1, e1, h1, l1⟩ := digit a.c1
  obtain ⟨r2, e2, h2, l2⟩ := digit a.c2
  obtain ⟨r3, e3, h3, l3⟩ := digit a.c3
  obtain ⟨r4, e4, h4, l4⟩ := digit a.c4
  refine ⟨⟨a.c0 / 2, a.c1 / 2, a.c2 / 2, a.c3 / 2, a.c4 / 2⟩, ?_⟩
  have s : low a = r0 + 2 * r1 + 4 * r2 + 8 * r3 + 16 * r4 := by rw [low, e0, e1, e2, e3, e4]
  have b0 : low a % 2 = r0 := by omega
  have b1 : low a / 2 % 2 = r1 := by omega
  have b2 : low a / 4 % 2 = r2 := by omega
  have b3 : low a / 8 % 2 = r3 := by omega
  have b4 : low a / 16 % 2 = r4 := by omega
  rw [two_mul_def]
  ext <;> simp only [add_def, bits, b0, b1, b2, b3, b4] <;> omega

/-- `x` has the bits of `n` modulo 2. -/
def Near (x : Gal R) (n : ℕ) : Prop := ∃ e, x = pt n + 2 * e
theorem near_cast (a : Gal ℤ) : Near (cast a : Gal R) (low a) := by
  obtain ⟨e, h⟩ := low_says a
  have k : (cast a : Gal R) = cast (bits (low a) + 2 * e) := congrArg cast h
  exact ⟨cast e, k.trans (by rw [cast_add, cast_two_mul, pt])⟩
theorem near_mul {x y : Gal R} {a b : ℕ} (hx : Near x a) (hy : Near y b) : Near (x * y) (low (bits a * bits b)) := by
  obtain ⟨e, hx⟩ := hx
  obtain ⟨f, hy⟩ := hy
  obtain ⟨g, hg⟩ := near_cast (R := R) (bits a * bits b)
  rw [cast_mul] at hg
  have hg : pt a * pt b = pt (low (bits a * bits b)) + 2 * g := hg
  refine ⟨g + pt a * f + e * pt b + 2 * e * f, ?_⟩
  rw [hx, hy]; linear_combination hg
theorem near_one {x : Gal R} (h : Near x 1) : ∃ e, x = 1 + 2 * e := by rwa [Near, pt_one] at h

/-! ## The field of 32 elements, by going through it -/

def look (l : List ℕ) (n : ℕ) : ℕ := l.getD n 0
/-- Squares, 24th and 6th powers, and the 30th, which is the inverse. -/
def sq := look [0, 1, 4, 5, 16, 17, 20, 21, 10, 11, 14, 15, 26, 27, 30, 31, 13, 12, 9, 8, 29, 28, 25, 24, 7, 6, 3, 2, 23, 22, 19, 18]
def p24 := look [0, 1, 30, 9, 19, 11, 21, 27, 17, 29, 12, 22, 31, 10, 26, 25, 8, 15, 20, 5, 28, 2, 24, 16, 13, 7, 18, 14, 4, 23, 3, 6]
def p6 := look [0, 1, 10, 31, 14, 18, 24, 16, 3, 6, 5, 20, 11, 19, 17, 29, 30, 9, 25, 26, 7, 13, 28, 2, 4, 23, 15, 8, 27, 21, 12, 22]
def p30 := look [0, 1, 18, 28, 9, 23, 14, 12, 22, 4, 25, 16, 7, 15, 6, 13, 11, 24, 2, 29, 30, 26, 8, 5, 17, 10, 21, 31, 3, 19, 20, 27]
theorem sq_says : ∀ a : Fin 32, low (bits a.val * bits a.val) = sq a.val ∧ sq a.val < 32 := by decide +kernel
theorem p24_says : ∀ a : Fin 32, low (bits (sq (sq (sq (sq a.val)))) * bits (sq (sq (sq a.val)))) = p24 a.val := by decide +kernel
theorem p6_says : ∀ a : Fin 32, low (bits (sq (sq a.val)) * bits (sq a.val)) = p6 a.val := by decide +kernel
theorem p30_says : ∀ a : Fin 32, low (bits (p24 a.val) * bits (p6 a.val)) = p30 a.val := by decide +kernel
theorem p31_says : ∀ a : Fin 32, a.val ≠ 0 → low (bits a.val * bits (p30 a.val)) = 1 := by decide +kernel
theorem apart : ∀ a b : Fin 32, a.val ≠ b.val → low (bits a.val - bits b.val) ≠ 0 := by decide +kernel

theorem near_sq {x : Gal R} {a : ℕ} (h : Near x a) (l : a < 32) : Near (x * x) (sq a) ∧ sq a < 32 := by
  have t : low (bits a * bits a) = sq a ∧ sq a < 32 := sq_says ⟨a, l⟩
  have k := near_mul h h
  rw [t.1] at k
  exact ⟨k, t.2⟩
/-- What isn't 0 modulo 2 has an inverse modulo 2: its 30th power. -/
theorem start {x x2 x4 x8 x16 : Gal R} {a : ℕ} (h : Near x a) (l : a < 32) (n : a ≠ 0) (e2 : x2 = x * x) (e4 : x4 = x2 * x2) (e8 : x8 = x4 * x4)
    (e16 : x16 = x8 * x8) : ∃ e, x * (x16 * x8 * (x4 * x2)) = 1 + 2 * e := by
  obtain ⟨n2, l2⟩ := near_sq h l
  rw [← e2] at n2
  obtain ⟨n4, l4⟩ := near_sq n2 l2
  rw [← e4] at n4
  obtain ⟨n8, l8⟩ := near_sq n4 l4
  rw [← e8] at n8
  obtain ⟨n16, _⟩ := near_sq n8 l8
  rw [← e16] at n16
  have u := near_mul n16 n8
  have v := near_mul n4 n2
  have t24 : low (bits (sq (sq (sq (sq a)))) * bits (sq (sq (sq a)))) = p24 a := p24_says ⟨a, l⟩
  have t6 : low (bits (sq (sq a)) * bits (sq a)) = p6 a := p6_says ⟨a, l⟩
  have t30 : low (bits (p24 a) * bits (p6 a)) = p30 a := p30_says ⟨a, l⟩
  have t31 : low (bits a * bits (p30 a)) = 1 := p31_says ⟨a, l⟩ n
  rw [t24] at u
  rw [t6] at v
  have w := near_mul u v
  rw [t30] at w
  have z := near_mul h w
  rw [t31] at z
  exact near_one z
/-- One step: twice as many bits are right. -/
theorem double {x y P e : Gal R} (h : x * y = 1 + P * e) : ∃ f, x * (y * (1 + 1 - x * y)) = 1 + P * P * f :=
  ⟨-(e * e), by linear_combination (-(x * y - 1 + P * e)) * h⟩

theorem near_diff {a b : ℕ} (ha : a < 32) (hb : b < 32) (h : a ≠ b) :
    ∃ m, m < 32 ∧ m ≠ 0 ∧ Near (pt a - pt b : Gal R) m := by
  have k := near_cast (R := R) (bits a - bits b)
  rw [cast_sub] at k
  exact ⟨low (bits a - bits b), low_lt _, apart ⟨a, ha⟩ ⟨b, hb⟩ h, k⟩
/-- **What isn't 0 modulo 2 is a unit.** -/
theorem unit_of_near (two : (2 : R) ^ 128 = 0) {x : Gal R} {m : ℕ} (l : m < 32) (n : m ≠ 0) (h : Near x m) : IsUnit x := by
  obtain ⟨e1, h1⟩ := start h l n rfl rfl rfl rfl
  obtain ⟨e2, h2⟩ := double h1
  obtain ⟨e3, h3⟩ := double h2
  obtain ⟨e4, h4⟩ := double h3
  obtain ⟨e5, h5⟩ := double h4
  obtain ⟨e6, h6⟩ := double h5
  obtain ⟨e7, h7⟩ := double h6
  obtain ⟨e8, h8⟩ := double h7
  refine isUnit_iff_exists_inv.2 ⟨_, h8.trans ?_⟩
  linear_combination e8 * two_ends two
/-- **The points of two different seats differ by a unit, and so does each from 0, where the word lies.** -/
theorem unit_diff (two : (2 : R) ^ 128 = 0) {a b : ℕ} (ha : a < 32) (hb : b < 32) (h : a ≠ b) : IsUnit (pt a - pt b : Gal R) := by
  obtain ⟨m, l, n, k⟩ := near_diff (R := R) ha hb h
  exact unit_of_near two l n k

/-- The elements that are words. -/
def Words : AddSubgroup (Gal R) where
  carrier := {a | a.c1 = 0 ∧ a.c2 = 0 ∧ a.c3 = 0 ∧ a.c4 = 0}
  zero_mem' := by simp [zero_def]
  add_mem' := by
    rintro a b ⟨a1, a2, a3, a4⟩ ⟨b1, b2, b3, b4⟩
    simp [add_def, a1, a2, a3, a4, b1, b2, b3, b4]
  neg_mem' := by
    rintro a ⟨a1, a2, a3, a4⟩
    simp [neg_def, a1, a2, a3, a4]
end Gal
end Shares

#print axioms Shares.Gal.modulus
#print axioms Shares.Gal.unit_diff
