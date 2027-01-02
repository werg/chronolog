import Mathlib
import GaloisRing
import Sharing
/-!
Why the engine's steps are right, as mathematics over any commutative ring. Nothing here speaks of the Rust: `EngineProof` does.

To hide is said as in `Sharing`: between what could have been drawn for one hidden value and for another there is a bijection under which everybody who looks sees the very
same. Whole runs, in which a liar chooses each message after all it saw before, are **not** treated here. README.md says so.
-/
open Polynomial Finset Shares
namespace Engine
variable {A : Type} [CommRing A]

/-! ## The check -/

/-- Any two different elements differ by a unit. -/
def Far (T : Finset A) : Prop := ∀ a ∈ T, ∀ b ∈ T, a ≠ b → IsUnit (a - b)

open Classical in
/-- **A wrong claim is rarely lost in the sum.** `e` says by how much each claim is wrong, and `d` what was added without a factor, before the factors were known. If one
claim is wrong at all, at most one in `|T|` of the factors makes the sum right. -/
theorem sum_rarely {n : ℕ} {T : Finset A} (far : Far T) (d : A) (e : Fin n → A) {l : Fin n} (wrong : e l ≠ 0) :
    (univ.filter fun c : Fin n → T => d + ∑ i, (c i : A) * e i = 0).card * T.card ≤ T.card ^ n := by
  have inj : Set.InjOn (fun p : (Fin n → T) × T => Function.update p.1 l p.2)
      (((univ.filter fun c : Fin n → T => d + ∑ i, (c i : A) * e i = 0) ×ˢ (univ : Finset T) : Finset ((Fin n → T) × T)) : Set ((Fin n → T) × T)) := by
    rintro ⟨c, t⟩ hc ⟨c', t'⟩ hc' h
    have hc : d + ∑ i, (c i : A) * e i = 0 := (mem_filter.1 (mem_product.1 (mem_coe.1 hc)).1).2
    have hc' : d + ∑ i, (c' i : A) * e i = 0 := (mem_filter.1 (mem_product.1 (mem_coe.1 hc')).1).2
    have h : Function.update c l t = Function.update c' l t' := h
    have ht : t = t' := by simpa using congrFun h l
    have off : ∀ i, i ≠ l → c i = c' i := fun i ne => by simpa [Function.update_of_ne ne] using congrFun h i
    have s : ∑ i, ((c i : A) * e i - (c' i : A) * e i) = ((c l : A) - c' l) * e l := by
      rw [sum_eq_single l]
      · ring
      · intro i _ ne; rw [off i ne, sub_self]
      · intro no; exact absurd (mem_univ l) no
    rw [sum_sub_distrib] at s
    have z : ((c l : A) - c' l) * e l = 0 := by rw [← s]; linear_combination hc - hc'
    have same : c l = c' l := by
      by_contra ne
      exact wrong ((far _ (c l).2 _ (c' l).2 fun k => ne (Subtype.ext k)).mul_right_eq_zero.1 z)
    have all : c = c' := by
      funext i
      by_cases k : i = l
      · rw [k, same]
      · exact off i k
    rw [all, ht]
  have le := card_le_card_of_injOn (t := (univ : Finset (Fin n → T))) _ (by intro _ _; simp) inj
  have a : (univ : Finset T).card = T.card := by rw [card_univ, Fintype.card_coe]
  have b : (univ : Finset (Fin n → T)).card = T.card ^ n := by
    first | rw [card_univ, Fintype.card_fun, Fintype.card_coe, Fintype.card_fin] | simp
  rw [card_product, a, b] at le
  exact le

/-- **What a fold does.** `left` and `right` are what the seats got for `x0 y1` and `x1 y0`. If both are right, the new claim is wrong by `l` times what the old one was. -/
theorem fold_says {n : ℕ} (x0 x1 y0 y1 : Fin n → A) (l z left right : A) :
    (left + (z + right * l) * l) - ∑ i, (x0 i + x1 i * l) * (y1 i + y0 i * l) =
      (left - ∑ i, x0 i * y1 i) + l * ((z - (∑ i, x0 i * y0 i + ∑ i, x1 i * y1 i)) + l * (right - ∑ i, x1 i * y0 i)) := by
  have e : ∑ i, (x0 i + x1 i * l) * (y1 i + y0 i * l) =
      ∑ i, x0 i * y1 i + (l * ∑ i, x0 i * y0 i + l * ∑ i, x1 i * y1 i) + l * l * ∑ i, x1 i * y0 i := by
    rw [mul_sum, mul_sum, mul_sum, ← sum_add_distrib, ← sum_add_distrib, ← sum_add_distrib]
    exact sum_congr rfl fun i _ => by ring
  rw [e]; ring

open Classical in
/-- **A wrong sum rarely becomes a right one,** whatever was sent for the fold: for at most two of the `l`. `d` is what the sum is wrong by, and `a` and `b` what the two
products are (`fold_says`), all of them fixed before `l` is known. -/
theorem fold_rarely {T : Finset A} (far : Far T) (a b : A) {d : A} (wrong : d ≠ 0) : (T.filter fun l => a + l * (d + l * b) = 0).card ≤ 2 := by
  by_contra big
  obtain ⟨p, q, r, hp, hq, hr, pq, pr, qr⟩ := two_lt_card_iff.1 (not_le.1 big)
  obtain ⟨hp, ep⟩ := mem_filter.1 hp
  obtain ⟨hq, eq⟩ := mem_filter.1 hq
  obtain ⟨hr, er⟩ := mem_filter.1 hr
  have one : d + b * (p + q) = 0 := (far p hp q hq pq).mul_right_eq_zero.1 (by linear_combination ep - eq)
  have two : d + b * (p + r) = 0 := (far p hp r hr pr).mul_right_eq_zero.1 (by linear_combination ep - er)
  have none : b = 0 := (far q hq r hr qr).mul_right_eq_zero.1 (by linear_combination one - two)
  exact wrong (by rw [none] at one; linear_combination one)

/-- **What is shown at the end says nothing** of the two factors that are left: for two others the mask could have been such that the same is shown. -/
theorem last_hides {l mu : A} (hl : IsUnit l) (hm : IsUnit mu) (x y x' y' : A) :
    ∃ e : A × A ≃ A × A, ∀ m, x' + (e m).1 * l = x + m.1 * l ∧ (e m).2 * mu + y' * l = m.2 * mu + y * l := by
  obtain ⟨li, h1⟩ := isUnit_iff_exists_inv.1 hl
  obtain ⟨mi, h2⟩ := isUnit_iff_exists_inv.1 hm
  refine ⟨Equiv.addRight ((x - x') * li, (y - y') * l * mi), fun m => ⟨?_, ?_⟩⟩
  · show x' + (m.1 + (x - x') * li) * l = x + m.1 * l
    linear_combination (x - x') * h1
  · show (m.2 + (y - y') * l * mi) * mu + y' * l = m.2 * mu + y * l
    linear_combination (y - y') * l * h2

/-! ## Random numbers of drawn seats -/

/-- **One honest dealer more than there are liars is enough.** `x` are the points of `n = t + 1` honest dealers and `r` what they drew. Whatever the others added (`d`),
the `n` sums are a bijection of it, so they are as random as it is. -/
theorem mixed {n : ℕ} (x : Fin n → A) (far : ∀ i j, i ≠ j → IsUnit (x i - x j)) (d : Fin n → A) :
    Function.Bijective fun (r : Fin n → A) (j : Fin n) => d j + ∑ i, x i ^ (j : ℕ) * r i := by
  have u : IsUnit (Matrix.vandermonde x).transpose := by
    rw [Matrix.isUnit_iff_isUnit_det, Matrix.det_transpose, Matrix.det_vandermonde, IsUnit.prod_univ_iff]
    intro i
    rw [IsUnit.prod_iff]
    intro j hj
    exact far j i (mem_Ioi.1 hj).ne'
  have b : Function.Bijective (Matrix.vandermonde x).transpose.mulVec := ⟨Matrix.mulVec_injective_of_isUnit u, Matrix.mulVec_surjective_iff_isUnit.2 u⟩
  have e : (fun (r : Fin n → A) (j : Fin n) => d j + ∑ i, x i ^ (j : ℕ) * r i) = (Equiv.addLeft d) ∘ (Matrix.vandermonde x).transpose.mulVec := by
    first
      | rfl
      | (funext r j; simp [Matrix.mulVec, dotProduct, Matrix.vandermonde_apply])
  rw [e]
  exact (Equiv.addLeft d).bijective.comp b

theorem through_const {x : ℕ → A} {n : ℕ} (hx : Apart x n) (pos : 0 < n) (c t : A) : through x n (fun _ => c) t = c := by
  have k := through_says hx (C c) (lt_of_le_of_lt degree_C_le (by exact_mod_cast pos)) t
  simpa using k
theorem through_mul (x : ℕ → A) (n : ℕ) (v : ℕ → A) (c t : A) : through x n (fun i => v i * c) t = through x n v t * c := by
  unfold through; rw [sum_mul]; exact sum_congr rfl fun i _ => by ring

/-- `u^2 + u = v^2 + v` and `w (1 + 2 v) = 1`: then `(1 + v + u) w` is its own square, -/
theorem bit_square {u v w : A} (q : u * u + u = v * v + v) (h : w * (1 + (v + v)) = 1) : (1 + v + u) * w * ((1 + v + u) * w) = (1 + v + u) * w := by
  linear_combination w * w * q + (1 + v + u) * w * h
/-- and in the ring of the shares that is 0 or 1. -/
theorem bit_is {R : Type} [CommRing R] (two : (2 : R) ^ 128 = 0) (whole : ∀ r : R, ∃ z : ℤ, (z : R) = r) {b : Gal R} (h : b * b = b) : b = 0 ∨ b = 1 := by
  obtain ⟨c0, h0⟩ := whole b.c0
  obtain ⟨c1, h1⟩ := whole b.c1
  obtain ⟨c2, h2⟩ := whole b.c2
  obtain ⟨c3, h3⟩ := whole b.c3
  obtain ⟨c4, h4⟩ := whole b.c4
  have e : (Gal.cast ⟨c0, c1, c2, c3, c4⟩ : Gal R) = b := by ext <;> simp only [Gal.cast, h0, h1, h2, h3, h4]
  obtain ⟨s, hs⟩ := Gal.near_cast (R := R) ⟨c0, c1, c2, c3, c4⟩
  rw [e] at hs
  by_cases z : Gal.low ⟨c0, c1, c2, c3, c4⟩ = 0
  · left
    rw [z, Gal.pt_zero, zero_add] at hs
    have n : Gal.Near (1 - b) 1 := ⟨-s, by rw [Gal.pt_one]; linear_combination -hs⟩
    exact (Gal.unit_of_near two (by norm_num) one_ne_zero n).mul_right_eq_zero.1 (by linear_combination -h)
  · right
    have k : b * (b - 1) = 0 := by linear_combination h
    exact sub_eq_zero.1 ((Gal.unit_of_near two (Gal.low_lt _) z ⟨s, hs⟩).mul_right_eq_zero.1 k)
/-- **Nobody knows which.** With `-1 - u` in place of `u` the very same is opened, and the bit is the other one. -/
theorem bit_hidden {u v w : A} (h : w * (1 + (v + v)) = 1) :
    (-1 - u) * (-1 - u) + (-1 - u) = u * u + u ∧ (1 + v + (-1 - u)) * w = 1 - (1 + v + u) * w :=
  ⟨by ring, by linear_combination h⟩
/-- Each seat reckons with its share of `u`, and what comes out are shares of the bit. -/
theorem bit_shared {x : ℕ → A} {n : ℕ} (hx : Apart x n) (pos : 0 < n) (u : ℕ → A) (v w : A) :
    through x n (fun i => (1 + v + u i) * w) 0 = (1 + v + through x n u 0) * w := by
  rw [through_mul, through_add, through_const hx pos]

/-! ## Opening under a mask -/

/-- **Lies only add.** `x` are the points of `n = t + 1` honest seats, `w` is the sum of products, `r` the mask's polynomial, and `o i` what seat `i` was told that `w + r` is.
Whatever that was, the seats hold shares of one word, and it is `w` plus a number that follows from what was said alone: by how much it differs from what is right. -/
theorem lie_adds {x : ℕ → A} {n : ℕ} (hx : Apart x n) (pos : 0 < n) (r : A[X]) (dr : r.degree < (n : WithBot ℕ)) (w : A) (o : ℕ → A) :
    through x n (fun i => o i - r.eval (x i)) 0 = w + through x n (fun i => o i - (w + r.eval 0)) 0 := by
  have dq : (C (w + r.eval 0) - r).degree < (n : WithBot ℕ) :=
    mem_degreeLT.1 (Submodule.sub_mem _ (mem_degreeLT.2 (lt_of_le_of_lt degree_C_le (by exact_mod_cast pos))) (mem_degreeLT.2 dr))
  have k := through_says hx _ dq 0
  have e : through x n (fun i => o i - r.eval (x i)) 0 =
      through x n (fun i => (o i - (w + r.eval 0)) + (C (w + r.eval 0) - r).eval (x i)) 0 :=
    through_congr (fun i _ => by rw [eval_sub, eval_C]; ring) 0
  rw [e, through_add, k, eval_sub, eval_C]; ring
/-- The same for who opens: wrong messages (`e`) add a number that follows from them alone. `s` is the polynomial of product, mask and 0 together, and all `n = 2t + 1` shares
are used. -/
theorem lie_opens {x : ℕ → A} {n : ℕ} (hx : Apart x n) (s : A[X]) (ds : s.degree < (n : WithBot ℕ)) (e : ℕ → A) :
    through x n (fun i => s.eval (x i) + e i) 0 = s.eval 0 + through x n e 0 := by
  rw [through_add, through_says hx s ds]

/-- **What is sent for a product says nothing.** `f` and `f'` are two products' polynomials that look the same to the `t` seats of `B`. Then there are `u` and `v`, to be added
to the mask and to the share of 0, which those seats don't see either, and with which *every* seat sends the very same. -/
theorem opened_hides {p : ℕ → A} {B : Finset ℕ} {t : ℕ} (c : B.card ≤ t) (hB : ∀ j ∈ B, IsUnit (0 - p j)) (f f' : A[X])
    (df : f.degree < ((2 * t + 1 : ℕ) : WithBot ℕ)) (df' : f'.degree < ((2 * t + 1 : ℕ) : WithBot ℕ)) (same : ∀ j ∈ B, f.eval (p j) = f'.eval (p j)) :
    ∃ u v : A[X], u.degree < ((t + 1 : ℕ) : WithBot ℕ) ∧ v.degree < ((2 * t + 1 : ℕ) : WithBot ℕ) ∧ v.eval 0 = 0 ∧
      (∀ j ∈ B, u.eval (p j) = 0 ∧ v.eval (p j) = 0) ∧ ∀ r z : A[X], f' + (r + u) + (z + v) = f + r + z := by
  have ds := shift_degree c p (f.eval 0 - f'.eval 0)
  have le : ((t + 1 : ℕ) : WithBot ℕ) ≤ ((2 * t + 1 : ℕ) : WithBot ℕ) := by exact_mod_cast (show t + 1 ≤ 2 * t + 1 by omega)
  refine ⟨shift B p (f.eval 0 - f'.eval 0), f - f' - shift B p (f.eval 0 - f'.eval 0), ds, ?_, ?_, fun j hj => ⟨shift_at p _ hj, ?_⟩, fun r z => by ring⟩
  · exact mem_degreeLT.1 (Submodule.sub_mem _ (Submodule.sub_mem _ (mem_degreeLT.2 df) (mem_degreeLT.2 df')) (mem_degreeLT.2 (ds.trans_le le)))
  · rw [eval_sub, eval_sub, shift_zero hB, sub_self]
  · rw [eval_sub, eval_sub, shift_at p _ hj, same j hj, sub_self, sub_zero]
end Engine

#print axioms Engine.sum_rarely
#print axioms Engine.fold_says
#print axioms Engine.fold_rarely
#print axioms Engine.last_hides
#print axioms Engine.mixed
#print axioms Engine.bit_is
#print axioms Engine.bit_hidden
#print axioms Engine.bit_shared
#print axioms Engine.lie_adds
#print axioms Engine.lie_opens
#print axioms Engine.opened_hides
