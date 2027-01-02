import Aeneas
import GaloisRing
import Sharing
import ChronologShares
import SharesProof
import EngineMath
/-!
What a seat does by itself, proved about the Rust: `chronolog_shares.steps` is made from `src/steps.rs`. All but the last part holds for each kind of word that is `Lawful`.

The check counts with the ring of degree 45. `near_ok` holds for it if its Rust is that ring's, which is tested and not proved (`src/tower.rs` of the shares).
-/
open Aeneas Aeneas.Std Result
open chronolog_shares
open Shares (Gal Apart through)
open SharesProof
namespace EngineProof

/-- What is known of a step's result, for the result that it gave. -/
theorem given {α : Type} {x : Result α} {a : α} {p : α → Prop} (s : ∃ c, x = ok c ∧ p c) (h : x = ok a) : p a := by
  obtain ⟨c, e, k⟩ := s
  rw [h] at e
  rw [ok_inj e]; exact k

section
variable {W : Type} {i : word.Word W} {R : Type} [CommRing R] (L : Lawful i R)

/-! ## Three seats -/

theorem term_ok (x y : rep3.Pair W) :
    ∃ c, steps.term i x y = ok c ∧ L.φ c = L.φ x.own * (L.φ y.own + L.φ y.next) + L.φ x.next * L.φ y.own := by
  choose p hp vp using L.plus
  choose t ht vt using L.times
  simp only [steps.term, hp, ht, bind_ok, bind_tc_ok]
  refine ⟨_, rfl, ?_⟩
  simp only [vp, vt]
theorem masked_ok (t a b : W) : ∃ c, steps.masked i t a b = ok c ∧ L.φ c = L.φ t + L.φ a - L.φ b := by
  choose p hp vp using L.plus
  choose m hm vm using L.minus
  simp only [steps.masked, hp, hm, bind_ok, bind_tc_ok]
  refine ⟨_, rfl, ?_⟩
  simp only [vp, vm]
/-- **The three seats' messages are parts of the product.** `x1 x2 x3` and `y1 y2 y3` are the parts of the factors, and each of `a1 a2 a3` is known to two seats. -/
theorem three_multiply (x1 x2 x3 y1 y2 y3 a1 a2 a3 : W) {t1 t2 t3 z1 z2 z3 : W}
    (h1 : steps.term i ⟨x1, x2⟩ ⟨y1, y2⟩ = ok t1) (h2 : steps.term i ⟨x2, x3⟩ ⟨y2, y3⟩ = ok t2) (h3 : steps.term i ⟨x3, x1⟩ ⟨y3, y1⟩ = ok t3)
    (k1 : steps.masked i t1 a1 a2 = ok z1) (k2 : steps.masked i t2 a2 a3 = ok z2) (k3 : steps.masked i t3 a3 a1 = ok z3) :
    L.φ z1 + L.φ z2 + L.φ z3 = (L.φ x1 + L.φ x2 + L.φ x3) * (L.φ y1 + L.φ y2 + L.φ y3) := by
  have e1 : L.φ t1 = L.φ x1 * (L.φ y1 + L.φ y2) + L.φ x2 * L.φ y1 := (given (term_ok L ⟨x1, x2⟩ ⟨y1, y2⟩) h1 :)
  have e2 : L.φ t2 = L.φ x2 * (L.φ y2 + L.φ y3) + L.φ x3 * L.φ y2 := (given (term_ok L ⟨x2, x3⟩ ⟨y2, y3⟩) h2 :)
  have e3 : L.φ t3 = L.φ x3 * (L.φ y3 + L.φ y1) + L.φ x1 * L.φ y3 := (given (term_ok L ⟨x3, x1⟩ ⟨y3, y1⟩) h3 :)
  have f1 : L.φ z1 = L.φ t1 + L.φ a1 - L.φ a2 := (given (masked_ok L t1 a1 a2) k1 :)
  have f2 : L.φ z2 = L.φ t2 + L.φ a2 - L.φ a3 := (given (masked_ok L t2 a2 a3) k2 :)
  have f3 : L.φ z3 = L.φ t3 + L.φ a3 - L.φ a1 := (given (masked_ok L t3 a3 a1) k3 :)
  linear_combination e1 + e2 + e3 + f1 + f2 + f3
/-- **A lie only adds.** If the third seat says `said` in place of its part, the two others hold parts of the product plus by how much that differs. -/
theorem three_lie (x1 x2 x3 y1 y2 y3 a1 a2 a3 said : W) {t1 t2 t3 z1 z2 z3 : W}
    (h1 : steps.term i ⟨x1, x2⟩ ⟨y1, y2⟩ = ok t1) (h2 : steps.term i ⟨x2, x3⟩ ⟨y2, y3⟩ = ok t2) (h3 : steps.term i ⟨x3, x1⟩ ⟨y3, y1⟩ = ok t3)
    (k1 : steps.masked i t1 a1 a2 = ok z1) (k2 : steps.masked i t2 a2 a3 = ok z2) (k3 : steps.masked i t3 a3 a1 = ok z3) :
    L.φ z1 + L.φ z2 + L.φ said = (L.φ x1 + L.φ x2 + L.φ x3) * (L.φ y1 + L.φ y2 + L.φ y3) + (L.φ said - L.φ z3) := by
  linear_combination three_multiply L x1 x2 x3 y1 y2 y3 a1 a2 a3 h1 h2 h3 k1 k2 k3
/-- **Opened is what the others say alike,** and one of them is honest. -/
theorem told_says (mine : rep3.Pair W) (n b : W) {w : W} (h : steps.told i mine n b = ok (some w)) :
    L.φ w = L.φ mine.own + L.φ mine.next + L.φ n ∧ L.φ n = L.φ b := by
  choose p hp vp using L.plus
  choose s hs vs using L.same
  simp only [steps.told, hp, hs, bind_ok, bind_tc_ok] at h
  cases c : s n b
  · simp [c] at h
  · simp [c] at h
    subst h
    exact ⟨by rw [vp, vp], (vs n b).1 c⟩

/-! ## Drawn seats -/

theorem sent_ok (x r z : ring.Elem W) : ∃ c, steps.sent i x r z = ok c ∧ L.val c = L.val x + L.val r + L.val z := by
  choose p hp vp using add_ok L
  simp only [steps.sent, hp, bind_ok, bind_tc_ok]
  refine ⟨_, rfl, ?_⟩
  simp only [vp]
theorem kept_ok (o r : ring.Elem W) : ∃ c, steps.kept i o r = ok c ∧ L.val c = L.val o - L.val r := by
  choose m hm vm using sub_ok L
  simp only [steps.kept, hm, bind_ok, bind_tc_ok]
  refine ⟨_, rfl, ?_⟩
  simp only [vm]
/-- **Whatever each honest seat was told, they keep shares of one word:** `w` plus a number that follows from the lies alone. `x` are the points of `t + 1` of them, `f` the
mask's polynomial, `o` what they were told and `z` what they keep. -/
theorem kept_stands {x : ℕ → Gal R} {n : ℕ} (hx : Apart x n) (pos : 0 < n) (f : Polynomial (Gal R)) (df : f.degree < (n : WithBot ℕ)) (w : Gal R)
    (o s z : ℕ → ring.Elem W) (hs : ∀ k < n, L.val (s k) = f.eval (x k)) (hk : ∀ k < n, steps.kept i (o k) (s k) = ok (z k)) :
    through x n (fun k => L.val (z k)) 0 = w + through x n (fun k => L.val (o k) - (w + f.eval 0)) 0 := by
  rw [← Engine.lie_adds hx pos f df w]
  exact Shares.through_congr (fun k h => by
    show L.val (z k) = L.val (o k) - f.eval (x k)
    rw [given (kept_ok L _ _) (hk k h), hs k h]) 0
/-- **And if nobody lied, shares of the product:** `y` are the points of all `2t + 1` seats, `g` the polynomial of what they send, and `v` what the seat that opens gives. -/
theorem opened_stands {y : ℕ → Gal R} {n : ℕ} (hy : Apart y n) (g f h : Polynomial (Gal R)) (d : (g + f + h).degree < (n : WithBot ℕ)) (h0 : h.eval 0 = 0)
    (a b c u : ℕ → ring.Elem W) (ha : ∀ k < n, L.val (a k) = g.eval (y k)) (hb : ∀ k < n, L.val (b k) = f.eval (y k)) (hc : ∀ k < n, L.val (c k) = h.eval (y k))
    (hu : ∀ k < n, steps.sent i (a k) (b k) (c k) = ok (u k)) : through y n (fun k => L.val (u k)) 0 = g.eval 0 + f.eval 0 := by
  have e : through y n (fun k => L.val (u k)) 0 = through y n (fun k => (g + f + h).eval (y k)) 0 :=
    Shares.through_congr (fun k hk => by
      show L.val (u k) = (g + f + h).eval (y k)
      rw [given (sent_ok L _ _ _) (hu k hk), ha k hk, hb k hk, hc k hk, Polynomial.eval_add, Polynomial.eval_add]) 0
  rw [e, Shares.through_says hy _ d, Polynomial.eval_add, Polynomial.eval_add, h0, add_zero]

/-- `v^2 + v = q`, and `w` is one over `1 + 2v`. -/
def Solves (q : ring.Elem W) (r : steps.Root W) : Prop :=
  L.val r.v * L.val r.v + L.val r.v = L.val q ∧ L.val r.w * (1 + (L.val r.v + L.val r.v)) = 1
theorem sure_says (q : ring.Elem W) (r0 : steps.Root W) {r : steps.Root W} (h : steps.sure i q r0 = ok (some r)) : Solves L q r := by
  obtain ⟨o, ho, vo⟩ := one_ok L
  choose p hp vp using add_ok L
  choose t ht vt using mul_ok L
  choose s hs vs using same_ok L
  simp only [steps.sure, ho, hp, ht, hs, bind_ok, bind_tc_ok] at h
  cases a : s (p (t r0.v r0.v) r0.v) q
  · simp [a] at h
  cases b : s (t r0.w (p o (p r0.v r0.v))) o
  · simp [a, b] at h
  simp [a, b] at h
  subst h
  have a := (vs _ _).1 a
  have b := (vs _ _).1 b
  simp only [vp, vt, vo] at a b
  exact ⟨a, b⟩
/-- **What `root` gives is a solution,** however it was found. That it finds one wherever there is one is only tested: without it the seats would stop. -/
theorem root_says (q : ring.Elem W) {r : steps.Root W} (h : steps.root i q = ok (some r)) : Solves L q r := by
  unfold steps.root at h
  obtain ⟨r0, _, h⟩ := step_one h
  exact sure_says L q r0 h
theorem random_bit_ok (r : steps.Root W) (u : ring.Elem W) :
    ∃ c, steps.random_bit i r u = ok c ∧ L.val c = (1 + L.val r.v + L.val u) * L.val r.w := by
  obtain ⟨o, ho, vo⟩ := one_ok L
  choose p hp vp using add_ok L
  choose t ht vt using mul_ok L
  simp only [steps.random_bit, ho, hp, ht, bind_ok, bind_tc_ok]
  refine ⟨_, rfl, ?_⟩
  simp only [vp, vt, vo]
theorem blend_ok (c : W) (b : ring.Elem W) :
    ∃ e, steps.blend i c b = ok e ∧ L.val e = ⟨L.φ c, 0, 0, 0, 0⟩ + L.val b * ⟨1 - L.φ c - L.φ c, 0, 0, 0, 0⟩ := by
  obtain ⟨z, hz, vz⟩ := L.zero
  obtain ⟨o, ho, vo⟩ := L.one
  choose p hp vp using L.plus
  choose m hm vm using L.minus
  choose em hem vem using embed_ok L
  choose s hs vs using scale_ok L
  choose a ha va using add_ok L
  simp only [steps.blend, hz, ho, hp, hm, hem, hs, ha, bind_ok, bind_tc_ok]
  refine ⟨_, rfl, ?_⟩
  simp only [va, vem, vs, vp, vm, vz, vo, add_zero]
/-- **A known bit and a hidden one:** the hidden one itself, or 1 less it. -/
theorem blend_says (c : W) (b e : ring.Elem W) (h : steps.blend i c b = ok e) :
    (L.φ c = 0 → L.val e = L.val b) ∧ (L.φ c = 1 → L.val e = 1 - L.val b) := by
  have k := given (blend_ok L c b) h
  constructor
  · intro z
    rw [k, z]
    ext <;> simp only [Gal.add_def, Gal.mul_def] <;> ring
  · intro z
    rw [k, z]
    ext <;> simp only [Gal.add_def, Gal.mul_def, Gal.sub_def, Gal.one_def] <;> ring

/-! ## The check -/

/-- The one thing that the check folds with. `Engine.fold_says` says what comes of it. -/
theorem near_ok (a b l : W) : ∃ c, steps.near i a b l = ok c ∧ L.φ c = L.φ a + L.φ b * L.φ l := by
  choose p hp vp using L.plus
  choose t ht vt using L.times
  simp only [steps.near, hp, ht, bind_ok, bind_tc_ok]
  refine ⟨_, rfl, ?_⟩
  simp only [vp, vt]
end

/-! ## Words of 64 bits -/

theorem whole64 (r : BitVec 64) : ∃ z : ℤ, (z : BitVec 64) = r :=
  ⟨(r.toNat : ℤ), by first | simp | (rw [Int.cast_natCast]; simp) | (apply BitVec.eq_of_toNat_eq; simp)⟩
/-- **A random bit is one.** `q` was opened and is `u^2 + u`, as the check of the bits finds before one is used. Then what the seats reckon out is 0 or 1. `Engine.bit_shared`
says that they may do it on shares, and `Engine.bit_hidden` that nobody knows which it is. -/
theorem random_bit_is (q u : ring.Elem U64) {r : steps.Root U64} {b : ring.Elem U64} (right : lawful64.val u * lawful64.val u + lawful64.val u = lawful64.val q)
    (h : steps.root (words_of% U64) q = ok (some r)) (k : steps.random_bit (words_of% U64) r u = ok b) : lawful64.val b = 0 ∨ lawful64.val b = 1 := by
  obtain ⟨s, w⟩ := root_says lawful64 q h
  rw [given (random_bit_ok lawful64 r u) k]
  exact Engine.bit_is lawful64.two whole64 (Engine.bit_square (right.trans s.symm) w)
end EngineProof

#print axioms EngineProof.three_multiply
#print axioms EngineProof.three_lie
#print axioms EngineProof.told_says
#print axioms EngineProof.kept_stands
#print axioms EngineProof.opened_stands
#print axioms EngineProof.root_says
#print axioms EngineProof.random_bit_ok
#print axioms EngineProof.blend_says
#print axioms EngineProof.near_ok
#print axioms EngineProof.random_bit_is
