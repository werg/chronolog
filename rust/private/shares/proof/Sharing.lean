import Mathlib
/-!
Shares by polynomials, over any commutative ring in which the points that are used differ by units. Nothing here speaks of the Rust or of a certain ring.

**To say nothing** is always said as a bijection: to each choice of random numbers that the dealer could have made for one word belongs one for another word with which
those who look see the very same. So what they see is as likely under every word, whatever they can compute.
-/
open Polynomial Finset
namespace Shares
variable {A : Type} [CommRing A]

/-- The first `n` points differ by units. -/
def Apart (x : ℕ → A) (n : ℕ) : Prop := ∀ i < n, ∀ j < n, i ≠ j → IsUnit (x i - x j)

/-- What the value at point `i` is multiplied with, to give the one at `t`. -/
noncomputable def lam (x : ℕ → A) (n i : ℕ) (t : A) : A := ∏ j ∈ range n, if i = j then 1 else (t - x j) * Ring.inverse (x i - x j)
/-- The value at `t` of the polynomial through `v`. -/
noncomputable def through (x : ℕ → A) (n : ℕ) (v : ℕ → A) (t : A) : A := ∑ i ∈ range n, lam x n i t * v i

/-- A polynomial with more such roots than its degree is 0. -/
theorem no_roots {x : ℕ → A} (n : ℕ) : Apart x n → ∀ P : A[X], P.degree < (n : WithBot ℕ) → (∀ i < n, P.eval (x i) = 0) → P = 0 := by
  induction n with
  | zero =>
    intro _ P h _
    rw [Nat.cast_zero] at h
    exact degree_eq_bot.1 (Nat.WithBot.lt_zero_iff.1 h)
  | succ n ih =>
    intro hx P h r
    rcases subsingleton_or_nontrivial A with s | s
    · haveI := Polynomial.subsingleton_iff_subsingleton.2 s
      exact Subsingleton.elim _ _
    obtain ⟨Q, hQ⟩ := dvd_iff_isRoot.2 (show IsRoot P (x n) from r n (Nat.lt_succ_self n))
    have d : Q.degree < (n : WithBot ℕ) := by
      by_cases q : Q = 0
      · rw [q, degree_zero]; exact WithBot.bot_lt_coe n
      have e : P.degree = Q.degree + 1 := by rw [hQ, mul_comm, (monic_X_sub_C (x n)).degree_mul, degree_X_sub_C]
      rw [e, degree_eq_natDegree q] at h
      rw [degree_eq_natDegree q]
      have h : Q.natDegree + 1 < n + 1 := by exact_mod_cast h
      exact_mod_cast (show Q.natDegree < n by omega)
    have z : ∀ i < n, Q.eval (x i) = 0 := by
      intro i hi
      have k := r i (by omega)
      rw [hQ, eval_mul, eval_sub, eval_X, eval_C] at k
      exact (hx i (by omega) n (by omega) (by omega)).mul_right_eq_zero.1 k
    rw [hQ, ih (fun i hi j hj => hx i (by omega) j (by omega)) Q d z, mul_zero]

/-- The polynomial that is 1 at point `i` and 0 at the others. -/
noncomputable def basis (x : ℕ → A) (n i : ℕ) : A[X] := ∏ j ∈ range n, if i = j then 1 else (X - C (x j)) * C (Ring.inverse (x i - x j))
theorem basis_eval (x : ℕ → A) (n i : ℕ) (t : A) : (basis x n i).eval t = lam x n i t := by
  unfold basis lam
  rw [eval_prod]
  refine prod_congr rfl fun j _ => ?_
  split
  · exact eval_one
  · rw [eval_mul, eval_sub, eval_X, eval_C, eval_C]
theorem basis_degree (x : ℕ → A) {n i : ℕ} (hi : i < n) : (basis x n i).degree < (n : WithBot ℕ) := by
  have each : ∀ j, (if i = j then (1 : A[X]) else (X - C (x j)) * C (Ring.inverse (x i - x j))).natDegree ≤ if i = j then 0 else 1 := by
    intro j
    split
    · rw [natDegree_one]
    · exact (natDegree_mul_C_le _ _).trans (natDegree_X_sub_C_le _)
  have s : ∑ j ∈ range n, (if i = j then 0 else 1) < ∑ _j ∈ range n, 1 :=
    sum_lt_sum (fun j _ => by split <;> omega) ⟨i, mem_range.2 hi, by simp⟩
  have d : (basis x n i).natDegree < n := by
    refine (natDegree_prod_le _ _).trans_lt ((sum_le_sum fun j _ => each j).trans_lt ?_)
    simpa using s
  exact degree_le_natDegree.trans_lt (by exact_mod_cast d)
theorem lam_self {x : ℕ → A} {n : ℕ} (hx : Apart x n) {i k : ℕ} (hi : i < n) (hk : k < n) : lam x n i (x k) = if i = k then 1 else 0 := by
  unfold lam
  by_cases e : i = k
  · rw [if_pos e]
    subst e
    refine prod_eq_one fun j hj => ?_
    split
    · rfl
    · rename_i ne; exact Ring.mul_inverse_cancel _ (hx i hi j (mem_range.1 hj) ne)
  · rw [if_neg e]
    refine prod_eq_zero (mem_range.2 hk) ?_
    rw [if_neg e, sub_self, zero_mul]

/-- **Through any values at these points there is a polynomial of that degree,** -/
theorem exists_poly {x : ℕ → A} {n : ℕ} (hx : Apart x n) (v : ℕ → A) :
    ∃ f : A[X], f.degree < (n : WithBot ℕ) ∧ (∀ t, f.eval t = through x n v t) ∧ ∀ i < n, f.eval (x i) = v i := by
  have ev : ∀ t, (∑ i ∈ range n, C (v i) * basis x n i).eval t = through x n v t := by
    intro t
    rw [eval_finsetSum, through]
    exact sum_congr rfl fun i _ => by rw [eval_mul, eval_C, basis_eval, mul_comm]
  refine ⟨∑ i ∈ range n, C (v i) * basis x n i, ?_, ev, fun k hk => ?_⟩
  · rw [← mem_degreeLT]
    refine Submodule.sum_mem _ fun i hi => ?_
    rw [← smul_eq_C_mul]
    exact Submodule.smul_mem _ _ (mem_degreeLT.2 (basis_degree x (mem_range.1 hi)))
  · rw [ev, through, sum_eq_single k]
    · rw [lam_self hx hk hk, if_pos rfl, one_mul]
    · intro i hi ne; rw [lam_self hx (mem_range.1 hi) hk, if_neg ne, zero_mul]
    · intro no; exact absurd (mem_range.2 hk) no
/-- **and only one: its values at any `n` points give it everywhere.** -/
theorem through_says {x : ℕ → A} {n : ℕ} (hx : Apart x n) (f : A[X]) (hf : f.degree < (n : WithBot ℕ)) (t : A) :
    through x n (fun i => f.eval (x i)) t = f.eval t := by
  obtain ⟨g, dg, eg, vg⟩ := exists_poly hx fun i => f.eval (x i)
  have z : g - f = 0 := no_roots n hx _ (mem_degreeLT.1 (Submodule.sub_mem _ (mem_degreeLT.2 dg) (mem_degreeLT.2 hf)))
    fun i hi => by rw [eval_sub, vg i hi, sub_self]
  rw [← eg, sub_eq_zero.1 z]
theorem through_congr {x : ℕ → A} {n : ℕ} {v w : ℕ → A} (h : ∀ i < n, v i = w i) (t : A) : through x n v t = through x n w t :=
  sum_congr rfl fun i hi => by rw [h i (mem_range.1 hi)]
theorem through_add (x : ℕ → A) (n : ℕ) (v w : ℕ → A) (t : A) : through x n (fun i => v i + w i) t = through x n v t + through x n w t := by
  unfold through; rw [← sum_add_distrib]; exact sum_congr rfl fun i _ => mul_add _ _ _

/-- **`t + 1` shares give the word,** from whichever seats they are: `x` are the points at which was dealt, `y` those that open. -/
theorem opens {x y : ℕ → A} {n : ℕ} (hx : Apart x n) (hy : Apart y n) (v : ℕ → A) (t : A) :
    through y n (fun i => through x n v (y i)) t = through x n v t := by
  obtain ⟨f, df, ef, _⟩ := exists_poly hx v
  rw [← ef t, ← through_says hy f df t]
  exact through_congr (fun i _ => (ef (y i)).symm) t

/-! ## What few shares say: nothing -/

/-- A polynomial that is `d` at 0 and 0 at each point of `B`. -/
noncomputable def shift (B : Finset ℕ) (p : ℕ → A) (d : A) : A[X] := C d * ∏ j ∈ B, (X - C (p j)) * C (Ring.inverse (0 - p j))
theorem shift_zero {B : Finset ℕ} {p : ℕ → A} (h : ∀ j ∈ B, IsUnit (0 - p j)) (d : A) : (shift B p d).eval 0 = d := by
  unfold shift
  rw [eval_mul, eval_C, eval_prod, prod_eq_one, mul_one]
  intro j hj
  rw [eval_mul, eval_sub, eval_X, eval_C, eval_C, Ring.mul_inverse_cancel _ (h j hj)]
theorem shift_at {B : Finset ℕ} (p : ℕ → A) (d : A) {j : ℕ} (hj : j ∈ B) : (shift B p d).eval (p j) = 0 := by
  unfold shift
  rw [eval_mul, eval_prod, prod_eq_zero hj, mul_zero]
  rw [eval_mul, eval_sub, eval_X, eval_C, sub_self, zero_mul]
theorem shift_none (B : Finset ℕ) (p : ℕ → A) : shift B p 0 = 0 := by unfold shift; rw [C_0, zero_mul]
theorem shift_degree {B : Finset ℕ} {t : ℕ} (c : B.card ≤ t) (p : ℕ → A) (d : A) : (shift B p d).degree < ((t + 1 : ℕ) : WithBot ℕ) := by
  have m : (shift B p d).natDegree ≤ B.card := by
    unfold shift
    refine (natDegree_C_mul_le _ _).trans ((natDegree_prod_le _ _).trans ?_)
    refine (sum_le_sum fun j _ => (natDegree_mul_C_le _ _).trans (natDegree_X_sub_C_le _)).trans ?_
    simp
  exact degree_le_natDegree.trans_lt (by exact_mod_cast (show (shift B p d).natDegree < t + 1 by omega))

/-- **Any `t` shares say nothing.** The word lies at `x 0 = 0`, and the dealer chose what stands at the next `t` points. For two words there is a shift of the
dealer's choices, a bijection that depends on the two words and on who looks, and on nothing else, after which every seat of `B` has the very same share. -/
theorem hides {x p : ℕ → A} {t : ℕ} (hx : Apart x (t + 1)) (x0 : x 0 = 0) {B : Finset ℕ} (c : B.card ≤ t) (hB : ∀ j ∈ B, IsUnit (0 - p j)) (d : A) :
    ∃ w : ℕ → A, w 0 = d ∧ ∀ v, ∀ j ∈ B, through x (t + 1) (fun i => v i + w i) (p j) = through x (t + 1) v (p j) := by
  refine ⟨fun i => (shift B p d).eval (x i), by show (shift B p d).eval (x 0) = d; rw [x0]; exact shift_zero hB d, fun v j hj => ?_⟩
  show through x (t + 1) (fun i => v i + (shift B p d).eval (x i)) (p j) = _
  rw [through_add, through_says hx _ (shift_degree c p d), shift_at p d hj, add_zero]
/-- The same with the bijection named: `m` are the dealer's random elements. -/
theorem hides_bijection {x p : ℕ → A} {t : ℕ} (hx : Apart x (t + 1)) (x0 : x 0 = 0) {B : Finset ℕ} (c : B.card ≤ t) (hB : ∀ j ∈ B, IsUnit (0 - p j)) (s s' : A) :
    ∃ e : (Fin t → A) ≃ (Fin t → A), ∀ m, ∀ j ∈ B,
      through x (t + 1) (fun i => if h : 0 < i ∧ i - 1 < t then e m ⟨i - 1, h.2⟩ else s') (p j) =
      through x (t + 1) (fun i => if h : 0 < i ∧ i - 1 < t then m ⟨i - 1, h.2⟩ else s) (p j) := by
  obtain ⟨w, w0, h⟩ := hides hx x0 c hB (s' - s)
  refine ⟨Equiv.addRight fun i => w (i.val + 1), fun m j hj => ?_⟩
  refine Eq.trans (through_congr (fun i hi => ?_) _) (h _ j hj)
  by_cases z : i = 0
  · subst z; simp [w0]
  · have y : 0 < i ∧ i - 1 < t := by omega
    have e : i - 1 + 1 = i := by omega
    rw [dif_pos y, dif_pos y]
    show m _ + w (i - 1 + 1) = m _ + w i
    rw [e]

/-! ## Resharing -/

/-- **The new shares are shares of the same word, of the new degree.** `f` is the old polynomial, and holder `i`, at the point `y i`, deals `g i`. A new seat at `p` has
`through y n (fun i => (g i).eval p) 0`. -/
theorem reshare_keeps {y : ℕ → A} {n m : ℕ} (hy : Apart y n) (f : A[X]) (df : f.degree < (n : WithBot ℕ)) (g : ℕ → A[X])
    (dg : ∀ i < n, (g i).degree < (m : WithBot ℕ)) (own : ∀ i < n, (g i).eval 0 = f.eval (y i)) :
    ∃ h : A[X], h.degree < (m : WithBot ℕ) ∧ h.eval 0 = f.eval 0 ∧ ∀ p, h.eval p = through y n (fun i => (g i).eval p) 0 := by
  have ev : ∀ p, (∑ i ∈ range n, C (lam y n i 0) * g i).eval p = through y n (fun i => (g i).eval p) 0 := by
    intro p
    rw [eval_finsetSum, through]
    exact sum_congr rfl fun i _ => by rw [eval_mul, eval_C]
  refine ⟨∑ i ∈ range n, C (lam y n i 0) * g i, ?_, ?_, ev⟩
  · rw [← mem_degreeLT]
    refine Submodule.sum_mem _ fun i hi => ?_
    rw [← smul_eq_C_mul]
    exact Submodule.smul_mem _ _ (mem_degreeLT.2 (dg i (mem_range.1 hi)))
  · rw [ev, through_congr own, through_says hy f df]

/-- If among the holders' numbers `v` those of a set of `n` are right, and nothing is over at any holder, then all are: `f` is the polynomial of the honest ones. -/
theorem no_liar {y : ℕ → A} {n k : ℕ} (hy : Apart y k) (nk : n ≤ k) (v : ℕ → A) (rest : ∀ i < k, n ≤ i → through y n v (y i) - v i = 0)
    (f : A[X]) (df : f.degree < (n : WithBot ℕ)) (z : ℕ → ℕ) (zi : ∀ i < n, ∀ j < n, i ≠ j → z i ≠ z j) (zk : ∀ i < n, z i < k)
    (honest : ∀ i < n, v (z i) = f.eval (y (z i))) : ∀ i < k, v i = f.eval (y i) := by
  obtain ⟨g, dg, eg, vg⟩ := exists_poly (x := y) (n := n) (fun i hi j hj => hy i (by omega) j (by omega)) v
  have all : ∀ i < k, v i = g.eval (y i) := by
    intro i hi
    by_cases c : i < n
    · exact (vg i c).symm
    · rw [eg]; exact (sub_eq_zero.1 (rest i hi (by omega))).symm
  have e : g - f = 0 := no_roots (x := fun i => y (z i)) n (fun i hi j hj ne => hy _ (zk i hi) _ (zk j hj) (zi i hi j hj ne)) _
    (mem_degreeLT.1 (Submodule.sub_mem _ (mem_degreeLT.2 dg) (mem_degreeLT.2 df)))
    fun i hi => by
      show eval (y (z i)) (g - f) = 0
      rw [eval_sub, ← all _ (zk i hi), honest i hi, sub_self]
  intro i hi
  rw [all i hi, sub_eq_zero.1 e]

/-- All that is random in two epochs of a word: its old polynomial, and what each holder of `H` dealt of its share. `p` gives the point of a seat. -/
def Epochs (p : ℕ → A) (t u : ℕ) (H : Finset ℕ) (s : A) : Type :=
  { w : A[X] × (H → A[X]) // w.1.degree < ((t + 1 : ℕ) : WithBot ℕ) ∧ w.1.eval 0 = s ∧
      ∀ i, (w.2 i).degree < ((u + 1 : ℕ) : WithBot ℕ) ∧ (w.2 i).eval 0 = w.1.eval (p i.val) }

section epochs
variable {p : ℕ → A} {t u : ℕ} {H F B : Finset ℕ}
/-- What could have been dealt for the word `r'`, from what was dealt for `r`. -/
theorem moves (cF : F.card ≤ t) (cB : B.card ≤ u) (hF : ∀ j ∈ F, IsUnit (0 - p j)) (hB : ∀ j ∈ B, IsUnit (0 - p j)) (r r' : A) (w : Epochs p t u H r) :
    (w.1.1 + shift F p (r' - r)).degree < ((t + 1 : ℕ) : WithBot ℕ) ∧ (w.1.1 + shift F p (r' - r)).eval 0 = r' ∧
      ∀ i : H, (w.1.2 i + shift B p ((shift F p (r' - r)).eval (p i.val))).degree < ((u + 1 : ℕ) : WithBot ℕ) ∧
        (w.1.2 i + shift B p ((shift F p (r' - r)).eval (p i.val))).eval 0 = (w.1.1 + shift F p (r' - r)).eval (p i.val) := by
  obtain ⟨df, f0, hg⟩ := w.2
  refine ⟨mem_degreeLT.1 (Submodule.add_mem _ (mem_degreeLT.2 df) (mem_degreeLT.2 (shift_degree cF p _))), ?_, fun i => ⟨?_, ?_⟩⟩
  · rw [eval_add, f0, shift_zero hF]; ring
  · exact mem_degreeLT.1 (Submodule.add_mem _ (mem_degreeLT.2 (hg i).1) (mem_degreeLT.2 (shift_degree cB p _)))
  · rw [eval_add, eval_add, (hg i).2, shift_zero hB]
noncomputable def moved (cF : F.card ≤ t) (cB : B.card ≤ u) (hF : ∀ j ∈ F, IsUnit (0 - p j)) (hB : ∀ j ∈ B, IsUnit (0 - p j)) (r r' : A) (w : Epochs p t u H r) :
    Epochs p t u H r' :=
  ⟨(w.1.1 + shift F p (r' - r), fun i => w.1.2 i + shift B p ((shift F p (r' - r)).eval (p i.val))), moves cF cB hF hB r r' w⟩
theorem shift_back (S : Finset ℕ) (p : ℕ → A) {a b : A} (h : a + b = 0) : shift S p a + shift S p b = 0 := by
  unfold shift; rw [← add_mul, ← C_add, h, C_0, zero_mul]
theorem moved_back (cF : F.card ≤ t) (cB : B.card ≤ u) (hF : ∀ j ∈ F, IsUnit (0 - p j)) (hB : ∀ j ∈ B, IsUnit (0 - p j)) (r r' : A) (w : Epochs p t u H r) :
    moved cF cB hF hB r' r (moved cF cB hF hB r r' w) = w := by
  have f0 : shift F p (r' - r) + shift F p (r - r') = 0 := shift_back F p (by ring)
  refine Subtype.ext (Prod.ext ?_ (funext fun i => ?_))
  · show w.1.1 + shift F p (r' - r) + shift F p (r - r') = w.1.1
    rw [add_assoc, f0, add_zero]
  · show w.1.2 i + shift B p ((shift F p (r' - r)).eval (p i.val)) + shift B p ((shift F p (r - r')).eval (p i.val)) = w.1.2 i
    rw [add_assoc, shift_back B p (by rw [← eval_add, f0, eval_zero]), add_zero]

/-- **Two epochs' shares say nothing together,** if `t` seats at most are in one hand in the old epoch (`F`) and `u` in the new one (`B`), whoever they are. Between all
that could have happened with two words there is a bijection that leaves as it was: the old shares of `F`, all that holders in `F` dealt, and all that seats in `B`
got from every holder, so their new shares too. -/
theorem two_epochs_hide (cF : F.card ≤ t) (cB : B.card ≤ u) (hF : ∀ j ∈ F, IsUnit (0 - p j)) (hB : ∀ j ∈ B, IsUnit (0 - p j)) (s s' : A) :
    ∃ e : Epochs p t u H s ≃ Epochs p t u H s', ∀ w,
      (∀ j ∈ F, (e w).1.1.eval (p j) = w.1.1.eval (p j)) ∧ (∀ i : H, i.val ∈ F → (e w).1.2 i = w.1.2 i) ∧
      ∀ i : H, ∀ j ∈ B, ((e w).1.2 i).eval (p j) = (w.1.2 i).eval (p j) := by
  refine ⟨⟨moved cF cB hF hB s s', moved cF cB hF hB s' s, moved_back cF cB hF hB s s', moved_back cF cB hF hB s' s⟩,
    fun w => ⟨fun j hj => ?_, fun i hi => ?_, fun i j hj => ?_⟩⟩
  · show (w.1.1 + shift F p (s' - s)).eval (p j) = _
    rw [eval_add, shift_at p _ hj, add_zero]
  · show w.1.2 i + shift B p ((shift F p (s' - s)).eval (p i.val)) = _
    rw [shift_at p _ hi, shift_none, add_zero]
  · show (w.1.2 i + shift B p ((shift F p (s' - s)).eval (p i.val))).eval (p j) = _
    rw [eval_add, shift_at p _ hj, add_zero]
end epochs

/-! ## The check of a dealing -/

section check
variable {V : Type} [AddCommGroup V] (D : AddSubgroup V)

/-- What a line opens: the words that it has in it, and a cover. -/
def line {L : ℕ} (v : Fin L → V) (cover : V) (c : Fin L → Bool) : V := cover + ∑ l, if c l then v l else 0

/-- The same choice but for one word. -/
def other {L : ℕ} (l : Fin L) (c : Fin L → Bool) : Fin L → Bool := Function.update c l (!c l)
theorem other_twice {L : ℕ} (l : Fin L) (c : Fin L → Bool) : other l (other l c) = c := by
  funext k
  by_cases e : k = l
  · subst e; simp [other]
  · simp [other, Function.update_of_ne e]
theorem other_line {L : ℕ} (v : Fin L → V) (cover : V) (l : Fin L) (c : Fin L → Bool) :
    line v cover (other l c) - line v cover c = if c l then -v l else v l := by
  have e : line v cover (other l c) - line v cover c = ∑ k, ((if other l c k then v k else 0) - if c k then v k else 0) := by
    unfold line; rw [sum_sub_distrib]; exact add_sub_add_left_eq_sub _ _ _
  rw [e, sum_eq_single l]
  · cases h : c l <;> simp [other, h]
  · intro k _ ne; simp [other, Function.update_of_ne ne]
  · intro no; exact absurd (mem_univ l) no

open Classical in
/-- At most half of the coefficients let one line pass: of two that differ in the wrong word alone, one doesn't. -/
theorem half {L : ℕ} (v : Fin L → V) (cover : V) {l : Fin L} (wrong : v l ∉ D) :
    (univ.filter fun c : Fin L → Bool => line v cover c ∈ D).card * 2 ≤ 2 ^ L := by
  have le : (univ.filter fun c : Fin L → Bool => line v cover c ∈ D).card ≤ (univ.filter fun c : Fin L → Bool => ¬ line v cover c ∈ D).card := by
    refine card_le_card_of_injOn (other l) ?_ fun a _ b _ h => by rw [← other_twice l a, h, other_twice]
    intro c hc
    have hc : line v cover c ∈ D := by simpa using hc
    have : ¬ line v cover (other l c) ∈ D := by
      intro h
      have d := D.sub_mem h hc
      rw [other_line] at d
      split at d
      · exact wrong (by simpa using D.neg_mem d)
      · exact wrong d
    simpa using this
  have all := card_filter_add_card_filter_not (s := (univ : Finset (Fin L → Bool))) (p := fun c => line v cover c ∈ D)
  have n : (univ : Finset (Fin L → Bool)).card = 2 ^ L := by simp
  rw [n] at all
  omega

open Classical in
/-- **A wrong dealing passes with at most one in `2^64` of the coefficients.** `D` is what a right one is: shares on one polynomial of degree `t`, of a word. The
dealer chose all shares and covers before, and those may be wrong too. -/
theorem wrong_passes_rarely {L : ℕ} (v : Fin L → V) (cover : Fin 64 → V) (wrong : ∃ l, v l ∉ D) :
    (univ.filter fun c : Fin 64 → Fin L → Bool => ∀ r, line v (cover r) (c r) ∈ D).card * 2 ^ 64 ≤ Fintype.card (Fin 64 → Fin L → Bool) := by
  obtain ⟨l, hl⟩ := wrong
  have e : (univ.filter fun c : Fin 64 → Fin L → Bool => ∀ r, line v (cover r) (c r) ∈ D) =
      Fintype.piFinset fun r => univ.filter fun c : Fin L → Bool => line v (cover r) c ∈ D := by
    ext c; simp [Fintype.mem_piFinset]
  have p : ∏ r : Fin 64, (univ.filter fun c : Fin L → Bool => line v (cover r) c ∈ D).card * 2 ≤ ∏ _r : Fin 64, 2 ^ L :=
    Finset.prod_le_prod fun r _ => half D v (cover r) hl
  rw [prod_mul_distrib] at p
  have q : ∏ _r : Fin 64, 2 = 2 ^ 64 := by simp
  have n : Fintype.card (Fin 64 → Fin L → Bool) = ∏ _r : Fin 64, 2 ^ L := by simp
  rw [e, Fintype.card_piFinset, n, ← q]
  exact p
end check

/-- What a right dealing is, for the seats whose points `p` gives: their shares lie on one polynomial of degree at most `t`, whose value at 0 is in `K`: a word, or 0 for
what is over in a resharing. -/
def Right {S : Type} (p : S → A) (t : ℕ) (K : AddSubgroup A) : AddSubgroup (S → A) where
  carrier := {σ | ∃ f : A[X], f.degree < ((t + 1 : ℕ) : WithBot ℕ) ∧ f.eval 0 ∈ K ∧ ∀ j, σ j = f.eval (p j)}
  zero_mem' := ⟨0, mem_degreeLT.1 (Submodule.zero_mem _), by rw [eval_zero]; exact K.zero_mem, fun j => by simp⟩
  add_mem' := by
    rintro a b ⟨f, df, f0, hf⟩ ⟨g, dg, g0, hg⟩
    exact ⟨f + g, mem_degreeLT.1 (Submodule.add_mem _ (mem_degreeLT.2 df) (mem_degreeLT.2 dg)), by rw [eval_add]; exact K.add_mem f0 g0,
      fun j => by rw [eval_add, ← hf, ← hg, Pi.add_apply]⟩
  neg_mem' := by
    rintro a ⟨f, df, f0, hf⟩
    exact ⟨-f, mem_degreeLT.1 (Submodule.neg_mem _ (mem_degreeLT.2 df)), by rw [eval_neg]; exact K.neg_mem f0, fun j => by rw [eval_neg, ← hf, Pi.neg_apply]⟩
end Shares

#print axioms Shares.opens
#print axioms Shares.hides
#print axioms Shares.hides_bijection
#print axioms Shares.reshare_keeps
#print axioms Shares.no_liar
#print axioms Shares.two_epochs_hide
#print axioms Shares.wrong_passes_rarely
