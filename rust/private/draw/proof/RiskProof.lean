import Draw
import DrawProof
/-! How likely a drawn group can read, proved about the Rust itself: `Draw` is made from `src/lib.rs`. Counted are sets of different people, each as likely as any other. -/
open Aeneas Aeneas.Std Result
namespace RiskProof
open DrawProof (told deref_val at_eq)

variable {α : Type} [DecidableEq α]

/-! ## Counting groups -/

/-- The groups of `m` from `Q` with `r` or more of those in `B`, who are bad. -/
abbrev Reading (Q B : Finset α) (m r : Nat) : Finset (Finset α) := (Finset.powersetCard m Q).filter fun S => r ≤ (S ∩ B).card
theorem reading_most (Q B : Finset α) (m r : Nat) : (Reading Q B m r).card ≤ Q.card.choose m := by
  have h := Finset.card_filter_le (Finset.powersetCard m Q) fun S => r ≤ (S ∩ B).card
  rw [Finset.card_powersetCard] at h; exact h

/-- Each group of `m + 1` is found from each of its members, with a group of `m` of the others. -/
theorem pick (Q B : Finset α) (m r : Nat) :
    (m + 1) * (Reading Q B (m + 1) r).card ≤ ∑ x ∈ Q, (Reading (Q.erase x) B m (if x ∈ B then r - 1 else r)).card := by
  have a : ∑ S ∈ Reading Q B (m + 1) r, S.card = (Reading Q B (m + 1) r).card * (m + 1) :=
    Finset.sum_const_nat fun S hS => (Finset.mem_powersetCard.1 (Finset.mem_filter.1 hS).1).2
  have b : ∀ S ∈ Reading Q B (m + 1) r, S.card = ∑ x ∈ Q, if x ∈ S then 1 else 0 := by
    intro S hS
    have sub := (Finset.mem_powersetCard.1 (Finset.mem_filter.1 hS).1).1
    have c : (Q.filter fun x => x ∈ S).card = ∑ x ∈ Q, if x ∈ S then 1 else 0 := Finset.card_filter _ _
    rw [← c, Finset.filter_mem_eq_inter, Finset.inter_eq_right.2 sub]
  rw [Nat.mul_comm, ← a, Finset.sum_congr rfl b, Finset.sum_comm]
  refine Finset.sum_le_sum fun x _ => ?_
  have c : ((Reading Q B (m + 1) r).filter fun S => x ∈ S).card = ∑ S ∈ Reading Q B (m + 1) r, if x ∈ S then 1 else 0 := Finset.card_filter _ _
  refine (Nat.le_of_eq c.symm).trans ?_
  refine Finset.card_le_card_of_injOn (fun S => S.erase x) ?_ ?_
  · intro S hS
    have hS := Finset.mem_filter.1 (Finset.mem_coe.1 hS)
    have hr := Finset.mem_filter.1 hS.1
    have hp := Finset.mem_powersetCard.1 hr.1
    refine Finset.mem_coe.2 (Finset.mem_filter.2 ⟨Finset.mem_powersetCard.2 ⟨Finset.erase_subset_erase x hp.1, ?_⟩, ?_⟩)
    · show (S.erase x).card = m
      have := Finset.card_erase_add_one hS.2
      have := hp.2
      omega
    · show (if x ∈ B then r - 1 else r) ≤ (S.erase x ∩ B).card
      rw [Finset.erase_inter]
      by_cases y : x ∈ B
      · have h := Finset.card_erase_add_one (Finset.mem_inter.2 ⟨hS.2, y⟩)
        have := hr.2
        rw [if_pos y]; omega
      · rw [if_neg y, Finset.erase_eq_of_notMem fun z => y (Finset.mem_inter.1 z).2]; exact hr.2
  · exact (Finset.erase_injOn' x).mono fun S hS => (Finset.mem_filter.1 (Finset.mem_coe.1 hS)).2

/-- `x` parts of `u` are enough for the chance to read once `j` are drawn and `i` of them are bad: whoever is left then, `Q`, and whoever is bad. -/
def Enough (α : Type) [DecidableEq α] (u awake bad n k j i x : Nat) : Prop := ∀ Q B : Finset α, Q.card + j = awake → (Q ∩ B).card + i = bad →
  (Reading Q B (n - j) (k - i)).card * u ≤ x * Q.card.choose (n - j)

theorem enough_at_the_end {u awake bad n k i x : Nat} (h : x = if k ≤ i then u else 0) : Enough α u awake bad n k n i x := by
  intro Q B _ _
  have one := reading_most Q B 0 (k - i)
  rw [Nat.choose_zero_right] at one
  rw [Nat.sub_self, Nat.choose_zero_right, Nat.mul_one]
  by_cases c : k ≤ i
  · rw [h, if_pos c]; exact (Nat.mul_le_mul_right u one).trans (Nat.le_of_eq (Nat.one_mul u))
  · have none : Reading Q B 0 (k - i) = ∅ := by
      refine Finset.filter_eq_empty_iff.2 fun S hS => ?_
      rw [Finset.card_eq_zero.1 (Finset.mem_powersetCard.1 hS).2, Finset.empty_inter, Finset.card_empty]; omega
    rw [none, Finset.card_empty, Nat.zero_mul]; exact Nat.zero_le _

/-- From the chances with one more drawn, honest or bad, to the one before: their mean over those left, or more. -/
theorem enough_before {u awake bad n k j i a b x : Nat} (hj : j < n) (hi : i ≤ j)
    (ha : Enough α u awake bad n k (j + 1) i a) (hb : Enough α u awake bad n k (j + 1) (i + 1) b)
    (hx : a * min (awake - bad - (j - i)) (awake - j) + b * (awake - j - min (awake - bad - (j - i)) (awake - j)) ≤ x * (awake - j)) :
    Enough α u awake bad n k j i x := by
  intro Q B hQ hB
  have parts : (Q \ B).card + (Q ∩ B).card = Q.card := Finset.card_sdiff_add_card_inter Q B
  rw [show min (awake - bad - (j - i)) (awake - j) = (Q \ B).card by omega, show awake - j = Q.card by omega,
    show Q.card - (Q \ B).card = (Q ∩ B).card by omega] at hx
  unfold Enough at ha hb
  rw [show n - j = n - (j + 1) + 1 by omega]
  generalize n - (j + 1) = m at ha hb ⊢
  rcases Nat.eq_zero_or_pos Q.card with z | pos
  · have h := reading_most Q B (m + 1) (k - i)
    rw [z, Nat.choose_zero_succ] at h
    rw [Nat.le_zero.1 h, Nat.zero_mul]; exact Nat.zero_le _
  have each : ∀ y ∈ Q, (Reading (Q.erase y) B m (if y ∈ B then k - i - 1 else k - i)).card * u ≤ (if y ∈ B then b else a) * (Q.card - 1).choose m := by
    intro y hy
    have ce := Finset.card_erase_add_one hy
    have e : (Q.erase y).card = Q.card - 1 := by omega
    by_cases c : y ∈ B
    · have ci : (Q.erase y ∩ B).card + 1 = (Q ∩ B).card := by
        rw [Finset.erase_inter]; exact Finset.card_erase_add_one (Finset.mem_inter.2 ⟨hy, c⟩)
      have h := hb (Q.erase y) B (by omega) (by omega)
      rw [e, show k - (i + 1) = k - i - 1 by omega] at h
      simp only [if_pos c]; exact h
    · have ci : Q.erase y ∩ B = Q ∩ B := by
        rw [Finset.erase_inter]; exact Finset.erase_eq_of_notMem fun z => c (Finset.mem_inter.1 z).2
      have h := ha (Q.erase y) B (by omega) (by rw [ci]; exact hB)
      rw [e] at h
      simp only [if_neg c]; exact h
  have total : (∑ y ∈ Q, (Reading (Q.erase y) B m (if y ∈ B then k - i - 1 else k - i)).card) * u ≤
      (a * (Q \ B).card + b * (Q ∩ B).card) * (Q.card - 1).choose m := by
    rw [Finset.sum_mul]
    refine (Finset.sum_le_sum each).trans (Nat.le_of_eq ?_)
    have s1 : (Q.filter fun y => y ∈ B) = Q ∩ B := Finset.filter_mem_eq_inter
    have s2 : (Q.filter fun y => ¬ y ∈ B) = Q \ B := by ext y; simp
    rw [← Finset.sum_mul, Finset.sum_ite, s1, s2, Finset.sum_const_nat (m := b) fun _ _ => rfl, Finset.sum_const_nat (m := a) fun _ _ => rfl,
      Nat.mul_comm a, Nat.mul_comm b, Nat.add_comm]
  have ch : Q.card * (Q.card - 1).choose m = Q.card.choose (m + 1) * (m + 1) := by
    have h := Nat.add_one_mul_choose_eq (Q.card - 1) m
    rw [Nat.sub_add_cancel pos] at h; exact h
  refine Nat.le_of_mul_le_mul_left (c := m + 1) ?_ (Nat.succ_pos m)
  calc (m + 1) * ((Reading Q B (m + 1) (k - i)).card * u)
      = (m + 1) * (Reading Q B (m + 1) (k - i)).card * u := (Nat.mul_assoc _ _ _).symm
    _ ≤ _ := Nat.mul_le_mul_right u (pick Q B m (k - i))
    _ ≤ _ := total
    _ ≤ x * Q.card * (Q.card - 1).choose m := Nat.mul_le_mul_right _ hx
    _ = (m + 1) * (x * Q.card.choose (m + 1)) := by
      rw [Nat.mul_assoc, ch]; ac_rfl

/-! ## The numbers of the Rust -/

theorem one_val : draw.ONE.val = 2 ^ 95 := by simp [draw.ONE]
theorem people_val : draw.PEOPLE.val = 4000000000 := by simp [draw.PEOPLE]
theorem seats_val : draw.SEATS.val = 1024 := by simp [draw.SEATS]
theorem top : U128.max = 2 ^ 128 - 1 := by simp [U128.max, U128.numBits]
theorem wide (x : Usize) : (UScalar.cast .U128 x).val = x.val := by
  apply UScalar.cast_val_mod_pow_greater_numBits_eq
  rcases System.Platform.numBits_eq with h | h <;> simp [UScalarTy.numBits, h]

theorem up_least {s l : Nat} (h : 0 < l) : s ≤ (s + (l - 1)) / l * l := by
  have d := Nat.div_add_mod (s + (l - 1)) l
  have m := Nat.mod_lt (s + (l - 1)) h
  rw [Nat.mul_comm]
  generalize l * ((s + (l - 1)) / l) = z at *
  generalize (s + (l - 1)) % l = w at *
  omega
theorem up_most {s l u : Nat} (h : 0 < l) (hs : s ≤ u * l) : (s + (l - 1)) / l ≤ u := by
  refine Nat.le_of_lt_succ ((Nat.div_lt_iff_lt_mul h).2 ?_)
  have e : (u + 1) * l = u * l + l := Nat.succ_mul u l
  show s + (l - 1) < (u + 1) * l
  rw [e]
  generalize u * l = z at *
  omega

theorem honest_left_says (honest had left : Usize) : draw.honest_left honest had left ⦃ g => g.val = min (honest.val - had.val) left.val ⦄ := by
  unfold draw.honest_left
  split
  · rename_i h
    have h : honest.val ≤ had.val := by scalar_tac
    simp only [WP.spec_ok]
    have z : (0#usize : Usize).val = 0 := by simp
    omega
  · rename_i h
    have h : had.val < honest.val := by scalar_tac
    step as ⟨m, hm⟩
    have hm : m.val = honest.val - had.val := by scalar_tac
    split
    · rename_i c
      have c : m.val < left.val := by scalar_tac
      simp only [WP.spec_ok]; omega
    · rename_i c
      have c : left.val ≤ m.val := by scalar_tac
      simp only [WP.spec_ok]; omega

theorem mean_says (a b : U128) (good left : Usize) (ha : a.val ≤ 2 ^ 95) (hb : b.val ≤ 2 ^ 95) (pos : 0 < left.val) (few : left.val ≤ 4000000000)
    (hg : good.val ≤ left.val) : draw.mean a b good left ⦃ x => x.val ≤ 2 ^ 95 ∧ a.val * good.val + b.val * (left.val - good.val) ≤ x.val * left.val ⦄ := by
  unfold draw.mean
  have big := top
  have sum : a.val * good.val + b.val * (left.val - good.val) ≤ 2 ^ 95 * left.val := by
    refine (Nat.add_le_add (Nat.mul_le_mul_right _ ha) (Nat.mul_le_mul_right _ hb)).trans (Nat.le_of_eq ?_)
    rw [← Nat.mul_add, Nat.add_sub_cancel' hg]
  have room : 2 ^ 95 * left.val ≤ 2 ^ 95 * 4000000000 := Nat.mul_le_mul_left _ few
  step as ⟨all, h1⟩
  have e1 : all.val = left.val := by rw [h1]; exact wide left
  step as ⟨g, h2⟩
  have e2 : g.val = good.val := by rw [h2]; exact wide good
  have m1 : a.val * g.val ≤ U128.max := by rw [e2, big]; omega
  step as ⟨x, hx⟩
  step as ⟨r, hr⟩
  have er : r.val = left.val - good.val := by scalar_tac
  have m2 : b.val * r.val ≤ U128.max := by rw [er, big]; omega
  step as ⟨y, hy⟩
  rw [e2] at hx
  rw [er] at hy
  have a1 : x.val + y.val ≤ U128.max := by rw [hx, hy, big]; omega
  step as ⟨s, hs⟩
  step as ⟨l, hl⟩
  have el : l.val = left.val - 1 := by scalar_tac
  have a2 : s.val + l.val ≤ U128.max := by rw [hs, hx, hy, el, big]; omega
  step as ⟨t, ht⟩
  step as ⟨q, hq⟩
  rw [hq, ht, hs, hx, hy, el, e1]
  exact ⟨up_most pos sum, up_least pos⟩

/-- A row of chances when `j` are drawn: one for each number of bad ones among them, none above one, and each enough. -/
def Row (α : Type) [DecidableEq α] (awake bad n k j : Nat) (v : List U128) : Prop :=
  v.length = j + 1 ∧ ∀ (i : Nat) (h : i < v.length), v[i].val ≤ 2 ^ 95 ∧ Enough α (2 ^ 95) awake bad n k j i v[i].val

theorem at_the_end_says (n k : Usize) (small : n.val ≤ 1024) (awake bad : Nat) : draw.at_the_end n k ⦃ v => Row α awake bad n.val k.val n.val v.val ⦄ := by
  unfold draw.at_the_end draw.at_the_end_loop
  have wide := Usize.max_def
  apply loop.spec_decr_nat (measure := fun (p : alloc.vec.Vec U128 × Usize) => n.val + 1 - p.2.val)
    (inv := fun (p : alloc.vec.Vec U128 × Usize) => p.1.val.length = p.2.val ∧ p.2.val ≤ n.val + 1 ∧
      ∀ (i : Nat) (h : i < p.1.val.length), p.1.val[i].val = if k.val ≤ i then 2 ^ 95 else 0)
  · rintro ⟨out, i⟩ ⟨lo, hi, h⟩
    simp only at lo hi h
    simp only [draw.at_the_end_loop.body]
    have next : ∀ (v : alloc.vec.Vec U128) (c : U128), v.val = out.val ++ [c] → (c.val = if k.val ≤ i.val then 2 ^ 95 else 0) →
        ∀ (l : Nat) (g : l < v.val.length), v.val[l].val = if k.val ≤ l then 2 ^ 95 else 0 := by
      intro v c hv hc l g
      have lv : v.val.length = i.val + 1 := by rw [hv, List.length_append, List.length_singleton, lo]
      simp only [hv]
      rcases Nat.lt_or_ge l i.val with a | a
      · rw [List.getElem_append_left (by omega)]; exact h l (by omega)
      · have e : l = i.val := by omega
        subst e
        rw [List.getElem_append_right (by omega)]; simpa using hc
    split
    · rename_i g
      have g : i.val ≤ n.val := by scalar_tac
      have room : out.val.length < Usize.max := by scalar_tac
      split
      · rename_i c
        have c : k.val ≤ i.val := by scalar_tac
        step as ⟨v, hv⟩
        step as ⟨j, hj⟩
        have lv : v.val.length = i.val + 1 := by rw [hv, List.length_append, List.length_singleton, lo]
        refine ⟨by omega, by omega, next v _ hv ?_, by omega⟩
        rw [if_pos c]; exact one_val
      · rename_i c
        have c : ¬ k.val ≤ i.val := by scalar_tac
        step as ⟨v, hv⟩
        step as ⟨j, hj⟩
        have lv : v.val.length = i.val + 1 := by rw [hv, List.length_append, List.length_singleton, lo]
        refine ⟨by omega, by omega, next v _ hv ?_, by omega⟩
        rw [if_neg c]; simp
    · rename_i g
      have g : i.val = n.val + 1 := by scalar_tac
      simp only [WP.spec_ok]
      refine ⟨by omega, fun l hl => ⟨?_, enough_at_the_end (h l hl)⟩⟩
      rw [h l hl]; split
      · exact Nat.le_refl _
      · exact Nat.zero_le _
  · simp

theorem one_before_says {after : Slice U128} {drawn honest left : Usize} {awake bad n k : Nat} (hr : Row α awake bad n k (drawn.val + 1) after.val)
    (hh : honest.val = awake - bad) (hl : left.val = awake - drawn.val) (hd : drawn.val < n) (hn : n ≤ awake) (few : awake ≤ 4000000000) :
    draw.one_before after drawn honest left ⦃ v => Row α awake bad n k drawn.val v.val ⦄ := by
  obtain ⟨len, hr⟩ := hr
  have room := after.property
  unfold draw.one_before draw.one_before_loop
  apply loop.spec_decr_nat (measure := fun (p : alloc.vec.Vec U128 × Usize) => drawn.val + 1 - p.2.val)
    (inv := fun (p : alloc.vec.Vec U128 × Usize) => p.1.val.length = p.2.val ∧ p.2.val ≤ drawn.val + 1 ∧
      ∀ (i : Nat) (h : i < p.1.val.length), p.1.val[i].val ≤ 2 ^ 95 ∧ Enough α (2 ^ 95) awake bad n k drawn.val i p.1.val[i].val)
  · rintro ⟨out, i⟩ ⟨lo, hi, h⟩
    simp only at lo hi h
    simp only [draw.one_before_loop.body]
    split
    · rename_i g
      have g : i.val ≤ drawn.val := by scalar_tac
      step as ⟨had, h1⟩
      have h1 : had.val = drawn.val - i.val := by scalar_tac
      step with honest_left_says as ⟨good, h2⟩
      rw [hh, h1, hl] at h2
      step as ⟨a, ha⟩
      step as ⟨i1, hi1⟩
      step as ⟨b, hb⟩
      have ga : i.val < after.val.length := by omega
      have gb : i.val + 1 < after.val.length := by omega
      have eb : b = after.val[i.val + 1] := hb.trans (at_eq _ _ (by omega))
      have ra := hr i.val ga
      have rb := hr (i.val + 1) gb
      rw [← ha] at ra
      rw [← eb] at rb
      step with mean_says a b good left ra.1 rb.1 (by omega) (by omega) (by omega) as ⟨x, x1, x2⟩
      rw [h2, hl] at x2
      have fine := enough_before hd g ra.2 rb.2 x2
      have space : out.val.length < Usize.max := by scalar_tac
      step as ⟨v, hv⟩
      have lv : v.val.length = i.val + 1 := by rw [hv, List.length_append, List.length_singleton, lo]
      refine ⟨by omega, by omega, fun l gl => ?_, by omega⟩
      simp only [hv]
      rcases Nat.lt_or_ge l i.val with c | c
      · rw [List.getElem_append_left (by omega)]; exact h l (by omega)
      · have e : l = i.val := by omega
        subst e
        have last : (out.val ++ [x])[i.val]'(by rw [List.length_append, List.length_singleton]; omega) = x := by
          rw [List.getElem_append_right (by omega)]; simp
        rw [last]; exact ⟨x1, fine⟩
    · rename_i g
      have g : i.val = drawn.val + 1 := by scalar_tac
      simp only [WP.spec_ok]; exact ⟨by omega, h⟩
  · simp

/-- `x` is a chance that isn't too small for groups of `n` from any `awake` people of whom `bad` are bad. -/
def Covers (α : Type) [DecidableEq α] (n k awake bad x : Nat) : Prop := ∀ P B : Finset α, P.card = awake → (P ∩ B).card = bad →
  (Reading P B n k).card * 2 ^ 95 ≤ x * (Finset.powersetCard n P).card
theorem covers_one (n k awake bad : Nat) : Covers α n k awake bad (2 ^ 95) := by
  intro P B _ _
  rw [Finset.card_powersetCard, Nat.mul_comm]; exact Nat.mul_le_mul_left _ (reading_most P B n k)

/-- **The chance that is shown is never below the share of groups with `k` or more bad ones,** over sets of `n` different people. It always ends, and is at most one. -/
theorem risk_says (n k awake bad : Usize) : draw.risk n k awake bad ⦃ x => x.val ≤ 2 ^ 95 ∧ Covers α n.val k.val awake.val bad.val x.val ⦄ := by
  have sure : draw.ONE.val ≤ 2 ^ 95 ∧ Covers α n.val k.val awake.val bad.val draw.ONE.val := by
    rw [one_val]; exact ⟨Nat.le_refl _, covers_one _ _ _ _⟩
  have s := seats_val
  have p := people_val
  unfold draw.risk
  split
  · simp only [WP.spec_ok]; exact sure
  rename_i g1
  split
  · simp only [WP.spec_ok]; exact sure
  rename_i g2
  split
  · simp only [WP.spec_ok]; exact sure
  rename_i g3
  split
  · simp only [WP.spec_ok]; exact sure
  rename_i g4
  have g1 : n.val ≤ 1024 := by scalar_tac
  have g2 : awake.val ≤ 4000000000 := by scalar_tac
  have g3 : n.val ≤ awake.val := by scalar_tac
  have g4 : bad.val ≤ awake.val := by scalar_tac
  step with at_the_end_says (α := α) n k g1 awake.val bad.val as ⟨v, hv⟩
  unfold draw.risk_loop
  apply WP.spec_bind (Pₘ := fun (v : alloc.vec.Vec U128) => Row α awake.val bad.val n.val k.val 0 v.val)
  · apply loop.spec_decr_nat (measure := fun (p : alloc.vec.Vec U128 × Usize) => p.2.val)
      (inv := fun (p : alloc.vec.Vec U128 × Usize) => p.2.val ≤ n.val ∧ Row α awake.val bad.val n.val k.val p.2.val p.1.val)
    · rintro ⟨c, j⟩ ⟨hj, hc⟩
      simp only at hj hc
      simp only [draw.risk_loop.body]
      split
      · rename_i g
        have g : 0 < j.val := by scalar_tac
        step as ⟨d, hd⟩
        have hd : d.val + 1 = j.val := by scalar_tac
        step as ⟨h, hh⟩
        have hh : h.val = awake.val - bad.val := by scalar_tac
        step as ⟨l, hl⟩
        have hl : l.val = awake.val - d.val := by scalar_tac
        have hc : Row α awake.val bad.val n.val k.val (d.val + 1) (alloc.vec.Vec.deref c).val := by rw [deref_val, hd]; exact hc
        step with one_before_says hc hh hl (by omega) g3 g2 as ⟨w, hw⟩
        exact ⟨by omega, hw, by omega⟩
      · rename_i g
        have g : j.val = 0 := by scalar_tac
        rw [g] at hc
        simp only [WP.spec_ok]; exact hc
    · exact ⟨Nat.le_refl _, hv⟩
  · rintro w ⟨lw, hw⟩
    have z : 0 < w.val.length := by omega
    step as ⟨x, hx⟩
    have ex : x = w.val[0] := hx.trans (at_eq _ _ (by simp))
    have h := hw 0 z
    rw [← ex] at h
    refine ⟨h.1, fun P B hP hB => ?_⟩
    have r := h.2 P B (by omega) (by omega)
    rw [Nat.sub_zero, Nat.sub_zero] at r
    rw [Finset.card_powersetCard]; exact r

/-- So it is with fewer bad ones: "at most so many" is enough to know. -/
theorem fewer_bad {n k awake bad : Usize} {x : U128} (e : draw.risk n k awake bad = ok x) (P B : Finset α) (hP : P.card = awake.val)
    (hB : (P ∩ B).card ≤ bad.val) (most : bad.val ≤ awake.val) : (Reading P B n.val k.val).card * 2 ^ 95 ≤ x.val * (Finset.powersetCard n.val P).card := by
  obtain ⟨C, c1, c2, c3⟩ := Finset.exists_subsuperset_card_eq (Finset.inter_subset_left : P ∩ B ⊆ P) hB (by omega)
  have h := (told e (risk_says (α := α) n k awake bad)).2 P C hP (by rw [Finset.inter_eq_right.2 c2]; exact c3)
  refine (Nat.mul_le_mul_right _ (Finset.card_le_card fun S hS => ?_)).trans h
  have hS := Finset.mem_filter.1 hS
  refine Finset.mem_filter.2 ⟨hS.1, hS.2.trans (Finset.card_le_card fun y hy => ?_)⟩
  have hy := Finset.mem_inter.1 hy
  have hp := (Finset.mem_powersetCard.1 hS.1).1 hy.1
  exact Finset.mem_inter.2 ⟨hy.1, c1 (Finset.mem_inter.2 ⟨hp, hy.2⟩)⟩

/-! ## Redos and seats that pass on -/

theorem run_risk_says (n k awake bad : Usize) (redos : U32) (replaced : Usize) : draw.risk_of_run n k awake bad redos replaced ⦃ r =>
    r.val = 2 ^ 95 ∨ r.val < 2 ^ 95 ∧ ∃ once, Covers α (n.val + replaced.val) k.val awake.val bad.val once ∧ r.val = once * (redos.val + 1) ⦄ := by
  have s := seats_val
  have o := one_val
  have big := top
  have small := Usize.max_def
  unfold draw.risk_of_run
  split
  · simp only [WP.spec_ok]; exact Or.inl o
  rename_i g1
  split
  · simp only [WP.spec_ok]; exact Or.inl o
  rename_i g2
  have g1 : n.val ≤ 1024 := by scalar_tac
  have g2 : replaced.val ≤ 1024 := by scalar_tac
  step as ⟨m, hm⟩
  step with risk_says (α := α) as ⟨once, h1, h2⟩
  rw [hm] at h2
  step as ⟨c, hc⟩
  have hc : c.val = redos.val := by rw [hc]; simp
  have hr : redos.val < 2 ^ 32 := by scalar_tac
  step as ⟨t, ht⟩
  have ht : t.val = redos.val + 1 := by rw [ht, hc]
  have fits : once.val * t.val ≤ U128.max := by
    refine (Nat.mul_le_mul h1 (show t.val ≤ 2 ^ 32 by omega)).trans ?_
    rw [big]; first | omega | decide
  step as ⟨all, hall⟩
  split
  · rename_i g
    have g : all.val < draw.ONE.val := by scalar_tac
    simp only [WP.spec_ok]
    exact Or.inr ⟨by rw [← o]; exact g, once.val, h2, by rw [hall, ht]⟩
  · simp only [WP.spec_ok]; exact Or.inl o

/-- **It adds up over all that a run may come to.** `Ω` is every way the seeds may fall, `held t w` who ever held a seat in the group of try `t`, and `read` the ways in
which, in any try, some group of those holders (the seats at one time, say, or all of them) has `k` bad ones. The tries need not be independent. Only this is asked of the
draw (`even`): in each try the holders are as likely to be one set of people as another. The limit for one provider can break that, as the head of the crate says. -/
theorem run_says {ω : Type} [DecidableEq ω] {n k awake bad : Usize} {redos : U32} {replaced : Usize} {r : U128}
    (e : draw.risk_of_run n k awake bad redos replaced = ok r) (P B : Finset α) (hP : P.card = awake.val) (hB : (P ∩ B).card = bad.val)
    (enough : n.val + replaced.val ≤ awake.val) (Ω read : Finset ω) (held : Nat → ω → Finset α)
    (even : ∀ t, t ≤ redos.val → (Ω.filter fun w => k.val ≤ (held t w ∩ B).card).card * (Finset.powersetCard (n.val + replaced.val) P).card =
      (Reading P B (n.val + replaced.val) k.val).card * Ω.card)
    (reads : ∀ w ∈ read, w ∈ Ω ∧ ∃ t, t ≤ redos.val ∧ ∃ H, H ⊆ held t w ∧ k.val ≤ (H ∩ B).card) :
    read.card * 2 ^ 95 ≤ r.val * Ω.card := by
  rcases told e (run_risk_says (α := α) n k awake bad redos replaced) with h | ⟨_, once, cov, h⟩
  · rw [h, Nat.mul_comm]; exact Nat.mul_le_mul_left _ (Finset.card_le_card fun w hw => (reads w hw).1)
  have cov := cov P B hP hB
  have some : 0 < (Finset.powersetCard (n.val + replaced.val) P).card := by
    rw [Finset.card_powersetCard, hP]; exact Nat.choose_pos enough
  have each : ∀ t ∈ Finset.range (redos.val + 1), (Ω.filter fun w => k.val ≤ (held t w ∩ B).card).card * 2 ^ 95 ≤ once * Ω.card := by
    intro t ht
    have ev := even t (by have := Finset.mem_range.1 ht; omega)
    generalize (Ω.filter fun w => k.val ≤ (held t w ∩ B).card).card = c at ev ⊢
    generalize (Finset.powersetCard (n.val + replaced.val) P).card = G at ev cov some
    generalize (Reading P B (n.val + replaced.val) k.val).card = F at ev cov
    refine Nat.le_of_mul_le_mul_right (c := G) ?_ some
    calc c * 2 ^ 95 * G = c * G * 2 ^ 95 := Nat.mul_right_comm _ _ _
      _ = F * Ω.card * 2 ^ 95 := by rw [ev]
      _ = F * 2 ^ 95 * Ω.card := Nat.mul_right_comm _ _ _
      _ ≤ once * G * Ω.card := Nat.mul_le_mul_right _ cov
      _ = once * Ω.card * G := Nat.mul_right_comm _ _ _
  have all : read ⊆ (Finset.range (redos.val + 1)).biUnion fun t => Ω.filter fun w => k.val ≤ (held t w ∩ B).card := by
    intro w hw
    obtain ⟨inside, t, ht, H, sub, many⟩ := reads w hw
    exact Finset.mem_biUnion.2 ⟨t, Finset.mem_range.2 (by omega), Finset.mem_filter.2
      ⟨inside, many.trans (Finset.card_le_card (Finset.inter_subset_inter_right sub))⟩⟩
  have count := (Finset.card_le_card all).trans Finset.card_biUnion_le
  refine (Nat.mul_le_mul_right _ count).trans ?_
  rw [Finset.sum_mul]
  refine (Finset.sum_le_sum each).trans (Nat.le_of_eq ?_)
  rw [Finset.sum_const_nat (m := once * Ω.card) fun _ _ => rfl, Finset.card_range, h]
  ac_rfl

/-- So many in a hundred, rounded up and by less than one. -/
theorem part_says (enrolled percent : U32) : draw.part enrolled percent ⦃ b =>
    enrolled.val * percent.val ≤ 100 * b.val ∧ 100 * b.val < enrolled.val * percent.val + 100 ⦄ := by
  unfold draw.part
  have l1 : enrolled.val ≤ 2 ^ 32 - 1 := by scalar_tac
  have l2 : percent.val ≤ 2 ^ 32 - 1 := by scalar_tac
  have most := Nat.mul_le_mul l1 l2
  have big : U64.max = 2 ^ 64 - 1 := by simp [U64.max, U64.numBits]
  step as ⟨a, ha⟩
  have ha : a.val = enrolled.val := by rw [ha]; simp
  step as ⟨b, hb⟩
  have hb : b.val = percent.val := by rw [hb]; simp
  have m : a.val * b.val ≤ U64.max := by rw [ha, hb, big]; omega
  step as ⟨x, hx⟩
  rw [ha, hb] at hx
  have m : x.val + 99 ≤ U64.max := by rw [hx, big]; omega
  step as ⟨y, hy⟩
  step as ⟨z, hz⟩
  generalize enrolled.val * percent.val = w at *
  have hy : y.val = w + 99 := by scalar_tac
  have hz : z.val = y.val / 100 := by scalar_tac
  omega

#print axioms pick
#print axioms risk_says
#print axioms fewer_bad
#print axioms run_risk_says
#print axioms run_says
#print axioms part_says
end RiskProof
