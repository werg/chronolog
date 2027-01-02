import Draw
import DrawProof
/-! How likely a drawn group can read, proved about the Rust itself: `Draw` is made from `src/lib.rs`. Counted are sets of different people, each as likely as any other:
of all who are awake for `risk`, and of each part for `risk_of`. Why that is so for the parts is `same_seats` in `DrawProof`. -/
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

/-- The groups of `m` from `Q`, each of them counted `f` times, for how many bad ones there are with it: those in it, and `i` who were drawn before. -/
def Worth (f : Nat → Nat) (Q B : Finset α) (m i : Nat) : Nat := ∑ S ∈ Finset.powersetCard m Q, f (i + (S ∩ B).card)
theorem worth_less {f g : Nat → Nat} (Q B : Finset α) (m : Nat) (h : ∀ i, i ≤ m → f i ≤ g i) : Worth f Q B m 0 ≤ Worth g Q B m 0 := by
  unfold Worth
  refine Finset.sum_le_sum fun S hS => h _ ?_
  have a := (Finset.mem_powersetCard.1 hS).2
  have b := Finset.card_le_card (Finset.inter_subset_left : S ∩ B ⊆ S)
  omega
theorem worth_reading (Q B : Finset α) (m k u : Nat) : Worth (fun i => if k ≤ i then u else 0) Q B m 0 = (Reading Q B m k).card * u := by
  have e : ∀ S ∈ Finset.powersetCard m Q, (if k ≤ 0 + (S ∩ B).card then u else 0) = if k ≤ (S ∩ B).card then u else 0 := by
    intro S _; rw [Nat.zero_add]
  refine (Finset.sum_congr rfl e).trans ?_
  refine (Finset.sum_filter _ _).symm.trans ?_
  exact Finset.sum_const_nat fun _ _ => rfl

/-- Each group of `m + 1` is found from each of its members, with a group of `m` of the others. -/
theorem pick (f : Nat → Nat) (Q B : Finset α) (m i : Nat) :
    (m + 1) * Worth f Q B (m + 1) i ≤ ∑ x ∈ Q, Worth f (Q.erase x) B m (if x ∈ B then i + 1 else i) := by
  have a : ∀ S ∈ Finset.powersetCard (m + 1) Q, (m + 1) * f (i + (S ∩ B).card) = ∑ x ∈ Q, if x ∈ S then f (i + (S ∩ B).card) else 0 := by
    intro S hS
    have hS := Finset.mem_powersetCard.1 hS
    have b : ∑ x ∈ Q.filter (fun x => x ∈ S), f (i + (S ∩ B).card) = (Q.filter fun x => x ∈ S).card * f (i + (S ∩ B).card) := Finset.sum_const_nat fun _ _ => rfl
    rw [← Finset.sum_filter, b, Finset.filter_mem_eq_inter, Finset.inter_eq_right.2 hS.1, hS.2]
  have c : (m + 1) * Worth f Q B (m + 1) i = ∑ x ∈ Q, ∑ S ∈ (Finset.powersetCard (m + 1) Q).filter (fun S => x ∈ S), f (i + (S ∩ B).card) := by
    unfold Worth
    rw [Finset.mul_sum, Finset.sum_congr rfl a, Finset.sum_comm]
    exact Finset.sum_congr rfl fun x _ => (Finset.sum_filter _ _).symm
  rw [c]
  refine Finset.sum_le_sum fun x _ => ?_
  have same : ∀ S ∈ (Finset.powersetCard (m + 1) Q).filter (fun S => x ∈ S),
      f (i + (S ∩ B).card) = f ((if x ∈ B then i + 1 else i) + (S.erase x ∩ B).card) := by
    intro S hS
    have hx := (Finset.mem_filter.1 hS).2
    have n : i + (S ∩ B).card = (if x ∈ B then i + 1 else i) + (S.erase x ∩ B).card := by
      rw [Finset.erase_inter]
      by_cases y : x ∈ B
      · have h := Finset.card_erase_add_one (Finset.mem_inter.2 ⟨hx, y⟩)
        rw [if_pos y]; omega
      · rw [if_neg y, Finset.erase_eq_of_notMem fun z => y (Finset.mem_inter.1 z).2]
    rw [n]
  have inj : Set.InjOn (fun S : Finset α => S.erase x) ((Finset.powersetCard (m + 1) Q).filter (fun S => x ∈ S) : Set (Finset α)) :=
    (Finset.erase_injOn' x).mono fun S hS => (Finset.mem_filter.1 (Finset.mem_coe.1 hS)).2
  refine (Nat.le_of_eq (Finset.sum_congr rfl same)).trans ?_
  refine (Nat.le_of_eq (Finset.sum_image (f := fun T : Finset α => f ((if x ∈ B then i + 1 else i) + (T ∩ B).card)) inj).symm).trans ?_
  unfold Worth
  refine Finset.sum_le_sum_of_subset fun T hT => ?_
  obtain ⟨S, hS, e⟩ := Finset.mem_image.1 hT
  have hS := Finset.mem_filter.1 hS
  have hp := Finset.mem_powersetCard.1 hS.1
  rw [← e]
  refine Finset.mem_powersetCard.2 ⟨Finset.erase_subset_erase x hp.1, ?_⟩
  show (S.erase x).card = m
  have h1 := Finset.card_erase_add_one hS.2
  have h2 := hp.2
  omega

/-- `x` is enough for the mean of `f` once `j` are drawn and `i` of them are bad: whoever is left then, `Q`, and whoever is bad. -/
def Enough (α : Type) [DecidableEq α] (f : Nat → Nat) (awake bad n j i x : Nat) : Prop := ∀ Q B : Finset α, Q.card + j = awake → (Q ∩ B).card + i = bad →
  Worth f Q B (n - j) i ≤ x * Q.card.choose (n - j)

theorem enough_at_the_end {f : Nat → Nat} {awake bad n i x : Nat} (h : f i ≤ x) : Enough α f awake bad n n i x := by
  intro Q B _ _
  unfold Worth
  rw [Nat.sub_self, Nat.choose_zero_right, Nat.mul_one, Finset.powersetCard_zero, Finset.sum_singleton, Finset.empty_inter, Finset.card_empty, Nat.add_zero]
  exact h

/-- From the chances with one more drawn, honest or bad, to the one before: their mean over those left, or more. -/
theorem enough_before {f : Nat → Nat} {awake bad n j i a b x : Nat} (hj : j < n) (hi : i ≤ j)
    (ha : Enough α f awake bad n (j + 1) i a) (hb : Enough α f awake bad n (j + 1) (i + 1) b)
    (hx : a * min (awake - bad - (j - i)) (awake - j) + b * (awake - j - min (awake - bad - (j - i)) (awake - j)) ≤ x * (awake - j)) :
    Enough α f awake bad n j i x := by
  intro Q B hQ hB
  have parts : (Q \ B).card + (Q ∩ B).card = Q.card := Finset.card_sdiff_add_card_inter Q B
  rw [show min (awake - bad - (j - i)) (awake - j) = (Q \ B).card by omega, show awake - j = Q.card by omega,
    show Q.card - (Q \ B).card = (Q ∩ B).card by omega] at hx
  unfold Enough at ha hb
  rw [show n - j = n - (j + 1) + 1 by omega]
  generalize n - (j + 1) = m at ha hb ⊢
  rcases Nat.eq_zero_or_pos Q.card with z | pos
  · have none : Finset.powersetCard (m + 1) Q = ∅ := Finset.powersetCard_eq_empty.2 (by omega)
    unfold Worth
    rw [none, Finset.sum_empty]; exact Nat.zero_le _
  have each : ∀ y ∈ Q, Worth f (Q.erase y) B m (if y ∈ B then i + 1 else i) ≤ (if y ∈ B then b else a) * (Q.card - 1).choose m := by
    intro y hy
    have ce := Finset.card_erase_add_one hy
    have e : (Q.erase y).card = Q.card - 1 := by omega
    by_cases c : y ∈ B
    · have ci : (Q.erase y ∩ B).card + 1 = (Q ∩ B).card := by
        rw [Finset.erase_inter]; exact Finset.card_erase_add_one (Finset.mem_inter.2 ⟨hy, c⟩)
      have h := hb (Q.erase y) B (by omega) (by omega)
      rw [e] at h
      simp only [if_pos c]; exact h
    · have ci : Q.erase y ∩ B = Q ∩ B := by
        rw [Finset.erase_inter]; exact Finset.erase_eq_of_notMem fun z => c (Finset.mem_inter.1 z).2
      have h := ha (Q.erase y) B (by omega) (by rw [ci]; exact hB)
      rw [e] at h
      simp only [if_neg c]; exact h
  have total : ∑ y ∈ Q, Worth f (Q.erase y) B m (if y ∈ B then i + 1 else i) ≤ (a * (Q \ B).card + b * (Q ∩ B).card) * (Q.card - 1).choose m := by
    refine (Finset.sum_le_sum each).trans (Nat.le_of_eq ?_)
    have s1 : (Q.filter fun y => y ∈ B) = Q ∩ B := Finset.filter_mem_eq_inter
    have s2 : (Q.filter fun y => ¬ y ∈ B) = Q \ B := by ext y; simp
    rw [← Finset.sum_mul, Finset.sum_ite, s1, s2, Finset.sum_const_nat (m := b) fun _ _ => rfl, Finset.sum_const_nat (m := a) fun _ _ => rfl,
      Nat.mul_comm a, Nat.mul_comm b, Nat.add_comm]
  have ch : Q.card * (Q.card - 1).choose m = Q.card.choose (m + 1) * (m + 1) := by
    have h := Nat.add_one_mul_choose_eq (Q.card - 1) m
    rw [Nat.sub_add_cancel pos] at h; exact h
  refine Nat.le_of_mul_le_mul_left (c := m + 1) ?_ (Nat.succ_pos m)
  calc (m + 1) * Worth f Q B (m + 1) i
      ≤ _ := pick f Q B m i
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
    first | omega | scalar_tac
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
def Row (α : Type) [DecidableEq α] (f : Nat → Nat) (awake bad n j : Nat) (v : List U128) : Prop :=
  v.length = j + 1 ∧ ∀ (i : Nat) (h : i < v.length), v[i].val ≤ 2 ^ 95 ∧ Enough α f awake bad n j i v[i].val

theorem at_the_end_says (n k : Usize) (small : n.val ≤ 1024) : draw.at_the_end n k ⦃ v =>
    v.val.length = n.val + 1 ∧ ∀ (i : Nat) (h : i < v.val.length), v.val[i].val = if k.val ≤ i then 2 ^ 95 else 0 ⦄ := by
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
      exact ⟨by omega, h⟩
  · simp

theorem one_before_says {after : Slice U128} {drawn honest left : Usize} {f : Nat → Nat} {awake bad n : Nat} (hr : Row α f awake bad n (drawn.val + 1) after.val)
    (hh : honest.val = awake - bad) (hl : left.val = awake - drawn.val) (hd : drawn.val < n) (hn : n ≤ awake) (few : awake ≤ 4000000000) :
    draw.one_before after drawn honest left ⦃ v => Row α f awake bad n drawn.val v.val ⦄ := by
  obtain ⟨len, hr⟩ := hr
  have room := after.property
  unfold draw.one_before draw.one_before_loop
  apply loop.spec_decr_nat (measure := fun (p : alloc.vec.Vec U128 × Usize) => drawn.val + 1 - p.2.val)
    (inv := fun (p : alloc.vec.Vec U128 × Usize) => p.1.val.length = p.2.val ∧ p.2.val ≤ drawn.val + 1 ∧
      ∀ (i : Nat) (h : i < p.1.val.length), p.1.val[i].val ≤ 2 ^ 95 ∧ Enough α f awake bad n drawn.val i p.1.val[i].val)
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

/-- The number at `i`, or none. -/
def cell (l : List U128) (i : Nat) : Nat := if h : i < l.length then l[i].val else 0
theorem cell_eq {l : List U128} {i : Nat} (h : i < l.length) : cell l i = l[i].val := dif_pos h

/-- The mean of `ends` over groups of `seats` from `people`, of whom `bad` are bad, or more. -/
theorem back_says (ends : alloc.vec.Vec U128) (seats people bad : Usize) (len : ends.val.length = seats.val + 1)
    (one : ∀ (i : Nat) (h : i < ends.val.length), ends.val[i].val ≤ 2 ^ 95) (g2 : people.val ≤ 4000000000) (g3 : seats.val ≤ people.val) (g4 : bad.val ≤ people.val) :
    draw.back ends seats people bad ⦃ x => x.val ≤ 2 ^ 95 ∧ ∀ P B : Finset α, P.card = people.val → (P ∩ B).card = bad.val →
      Worth (cell ends.val) P B seats.val 0 ≤ x.val * P.card.choose seats.val ⦄ := by
  have hv : Row α (cell ends.val) people.val bad.val seats.val seats.val ends.val :=
    ⟨len, fun i h => ⟨one i h, enough_at_the_end (Nat.le_of_eq (cell_eq h))⟩⟩
  generalize cell ends.val = f at hv ⊢
  unfold draw.back draw.back_loop
  apply WP.spec_bind (Pₘ := fun (v : alloc.vec.Vec U128) => Row α f people.val bad.val seats.val 0 v.val)
  · apply loop.spec_decr_nat (measure := fun (p : alloc.vec.Vec U128 × Usize) => p.2.val)
      (inv := fun (p : alloc.vec.Vec U128 × Usize) => p.2.val ≤ seats.val ∧ Row α f people.val bad.val seats.val p.2.val p.1.val)
    · rintro ⟨c, j⟩ ⟨hj, hc⟩
      simp only at hj hc
      simp only [draw.back_loop.body]
      split
      · rename_i g
        have g : 0 < j.val := by scalar_tac
        step as ⟨d, hd⟩
        have hd : d.val + 1 = j.val := by scalar_tac
        step as ⟨h, hh⟩
        have hh : h.val = people.val - bad.val := by scalar_tac
        step as ⟨l, hl⟩
        have hl : l.val = people.val - d.val := by scalar_tac
        have hc : Row α f people.val bad.val seats.val (d.val + 1) (alloc.vec.Vec.deref c).val := by rw [deref_val, hd]; exact hc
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
    rw [Nat.sub_zero] at r
    exact r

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
  step with at_the_end_says n k g1 as ⟨v, lv, hv⟩
  have most : ∀ (i : Nat) (h : i < v.val.length), v.val[i].val ≤ 2 ^ 95 := by
    intro i h
    rw [hv i h]; split
    · exact Nat.le_refl _
    · exact Nat.zero_le _
  refine WP.spec_mono (back_says (α := α) v n awake bad lv most g2 g3 g4) fun x hx => ⟨hx.1, fun P B hP hB => ?_⟩
  have h := hx.2 P B hP hB
  rw [Finset.card_powersetCard, ← worth_reading]
  refine (worth_less P B n.val fun i hi => ?_).trans h
  have l : i < v.val.length := by omega
  refine Nat.le_of_eq ?_
  rw [cell_eq l, hv i l]

/-- So it is with fewer bad ones: "at most so many" is enough to know. -/
theorem covers_fewer {n k awake bad x : Nat} (h : Covers α n k awake bad x) (P B : Finset α) (hP : P.card = awake) (hB : (P ∩ B).card ≤ bad) (most : bad ≤ awake) :
    (Reading P B n k).card * 2 ^ 95 ≤ x * (Finset.powersetCard n P).card := by
  obtain ⟨C, c1, c2, c3⟩ := Finset.exists_subsuperset_card_eq (Finset.inter_subset_left : P ∩ B ⊆ P) hB (by omega)
  have h := h P C hP (by rw [Finset.inter_eq_right.2 c2]; exact c3)
  refine (Nat.mul_le_mul_right _ (Finset.card_le_card fun S hS => ?_)).trans h
  have hS := Finset.mem_filter.1 hS
  refine Finset.mem_filter.2 ⟨hS.1, hS.2.trans (Finset.card_le_card fun y hy => ?_)⟩
  have hy := Finset.mem_inter.1 hy
  have hp := (Finset.mem_powersetCard.1 hS.1).1 hy.1
  exact Finset.mem_inter.2 ⟨hy.1, c1 (Finset.mem_inter.2 ⟨hp, hy.2⟩)⟩
theorem fewer_bad {n k awake bad : Usize} {x : U128} (e : draw.risk n k awake bad = ok x) (P B : Finset α) (hP : P.card = awake.val)
    (hB : (P ∩ B).card ≤ bad.val) (most : bad.val ≤ awake.val) : (Reading P B n.val k.val).card * 2 ^ 95 ≤ x.val * (Finset.powersetCard n.val P).card :=
  covers_fewer (told e (risk_says (α := α) n k awake bad)).2 P B hP hB most

/-! ## Groups from several parts -/

/-- How many ways there are to take a set from each part, as large as its seats, with `need` or more of `B` in all of them together. A part is its people and its seats. -/
def Reads (B : Finset α) : List (Finset α × Nat) → Nat → Nat
  | [], need => if need = 0 then 1 else 0
  | p :: ps, need => ∑ S ∈ Finset.powersetCard p.2 p.1, Reads B ps (need - (S ∩ B).card)
/-- How many ways there are at all. -/
def Ways : List (Finset α × Nat) → Nat
  | [] => 1
  | p :: ps => p.1.card.choose p.2 * Ways ps
/-- How many of `B` there are in the parts. -/
def Bad (B : Finset α) : List (Finset α × Nat) → Nat
  | [] => 0
  | p :: ps => (p.1 ∩ B).card + Bad B ps
/-- How many heaps of `h` those are, where no two parts share one. -/
def Heaps (h : Nat) (B : Finset α) : List (Finset α × Nat) → Nat
  | [] => 0
  | p :: ps => ((p.1 ∩ B).card + (h - 1)) / h + Heaps h B ps
/-- How many people, and how many seats. -/
def shape (p : Finset α × Nat) : Nat × Nat := (p.1.card, p.2)

theorem fewer_needed (B : Finset α) (ps : List (Finset α × Nat)) : ∀ {a b : Nat}, a ≤ b → Reads B ps b ≤ Reads B ps a := by
  induction ps with
  | nil =>
    intro a b h
    show (if b = 0 then 1 else 0) ≤ (if a = 0 then 1 else 0)
    by_cases e : b = 0
    · have z : a = 0 := by omega
      rw [if_pos e, if_pos z]
    · rw [if_neg e]; exact Nat.zero_le _
  | cons p ps ih =>
    intro a b h
    exact Finset.sum_le_sum fun S _ => ih (Nat.sub_le_sub_right h _)
theorem reads_most (B : Finset α) (ps : List (Finset α × Nat)) : ∀ need, Reads B ps need ≤ Ways ps := by
  induction ps with
  | nil =>
    intro need
    show (if need = 0 then 1 else 0) ≤ 1
    split
    · exact Nat.le_refl _
    · exact Nat.zero_le _
  | cons p ps ih =>
    intro need
    have a : ∑ S ∈ Finset.powersetCard p.2 p.1, Ways ps = (Finset.powersetCard p.2 p.1).card * Ways ps := Finset.sum_const_nat fun _ _ => rfl
    rw [Finset.card_powersetCard] at a
    exact (Finset.sum_le_sum fun S _ => ih (need - (S ∩ B).card)).trans (Nat.le_of_eq a)
/-- With one part those are the groups that `risk` counts. -/
theorem one_part (P B : Finset α) (n k : Nat) : Reads B [(P, n)] k = (Reading P B n k).card := by
  have e : ∀ S ∈ Finset.powersetCard n P, (if k - (S ∩ B).card = 0 then 1 else 0) = if k ≤ (S ∩ B).card then 1 else 0 := by
    intro S _
    by_cases h : k ≤ (S ∩ B).card
    · have z : k - (S ∩ B).card = 0 := by omega
      rw [if_pos h, if_pos z]
    · have z : ¬ k - (S ∩ B).card = 0 := by omega
      rw [if_neg h, if_neg z]
  exact (Finset.sum_congr rfl e).trans (Finset.card_filter _ _).symm

theorem heaps_of_one (B : Finset α) (ps : List (Finset α × Nat)) : Heaps 1 B ps = Bad B ps := by
  induction ps with
  | nil => rfl
  | cons p ps ih =>
    show ((p.1 ∩ B).card + (1 - 1)) / 1 + Heaps 1 B ps = (p.1 ∩ B).card + Bad B ps
    rw [ih, Nat.sub_self, Nat.add_zero, Nat.div_one]
theorem heaps_most {h : Nat} (pos : 0 < h) (B : Finset α) (ps : List (Finset α × Nat)) : Heaps h B ps ≤ Bad B ps / h + ps.length := by
  induction ps with
  | nil => exact Nat.zero_le _
  | cons p ps ih =>
    show ((p.1 ∩ B).card + (h - 1)) / h + Heaps h B ps ≤ ((p.1 ∩ B).card + Bad B ps) / h + (ps.length + 1)
    have a : ((p.1 ∩ B).card + (h - 1)) / h ≤ (p.1 ∩ B).card / h + 1 := by
      rw [← Nat.add_div_right _ pos]; exact Nat.div_le_div_right (by omega)
    have b := Nat.div_add_div_le_add_div (x := (p.1 ∩ B).card) (y := Bad B ps) (z := h)
    generalize ((p.1 ∩ B).card + (h - 1)) / h = q1 at *
    generalize (p.1 ∩ B).card / h = q2 at *
    generalize Bad B ps / h = q3 at *
    generalize ((p.1 ∩ B).card + Bad B ps) / h = q4 at *
    omega

/-- `x` is enough for parts of these shapes, whoever is in them, and however no more than `heaps` heaps of bad ones are spread over them. -/
def Holds (α : Type) [DecidableEq α] (h : Nat) (L : List (Nat × Nat)) (need heaps x : Nat) : Prop := ∀ (ps : List (Finset α × Nat)) (B : Finset α),
  ps.map shape = L → Heaps h B ps ≤ heaps → Reads B ps need * 2 ^ 95 ≤ x * Ways ps
theorem none_holds {h need heaps x : Nat} (hx : x = if need = 0 then 2 ^ 95 else 0) : Holds α h [] need heaps x := by
  intro ps B e _
  have e := List.map_eq_nil_iff.1 e
  subst e hx
  show (if need = 0 then 1 else 0) * 2 ^ 95 ≤ (if need = 0 then 2 ^ 95 else 0) * 1
  by_cases n : need = 0 <;> simp [n]
theorem taken {ps : List (Finset α × Nat)} {a b : Nat} {L : List (Nat × Nat)} (e : ps.map shape = (a, b) :: L) :
    ∃ P qs, ps = (P, b) :: qs ∧ P.card = a ∧ qs.map shape = L := by
  cases ps with
  | nil => exact absurd e (by simp)
  | cons p qs =>
    obtain ⟨P, s⟩ := p
    have e : shape (P, s) :: qs.map shape = (a, b) :: L := e
    have e := List.cons.inj e
    have h1 : P.card = a := congrArg Prod.fst e.1
    have h2 : s = b := congrArg Prod.snd e.1
    subst h2
    exact ⟨P, qs, rfl, h1, e.2⟩

/-- One part more, with `g` heaps in it: `E` has what the others come to for each number of bad ones drawn here, and `y` is the mean of that or more. -/
theorem one_more {h need units g people seats y : Nat} {L : List (Nat × Nat)} {E : List U128} (pos : 0 < h) (len : E.length = seats + 1)
    (he : ∀ (i : Nat) (hi : i < E.length), Holds α h L (need - i) (units - g) E[i].val)
    (hy : ∀ P B : Finset α, P.card = people → (P ∩ B).card = min (g * h) people → Worth (cell E) P B seats 0 ≤ y * P.card.choose seats)
    (P : Finset α) (ps : List (Finset α × Nat)) (B : Finset α) (hP : P.card = people) (hps : ps.map shape = L) (hg : ((P ∩ B).card + (h - 1)) / h = g)
    (rest : Heaps h B ps ≤ units - g) : Reads B ((P, seats) :: ps) need * 2 ^ 95 ≤ y * Ways ((P, seats) :: ps) := by
  have some : (P ∩ B).card ≤ min (g * h) people := by
    have a := up_least (s := (P ∩ B).card) pos
    rw [hg] at a
    have b := Finset.card_le_card (Finset.inter_subset_left : P ∩ B ⊆ P)
    exact Nat.le_min.2 ⟨a, by omega⟩
  have fits : min (g * h) people ≤ P.card := by rw [hP]; exact Nat.min_le_right _ _
  -- As many bad ones as the heaps may have, whoever is bad among them
  obtain ⟨C, c1, c2, c3⟩ := Finset.exists_subsuperset_card_eq (Finset.inter_subset_left : P ∩ B ⊆ P) some fits
  have w := hy P C hP (by rw [Finset.inter_eq_right.2 c2]; exact c3)
  have each : ∀ S ∈ Finset.powersetCard seats P, Reads B ps (need - (S ∩ B).card) * 2 ^ 95 ≤ cell E (0 + (S ∩ C).card) * Ways ps := by
    intro S hS
    have hS := Finset.mem_powersetCard.1 hS
    have more : (S ∩ B).card ≤ (S ∩ C).card := Finset.card_le_card fun z hz => by
      have hz := Finset.mem_inter.1 hz
      exact Finset.mem_inter.2 ⟨hz.1, c1 (Finset.mem_inter.2 ⟨hS.1 hz.1, hz.2⟩)⟩
    have few : (S ∩ C).card < E.length := by
      have a := Finset.card_le_card (Finset.inter_subset_left : S ∩ C ⊆ S)
      have b := hS.2
      omega
    rw [Nat.zero_add, cell_eq few]
    exact (Nat.mul_le_mul_right _ (fewer_needed B ps (Nat.sub_le_sub_left more need))).trans (he _ few ps B hps rest)
  show (∑ S ∈ Finset.powersetCard seats P, Reads B ps (need - (S ∩ B).card)) * 2 ^ 95 ≤ y * (P.card.choose seats * Ways ps)
  rw [Finset.sum_mul]
  refine (Finset.sum_le_sum each).trans ?_
  rw [← Finset.sum_mul, ← Nat.mul_assoc]
  exact Nat.mul_le_mul_right _ w

/-! ## The tables of `risk_of` -/

theorem fits_in {x : Nat} (h : x ≤ 4000000000) : x ≤ Usize.max := by
  have a : U32.max = 2 ^ 32 - 1 := by simp [U32.max, U32.numBits]
  have b : U64.max = 2 ^ 64 - 1 := by simp [U64.max, U64.numBits]
  rcases Usize.bounds_eq with e | e <;> rw [e] <;> omega
theorem in_cell {u w t : Nat} (h : t < w) : (u * w + t) % w = t ∧ (u * w + t) / w = u := by
  rw [Nat.mul_comm u w]
  refine ⟨by rw [Nat.mul_add_mod, Nat.mod_eq_of_lt h], ?_⟩
  rw [Nat.mul_add_div (by omega), Nat.div_eq_of_lt h, Nat.add_zero]
theorem cell_inside {u U w t : Nat} (hu : u ≤ U) (h : t < w) : u * w + t < (U + 1) * w := by
  have a := Nat.mul_le_mul_right w (Nat.succ_le_succ hu)
  have b : (u + 1) * w = u * w + w := Nat.succ_mul u w
  have a : (u + 1) * w ≤ (U + 1) * w := a
  omega
/-- What holds of each number in a list does when one more is put at its end. -/
theorem pushed {p : Nat → U128 → Prop} {out v : List U128} {x : U128} (hv : v = out ++ [x]) (h : ∀ (c : Nat) (hc : c < out.length), p c out[c]) (hx : p out.length x) :
    ∀ (c : Nat) (hc : c < v.length), p c v[c] := by
  subst hv
  intro c hc
  rcases Nat.lt_or_ge c out.length with a | a
  · rw [List.getElem_append_left a]; exact h c a
  · have e : c = out.length := by rw [List.length_append, List.length_singleton] at hc; omega
    subst e
    have last : (out ++ [x])[out.length]'hc = x := by rw [List.getElem_append_right (Nat.le_refl _)]; simp
    rw [last]; exact hx

theorem less_says (a b : Usize) : draw.less a b ⦃ x => x.val = a.val - b.val ⦄ := by
  unfold draw.less
  split
  · rename_i g
    have g : b.val < a.val := by scalar_tac
    step as ⟨x, hx⟩
    scalar_tac
  · rename_i g
    have g : a.val ≤ b.val := by scalar_tac
    simp only [WP.spec_ok]
    have z : (0#usize : Usize).val = 0 := by simp
    first | omega | scalar_tac
theorem higher_says (a b : U128) : draw.higher a b ⦃ x => a.val ≤ x.val ∧ b.val ≤ x.val ∧ (x = a ∨ x = b) ⦄ := by
  unfold draw.higher
  split
  · rename_i g
    have g : a.val < b.val := by scalar_tac
    simp only [WP.spec_ok]; exact ⟨by omega, Nat.le_refl _, by simp⟩
  · rename_i g
    have g : b.val ≤ a.val := by scalar_tac
    simp only [WP.spec_ok]; exact ⟨Nat.le_refl _, g, by simp⟩
theorem in_heaps_says (heaps grain people : Usize) (pos : 0 < grain.val) : draw.in_heaps heaps grain people ⦃ x => x.val = min (heaps.val * grain.val) people.val ⦄ := by
  unfold draw.in_heaps
  have nz : grain.val ≠ 0 := by omega
  step as ⟨q, hq⟩
  split
  · rename_i g
    have g : people.val / grain.val < heaps.val := by rw [← hq]; scalar_tac
    have l := (Nat.div_lt_iff_lt_mul pos).1 g
    simp only [WP.spec_ok]; exact (Nat.min_eq_right (Nat.le_of_lt l)).symm
  · rename_i g
    have g : heaps.val ≤ people.val / grain.val := by rw [← hq]; scalar_tac
    have l := (Nat.le_div_iff_mul_le pos).1 g
    have most : people.val ≤ Usize.max := by scalar_tac
    have room : heaps.val * grain.val ≤ Usize.max := l.trans most
    step as ⟨x, hx⟩
    rw [hx]; exact (Nat.min_eq_left l).symm
theorem heaps_of_says (bad grain parts : Usize) (pos : 0 < grain.val) (room : bad.val / grain.val + parts.val ≤ 4000000000) :
    draw.heaps_of bad grain parts ⦃ x => x.val = if grain.val = 1 then bad.val else bad.val / grain.val + parts.val ⦄ := by
  unfold draw.heaps_of
  have nz : grain.val ≠ 0 := by omega
  have room := fits_in room
  split
  · rename_i g
    have g : grain.val = 1 := by scalar_tac
    simp only [WP.spec_ok]; rw [if_pos g]
  · rename_i g
    have g : ¬ grain.val = 1 := by scalar_tac
    step as ⟨q, hq⟩
    have room : q.val + parts.val ≤ Usize.max := by rw [hq]; exact room
    step as ⟨x, hx⟩
    rw [if_neg g, hx, hq]

/-- A table for parts of these shapes: a row for each number of heaps, and in it a cell for each number of bad ones that are needed. -/
def Cells (α : Type) [DecidableEq α] (h : Nat) (L : List (Nat × Nat)) (units width : Nat) (v : List U128) : Prop :=
  v.length = (units + 1) * width ∧ ∀ (c : Nat) (hc : c < v.length), v[c].val ≤ 2 ^ 95 ∧ Holds α h L (c % width) (c / width) v[c].val

theorem of_none_says (units width : Usize) (h : Nat) (pos : 0 < width.val) (small : (units.val + 1) * width.val ≤ 4000000000) :
    draw.of_none units width ⦃ v => Cells α h [] units.val width.val v.val ⦄ := by
  unfold draw.of_none
  have nz : width.val ≠ 0 := by omega
  have room := fits_in small
  have small1 : units.val + 1 ≤ Usize.max := fits_in ((Nat.le_mul_of_pos_right _ pos).trans small)
  step as ⟨u, hu⟩
  have room : u.val * width.val ≤ Usize.max := by rw [hu]; exact room
  step as ⟨cells, hcells⟩
  have hcells : cells.val = (units.val + 1) * width.val := by rw [hcells, hu]
  unfold draw.of_none_loop
  apply loop.spec_decr_nat (measure := fun (p : alloc.vec.Vec U128 × Usize) => cells.val - p.2.val)
    (inv := fun (p : alloc.vec.Vec U128 × Usize) => p.1.val.length = p.2.val ∧ p.2.val ≤ cells.val ∧
      ∀ (c : Nat) (hc : c < p.1.val.length), p.1.val[c].val ≤ 2 ^ 95 ∧ Holds α h [] (c % width.val) (c / width.val) p.1.val[c].val)
  · rintro ⟨out, i⟩ ⟨lo, hi, old⟩
    simp only at lo hi old
    simp only [draw.of_none_loop.body]
    split
    · rename_i g
      have g : i.val < cells.val := by scalar_tac
      have space : out.val.length < Usize.max := by scalar_tac
      step as ⟨t, ht⟩
      split
      · rename_i z
        have z : i.val % width.val = 0 := by rw [← ht]; scalar_tac
        step as ⟨v, hv⟩
        step as ⟨j, hj⟩
        have lv : v.val.length = i.val + 1 := by rw [hv, List.length_append, List.length_singleton, lo]
        refine ⟨by omega, by omega, ?_, by omega⟩
        refine pushed (p := fun c x => x.val ≤ 2 ^ 95 ∧ Holds α h [] (c % width.val) (c / width.val) x.val) hv old ?_
        show draw.ONE.val ≤ 2 ^ 95 ∧ Holds α h [] (out.val.length % width.val) (out.val.length / width.val) draw.ONE.val
        rw [lo]; exact ⟨Nat.le_of_eq one_val, none_holds (by rw [if_pos z]; exact one_val)⟩
      · rename_i z
        have z : ¬ i.val % width.val = 0 := by rw [← ht]; scalar_tac
        step as ⟨v, hv⟩
        step as ⟨j, hj⟩
        have lv : v.val.length = i.val + 1 := by rw [hv, List.length_append, List.length_singleton, lo]
        have zero : (0#u128 : U128).val = 0 := by simp
        refine ⟨by omega, by omega, ?_, by omega⟩
        refine pushed (p := fun c x => x.val ≤ 2 ^ 95 ∧ Holds α h [] (c % width.val) (c / width.val) x.val) hv old ?_
        show (0#u128 : U128).val ≤ 2 ^ 95 ∧ Holds α h [] (out.val.length % width.val) (out.val.length / width.val) (0#u128 : U128).val
        rw [lo]; exact ⟨by rw [zero]; exact Nat.zero_le _, none_holds (by rw [if_neg z]; exact zero)⟩
    · rename_i g
      have g : i.val = cells.val := by scalar_tac
      simp only [WP.spec_ok]; exact ⟨by rw [lo, g, hcells], old⟩
  · simp

theorem ends_says {before : Slice U128} {width units need seats : Usize} {h U : Nat} {L : List (Nat × Nat)} (cells : Cells α h L U width.val before.val)
    (hu : units.val ≤ U) (hn : need.val < width.val) (hs : seats.val ≤ 1024) : draw.ends before width units need seats ⦃ v => v.val.length = seats.val + 1 ∧
      ∀ (i : Nat) (hi : i < v.val.length), v.val[i].val ≤ 2 ^ 95 ∧ Holds α h L (need.val - i) units.val v.val[i].val ⦄ := by
  obtain ⟨len, cells⟩ := cells
  have inside : ∀ t, t ≤ need.val → units.val * width.val + t < before.val.length := fun t ht => by rw [len]; exact cell_inside hu (by omega)
  have whole : before.val.length ≤ Usize.max := before.property
  unfold draw.ends draw.ends_loop
  apply loop.spec_decr_nat (measure := fun (p : alloc.vec.Vec U128 × Usize) => seats.val + 1 - p.2.val)
    (inv := fun (p : alloc.vec.Vec U128 × Usize) => p.1.val.length = p.2.val ∧ p.2.val ≤ seats.val + 1 ∧
      ∀ (i : Nat) (hi : i < p.1.val.length), p.1.val[i].val ≤ 2 ^ 95 ∧ Holds α h L (need.val - i) units.val p.1.val[i].val)
  · rintro ⟨out, i⟩ ⟨lo, hi, old⟩
    simp only at lo hi old
    simp only [draw.ends_loop.body]
    split
    · rename_i g
      have g : i.val ≤ seats.val := by scalar_tac
      have space : out.val.length < Usize.max := by have := fits_in (show out.val.length + 1 ≤ 4000000000 by omega); omega
      have m0 : units.val * width.val ≤ Usize.max := by have := inside 0 (Nat.zero_le _); omega
      step as ⟨a, ha⟩
      step with less_says as ⟨t, ht⟩
      have at1 := inside t.val (by omega)
      have m1 : a.val + t.val ≤ Usize.max := by rw [ha]; omega
      step as ⟨c, hc⟩
      have hc : c.val = units.val * width.val + t.val := by rw [hc, ha]
      have l : c.val < before.val.length := by rw [hc]; exact at1
      step as ⟨x, hx⟩
      have hx : x = before.val[c.val] := hx.trans (at_eq _ _ rfl)
      step as ⟨v, hv⟩
      step as ⟨j, hj⟩
      have lv : v.val.length = i.val + 1 := by rw [hv, List.length_append, List.length_singleton, lo]
      have here := cells c.val l
      have place := in_cell (u := units.val) (w := width.val) (t := t.val) (by omega)
      rw [← hc] at place
      rw [place.1, place.2, ← hx, ht] at here
      refine ⟨by omega, by omega, ?_, by omega⟩
      refine pushed (p := fun i x => x.val ≤ 2 ^ 95 ∧ Holds α h L (need.val - i) units.val x.val) hv old ?_
      show x.val ≤ 2 ^ 95 ∧ Holds α h L (need.val - out.val.length) units.val x.val
      rw [lo]; exact here
    · rename_i g
      have g : i.val = seats.val + 1 := by scalar_tac
      simp only [WP.spec_ok]; exact ⟨by omega, old⟩
  · simp

theorem highest_says {before : Slice U128} {width units need grain : Usize} {part : draw.Part} {U : Nat} {L : List (Nat × Nat)} (pos : 0 < grain.val)
    (cells : Cells α grain.val L U width.val before.val) (hu : units.val ≤ U) (hn : need.val < width.val) (small : U ≤ 1000000)
    (hp : part.seats.val ≤ 1024 ∧ part.people.val ≤ 4000000000 ∧ part.seats.val ≤ part.people.val) : draw.highest before width part units need grain ⦃ x =>
      x.val ≤ 2 ^ 95 ∧ Holds α grain.val ((part.people.val, part.seats.val) :: L) need.val units.val x.val ⦄ := by
  obtain ⟨p1, p2, p3⟩ := hp
  unfold draw.highest draw.highest_loop
  apply loop.spec_decr_nat (measure := fun (p : U128 × Usize) => units.val + 1 - p.2.val)
    (inv := fun (p : U128 × Usize) => p.2.val ≤ units.val + 1 ∧ p.1.val ≤ 2 ^ 95 ∧ ∀ g, g < p.2.val →
      ∀ (P : Finset α) (ps : List (Finset α × Nat)) (B : Finset α), P.card = part.people.val → ps.map shape = L → ((P ∩ B).card + (grain.val - 1)) / grain.val = g →
        Heaps grain.val B ps ≤ units.val - g → Reads B ((P, part.seats.val) :: ps) need.val * 2 ^ 95 ≤ p.1.val * Ways ((P, part.seats.val) :: ps))
  · rintro ⟨most, heaps⟩ ⟨hi, hm, old⟩
    simp only at hi hm old
    simp only [draw.highest_loop.body]
    split
    · rename_i g
      have g : heaps.val ≤ units.val := by scalar_tac
      step as ⟨left, hleft⟩
      have hleft : left.val = units.val - heaps.val := by scalar_tac
      step with ends_says cells (show left.val ≤ U by omega) hn p1 as ⟨E, lenE, hE⟩
      step with in_heaps_says heaps grain part.people pos as ⟨b, hb⟩
      step with back_says (α := α) E part.seats part.people b lenE (fun i h => (hE i h).1) p2 p3 (by rw [hb]; exact Nat.min_le_right _ _) as ⟨y, y1, y2⟩
      step with higher_says as ⟨top, t1, t2, t3⟩
      have room : heaps.val + 1 ≤ Usize.max := fits_in (by omega)
      step as ⟨j, hj⟩
      refine ⟨by omega, ?_, ?_, by omega⟩
      · rcases t3 with e | e <;> rw [e] <;> assumption
      · intro q hq P ps B hP hps hh hr
        rcases Nat.lt_or_ge q heaps.val with c | c
        · exact (old q c P ps B hP hps hh hr).trans (Nat.mul_le_mul_right _ t1)
        · have e : q = heaps.val := by omega
          subst e
          refine (one_more pos lenE (fun i h => ?_) (fun P B h1 h2 => y2 P B h1 (by rw [hb]; exact h2)) P ps B hP hps hh hr).trans (Nat.mul_le_mul_right _ t2)
          have h := (hE i h).2
          rw [hleft] at h; exact h
    · rename_i g
      have g : heaps.val = units.val + 1 := by scalar_tac
      simp only [WP.spec_ok]
      refine ⟨hm, fun ps B e hh => ?_⟩
      obtain ⟨P, qs, e1, e2, e3⟩ := taken e
      subst e1
      have hh : ((P ∩ B).card + (grain.val - 1)) / grain.val + Heaps grain.val B qs ≤ units.val := hh
      have a := (Nat.le_add_right _ _).trans hh
      exact old _ (by rw [g]; exact Nat.lt_succ_of_le a) P qs B e2 e3 rfl (Nat.le_sub_of_add_le (by rw [Nat.add_comm]; exact hh))
  · refine ⟨by simp, by simp, fun q hq => ?_⟩
    have z : (0#usize : Usize).val = 0 := by simp
    have hq : q < (0#usize : Usize).val := hq
    rw [z] at hq
    exact absurd hq (Nat.not_lt_zero _)

theorem with_part_says {before : Slice U128} {width units grain : Usize} {part : draw.Part} {L : List (Nat × Nat)} (pos : 0 < grain.val) (wide : 0 < width.val)
    (cells : Cells α grain.val L units.val width.val before.val) (small : units.val ≤ 1000000)
    (hp : part.seats.val ≤ 1024 ∧ part.people.val ≤ 4000000000 ∧ part.seats.val ≤ part.people.val) : draw.with_part before width part units grain ⦃ v =>
      Cells α grain.val ((part.people.val, part.seats.val) :: L) units.val width.val v.val ⦄ := by
  have whole : before.val.length ≤ Usize.max := before.property
  have nz : width.val ≠ 0 := by omega
  unfold draw.with_part
  have small1 : units.val + 1 ≤ Usize.max := fits_in (by omega)
  step as ⟨u, hu⟩
  have room : u.val * width.val ≤ Usize.max := by rw [hu, ← cells.1]; exact whole
  step as ⟨all, hall⟩
  have hall : all.val = (units.val + 1) * width.val := by rw [hall, hu]
  unfold draw.with_part_loop
  apply loop.spec_decr_nat (measure := fun (p : alloc.vec.Vec U128 × Usize) => all.val - p.2.val)
    (inv := fun (p : alloc.vec.Vec U128 × Usize) => p.1.val.length = p.2.val ∧ p.2.val ≤ all.val ∧ ∀ (c : Nat) (hc : c < p.1.val.length),
      p.1.val[c].val ≤ 2 ^ 95 ∧ Holds α grain.val ((part.people.val, part.seats.val) :: L) (c % width.val) (c / width.val) p.1.val[c].val)
  · rintro ⟨out, i⟩ ⟨lo, hi, old⟩
    simp only at lo hi old
    simp only [draw.with_part_loop.body]
    split
    · rename_i g
      have g : i.val < all.val := by scalar_tac
      have space : out.val.length < Usize.max := by scalar_tac
      step as ⟨q, hq⟩
      step as ⟨t, ht⟩
      have l1 : q.val ≤ units.val := by
        rw [hq]; exact Nat.le_of_lt_succ ((Nat.div_lt_iff_lt_mul wide).2 (by rw [← hall]; exact g))
      have l2 : t.val < width.val := by rw [ht]; exact Nat.mod_lt _ wide
      step with highest_says pos cells l1 l2 small hp as ⟨x, hx, holds⟩
      step as ⟨v, hv⟩
      step as ⟨j, hj⟩
      have lv : v.val.length = i.val + 1 := by rw [hv, List.length_append, List.length_singleton, lo]
      refine ⟨by omega, by omega, ?_, by omega⟩
      refine pushed (p := fun c x => x.val ≤ 2 ^ 95 ∧ Holds α grain.val ((part.people.val, part.seats.val) :: L) (c % width.val) (c / width.val) x.val) hv old ?_
      show x.val ≤ 2 ^ 95 ∧ Holds α grain.val ((part.people.val, part.seats.val) :: L) (out.val.length % width.val) (out.val.length / width.val) x.val
      rw [lo, ← hq, ← ht]; exact ⟨hx, holds⟩
    · rename_i g
      have g : i.val = all.val := by scalar_tac
      simp only [WP.spec_ok]; exact ⟨by rw [lo, g, hall], old⟩
  · simp

/-- What can be reckoned with. -/
def Sound (p : draw.Part) : Prop := p.seats.val ≤ 1024 ∧ p.people.val ≤ 4000000000 ∧ p.seats.val ≤ p.people.val
theorem sound_says (parts : Slice draw.Part) : draw.sound parts ⦃ r => r = true → ∀ p ∈ parts.val, Sound p ⦄ := by
  have s := seats_val
  have m := people_val
  unfold draw.sound draw.sound_loop
  have len := parts.property
  apply loop.spec_decr_nat (measure := fun (i : Usize) => parts.val.length - i.val)
    (inv := fun (i : Usize) => i.val ≤ parts.val.length ∧ ∀ p ∈ parts.val.take i.val, Sound p)
  · rintro i ⟨hi, old⟩
    simp only [draw.sound_loop.body]
    split
    · rename_i g
      have g : i.val < parts.val.length := by scalar_tac
      step as ⟨p, hp⟩
      split
      · simp
      rename_i g1
      split
      · simp
      rename_i g2
      split
      · simp
      rename_i g3
      have g1 : p.seats.val ≤ 1024 := by scalar_tac
      have g2 : p.people.val ≤ 4000000000 := by scalar_tac
      have g3 : p.seats.val ≤ p.people.val := by scalar_tac
      step as ⟨j, hj⟩
      refine ⟨by omega, fun q hq => ?_, by omega⟩
      rw [hj, List.take_succ_eq_append_getElem g, List.mem_append, List.mem_singleton] at hq
      rcases hq with hq | hq
      · exact old q hq
      · rw [hq, ← hp]; exact ⟨g1, g2, g3⟩
    · rename_i g
      have g : i.val = parts.val.length := by scalar_tac
      rw [g, List.take_length] at old
      simp only [WP.spec_ok]; exact fun _ => old
  · simp

/-! ## What people are shown -/

/-- The parts, the last one first. -/
def shapes (l : List draw.Part) : List (Nat × Nat) := (l.map fun p => (p.people.val, p.seats.val)).reverse
theorem shapes_next {l : List draw.Part} {i : Nat} (g : i < l.length) : shapes (l.take (i + 1)) = (l[i].people.val, l[i].seats.val) :: shapes (l.take i) := by
  unfold shapes
  rw [List.take_succ_eq_append_getElem g, List.map_append, List.reverse_append]; rfl

/-- **The figure that is shown is never too low,** for parts as they were drawn: whoever is in them, whoever is bad, as long as there are no more than `bad` of them, and
so however those are spread. Of all ways to take a set for each part's seats, those with `k` or more bad ones are at most that share. It always ends, and is at most one.
The parts stand from the last to the first, which is only the order in which they are reckoned with. -/
theorem risk_of_says (parts : Slice draw.Part) (k bad : Usize) : draw.risk_of parts k bad ⦃ x => x.val ≤ 2 ^ 95 ∧ ∀ (ps : List (Finset α × Nat)) (B : Finset α),
    ps.map shape = shapes parts.val → Bad B ps ≤ bad.val → Reads B ps k.val * 2 ^ 95 ≤ x.val * Ways ps ⦄ := by
  have sure : draw.ONE.val ≤ 2 ^ 95 ∧ ∀ (ps : List (Finset α × Nat)) (B : Finset α), ps.map shape = shapes parts.val → Bad B ps ≤ bad.val →
      Reads B ps k.val * 2 ^ 95 ≤ draw.ONE.val * Ways ps := by
    rw [one_val]
    refine ⟨Nat.le_refl _, fun ps B _ _ => ?_⟩
    rw [Nat.mul_comm]; exact Nat.mul_le_mul_left _ (reads_most B ps k.val)
  have s := seats_val
  have gr : draw.GRAINS.val = 64 := by simp [draw.GRAINS]
  have gnz : draw.GRAINS.val ≠ 0 := by rw [gr]; decide
  simp only [draw.risk_of]
  split
  · simp only [WP.spec_ok]; exact sure
  rename_i g1
  split
  · simp only [WP.spec_ok]; exact sure
  rename_i g2
  split
  · simp only [WP.spec_ok]; exact sure
  rename_i g3
  have g1 : 0 < parts.val.length := by scalar_tac
  have g2 : parts.val.length ≤ 1024 := by scalar_tac
  have g3 : k.val ≤ 1024 := by scalar_tac
  step with sound_says as ⟨fine, hfine⟩
  split
  · rename_i y
    have fine := hfine y
    step as ⟨e, he⟩
    have he : e.val = parts.val.length - 1 := by scalar_tac
    have le : e.val < parts.val.length := by omega
    step as ⟨last, hlast⟩
    have hlast : last = parts.val[e.val] := hlast.trans (at_eq _ _ rfl)
    have sl : Sound last := fine last (by rw [hlast]; exact List.getElem_mem le)
    have whole : shapes parts.val = (last.people.val, last.seats.val) :: shapes (parts.val.take e.val) := by
      rw [hlast, ← shapes_next le, show e.val + 1 = parts.val.length by omega, List.take_length]
    split
    · rename_i one
      have one : parts.val.length = 1 := by scalar_tac
      have u : (1#usize : Usize).val = 1 := by simp
      step with in_heaps_says bad 1#usize last.people (by omega) as ⟨b, hb⟩
      have hb : b.val = min bad.val last.people.val := by simpa using hb
      refine WP.spec_mono (risk_says (α := α) last.seats k last.people b) fun x hx => ⟨hx.1, fun ps B sh few => ?_⟩
      rw [whole, show e.val = 0 by omega, List.take_zero] at sh
      obtain ⟨P, qs, e1, e2, e3⟩ := taken sh
      have e3 := List.map_eq_nil_iff.1 (show qs.map shape = [] from e3)
      subst e1 e3
      have few : (P ∩ B).card + 0 ≤ bad.val := few
      have in_p := Finset.card_le_card (Finset.inter_subset_left : P ∩ B ⊆ P)
      have h := covers_fewer hx.2 P B e2 (by rw [hb]; exact Nat.le_min.2 ⟨by omega, by omega⟩) (by rw [hb]; exact Nat.min_le_right _ _)
      rw [Finset.card_powersetCard] at h
      rw [one_part]
      show _ ≤ x.val * (P.card.choose last.seats.val * 1)
      rw [Nat.mul_one]; exact h
    · step as ⟨q, hq⟩
      have hq : q.val = bad.val / 64 := by rw [hq, gr]
      have b1 : bad.val ≤ Usize.max := by scalar_tac
      have room : q.val + 1 ≤ Usize.max := by
        have := fits_in (show 4000000000 ≤ 4000000000 from Nat.le_refl _)
        omega
      step as ⟨grain, hg⟩
      have hg : grain.val = bad.val / 64 + 1 := by rw [hg, hq]
      have pos : 0 < grain.val := by omega
      have room : k.val + 1 ≤ Usize.max := fits_in (by omega)
      step as ⟨width, hw⟩
      have few : bad.val / grain.val < 64 := (Nat.div_lt_iff_lt_mul pos).2 (by omega)
      have pl : (Slice.len parts).val = parts.val.length := by simp
      step with heaps_of_says bad grain (Slice.len parts) pos (by rw [pl]; omega) as ⟨units, hunits⟩
      try rw [pl] at hunits
      have small : units.val ≤ 1088 := by
        rw [hunits]; split <;> omega
      have wide : 0 < width.val := by omega
      have size : (units.val + 1) * width.val ≤ 4000000000 :=
        (Nat.mul_le_mul (show units.val + 1 ≤ 1089 by omega) (show width.val ≤ 1025 by omega)).trans (by norm_num)
      step with of_none_says (α := α) units width grain.val wide size as ⟨start, hstart⟩
      unfold draw.risk_of_loop
      apply WP.spec_bind (Pₘ := fun (v : alloc.vec.Vec U128) => Cells α grain.val (shapes (parts.val.take e.val)) units.val width.val v.val)
      · apply loop.spec_decr_nat (measure := fun (p : alloc.vec.Vec U128 × Usize) => e.val - p.2.val)
          (inv := fun (p : alloc.vec.Vec U128 × Usize) => p.2.val ≤ e.val ∧ Cells α grain.val (shapes (parts.val.take p.2.val)) units.val width.val p.1.val)
        · rintro ⟨table, i⟩ ⟨hi, ht⟩
          simp only at hi ht
          simp only [draw.risk_of_loop.body]
          step as ⟨e1, he1⟩
          have he1 : e1.val = e.val := by scalar_tac
          split
          · rename_i g
            have g : i.val < e.val := by scalar_tac
            have gi : i.val < parts.val.length := by omega
            step as ⟨p, hp⟩
            have hp : p = parts.val[i.val] := hp.trans (at_eq _ _ rfl)
            have sp : Sound p := fine p (by rw [hp]; exact List.getElem_mem gi)
            have ht : Cells α grain.val (shapes (parts.val.take i.val)) units.val width.val (alloc.vec.Vec.deref table).val := by rw [deref_val]; exact ht
            step with with_part_says pos wide ht (by omega) sp as ⟨w, hw1⟩
            step as ⟨j, hj⟩
            refine ⟨by omega, ?_, by omega⟩
            rw [hj, shapes_next gi, ← hp]; exact hw1
          · rename_i g
            have g : i.val = e.val := by scalar_tac
            rw [g] at ht
            simp only [WP.spec_ok]; exact ht
        · refine ⟨by simp, ?_⟩
          have z : (0#usize : Usize).val = 0 := by simp
          show Cells α grain.val (shapes (parts.val.take (0#usize : Usize).val)) units.val width.val start.val
          rw [z, List.take_zero]; exact hstart
      · intro table ht
        have ht : Cells α grain.val (shapes (parts.val.take e.val)) units.val width.val (alloc.vec.Vec.deref table).val := by rw [deref_val]; exact ht
        refine WP.spec_mono (highest_says pos ht (Nat.le_refl _) (show k.val < width.val by omega) (by omega) sl) fun x hx => ⟨hx.1, fun ps B sh most => ?_⟩
        refine hx.2 ps B (by rw [sh, whole]) ?_
        have n : ps.length = parts.val.length := by
          have := congrArg List.length sh
          unfold shapes at this
          simpa using this
        rw [hunits]
        by_cases o : grain.val = 1
        · rw [if_pos o, o, heaps_of_one]; exact most
        · rw [if_neg o, ← n]
          exact (heaps_most pos B ps).trans (Nat.add_le_add_right (Nat.div_le_div_right most) _)
  · simp only [WP.spec_ok]; exact sure

/-- The same about a figure that came out, by division: no spread of at most `bad` bad ones over the parts reads more often. -/
theorem shown_is_enough {parts : Slice draw.Part} {k bad : Usize} {x : U128} (e : draw.risk_of parts k bad = ok x) (ps : List (Finset α × Nat)) (B : Finset α)
    (drawn : ps.map shape = shapes parts.val) (few : Bad B ps ≤ bad.val) : Reads B ps k.val * 2 ^ 95 ≤ x.val * Ways ps :=
  (told e (risk_of_says (α := α) parts k bad)).2 ps B drawn few

/-! ## Before it is known who is drawn, and over several tries -/

/-- Where no group that may come is shown with more than `r`, the chance is at most `r` before one of them came. `Ω` is every way the seed may fall, `sees` what
everybody sees of it, which are the parts, and `read` the ways in which it ends badly. -/
theorem whatever_comes {ω σ : Type} [DecidableEq ω] [DecidableEq σ] (Ω read : Finset ω) (sees : ω → σ) (r : Nat) (sub : read ⊆ Ω)
    (each : ∀ s, (read.filter fun w => sees w = s).card * 2 ^ 95 ≤ r * (Ω.filter fun w => sees w = s).card) : read.card * 2 ^ 95 ≤ r * Ω.card := by
  have a : read.card = ∑ s ∈ Ω.image sees, (read.filter fun w => sees w = s).card :=
    Finset.card_eq_sum_card_fiberwise fun w hw => Finset.mem_coe.2 (Finset.mem_image_of_mem sees (sub (Finset.mem_coe.1 hw)))
  have b : Ω.card = ∑ s ∈ Ω.image sees, (Ω.filter fun w => sees w = s).card :=
    Finset.card_eq_sum_card_fiberwise fun w hw => Finset.mem_coe.2 (Finset.mem_image_of_mem sees (Finset.mem_coe.1 hw))
  rw [a, b, Finset.sum_mul, Finset.mul_sum]
  exact Finset.sum_le_sum fun s _ => each s

theorem adds_says (spent now : U128) : draw.adds spent now ⦃ r => r.val = min (2 ^ 95) (spent.val + now.val) ⦄ := by
  have o := one_val
  have big := top
  unfold draw.adds
  split
  · rename_i g
    have g : 2 ^ 95 ≤ spent.val := by rw [← o]; scalar_tac
    simp only [WP.spec_ok]; rw [o]; omega
  · rename_i g
    have g : spent.val < 2 ^ 95 := by rw [← o]; scalar_tac
    step as ⟨left, hl⟩
    have hl : left.val = 2 ^ 95 - spent.val := by rw [← o]; scalar_tac
    split
    · rename_i c
      have c : left.val ≤ now.val := by scalar_tac
      simp only [WP.spec_ok]; rw [o]; omega
    · rename_i c
      have c : now.val < left.val := by scalar_tac
      have room : spent.val + now.val ≤ U128.max := by rw [big]; omega
      step as ⟨r, hr⟩
      rw [hr]; omega
/-- **It adds up over the tries of a run.** `before` are the ways in which one of the tries so far ends badly, and `this` those in which the next one does. They need not
be independent. -/
theorem tries_add {ω : Type} [DecidableEq ω] {spent now r : U128} (e : draw.adds spent now = ok r) (Ω before this : Finset ω) (s1 : before ⊆ Ω) (s2 : this ⊆ Ω)
    (h1 : before.card * 2 ^ 95 ≤ spent.val * Ω.card) (h2 : this.card * 2 ^ 95 ≤ now.val * Ω.card) : (before ∪ this).card * 2 ^ 95 ≤ r.val * Ω.card := by
  have hr := told e (adds_says spent now)
  rcases Nat.le_total (2 ^ 95) (spent.val + now.val) with c | c
  · rw [hr, Nat.min_eq_left c, Nat.mul_comm]; exact Nat.mul_le_mul_left _ (Finset.card_le_card (Finset.union_subset s1 s2))
  · rw [hr, Nat.min_eq_right c, Nat.add_mul]
    refine (Nat.mul_le_mul_right _ (Finset.card_union_le before this)).trans ?_
    rw [Nat.add_mul]; exact Nat.add_le_add h1 h2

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
#print axioms one_part
#print axioms risk_of_says
#print axioms shown_is_enough
#print axioms whatever_comes
#print axioms adds_says
#print axioms tries_add
#print axioms part_says
end RiskProof
