import Aeneas
import Standing
/-!
What every program about standing tasks goes by, proved about the Rust itself: `Standing` is made from `src/lib.rs`. Each function always ends with an answer, for any
numbers. What is assumed for a leaf is only that nobody finds two texts with one SHA-256: the hash isn't here, and `leaf_or_collision` holds for any.
-/
open Aeneas Aeneas.Std Result
namespace StandingProof

theorem told {α : Type} {x : Result α} {a : α} {p : α → Prop} (e : x = ok a) (s : WP.spec x p) : p a := by
  rw [e] at s; simpa using s
theorem ends {α : Type} {x : Result α} {p : α → Prop} (h : WP.spec x p) : ∃ y, x = ok y ∧ p y := by
  cases x <;> simp_all [WP.spec_ok, WP.spec_vis, WP.spec_div]
theorem go {α β : Type} (a : α) (f : α → Result β) : (do let b ← ok a; f b) = f a := by simp

/-! ## When a slot is due -/

/-- As anybody would write it down. -/
def time (w : standing.Every) (n : Nat) : Nat := w.first_ms.val + n * w.every_ms.val

theorem due_says (w : standing.Every) (n : U64) :
    standing.due w n ⦃ r => match r with
      | some t => t.val = time w n.val ∧ t.val ≤ w.until_ms.val ∧ 0 < w.every_ms.val
      | none => w.every_ms.val = 0 ∨ w.until_ms.val < time w n.val ⦄ := by
  unfold standing.due
  split
  · rename_i h
    simp only [WP.spec_ok]
    exact Or.inl (by simp [h])
  rename_i h
  have nz : w.every_ms.val ≠ 0 := fun k => h (by scalar_tac)
  have pos : 0 < w.every_ms.val := Nat.pos_of_ne_zero nz
  split
  · rename_i h1
    have h1 : w.until_ms.val < w.first_ms.val := by scalar_tac
    simp only [WP.spec_ok]
    exact Or.inr (Nat.lt_of_lt_of_le h1 (Nat.le_add_right _ _))
  rename_i h1
  have h1 : w.first_ms.val ≤ w.until_ms.val := by scalar_tac
  step as ⟨d, hd⟩
  have hd : d.val = w.until_ms.val - w.first_ms.val := by scalar_tac
  step as ⟨q, hq⟩
  rw [hd] at hq
  split
  · rename_i h2
    have h2 : q.val < n.val := by scalar_tac
    rw [hq] at h2
    have := (Nat.div_lt_iff_lt_mul pos).1 h2
    simp only [WP.spec_ok]
    refine Or.inr ?_
    unfold time
    omega
  rename_i h2
  have h2 : n.val ≤ q.val := by scalar_tac
  rw [hq] at h2
  have le := (Nat.le_div_iff_mul_le pos).1 h2
  have top : w.until_ms.val ≤ U64.max := by scalar_tac
  have room : n.val * w.every_ms.val ≤ U64.max := by omega
  step as ⟨m, hm⟩
  have room2 : w.first_ms.val + m.val ≤ U64.max := by omega
  step as ⟨t, ht⟩
  have e : t.val = time w n.val := by unfold time; omega
  exact ⟨e, by omega, pos⟩

/-- **The slots rise:** a later slot is due later, by the whole time between them. -/
theorem due_rises {w : standing.Every} {n m t s : U64} (a : standing.due w n = ok (some t)) (b : standing.due w m = ok (some s)) (lt : n.val < m.val) :
    t.val + w.every_ms.val ≤ s.val ∧ t.val < s.val := by
  obtain ⟨ta, _, pos⟩ := told a (due_says w n)
  obtain ⟨sb, _, _⟩ := told b (due_says w m)
  have next : (n.val + 1) * w.every_ms.val ≤ m.val * w.every_ms.val := Nat.mul_le_mul_right _ lt
  rw [Nat.add_mul, Nat.one_mul] at next
  unfold time at ta sb
  omega
/-- **One time for one slot:** two slots are never due at the same time. -/
theorem due_once {w : standing.Every} {n m t s : U64} (a : standing.due w n = ok (some t)) (b : standing.due w m = ok (some s)) (same : t.val = s.val) : n = m := by
  apply UScalar.eq_of_val_eq
  rcases Nat.lt_trichotomy n.val m.val with h | h | h
  · have := (due_rises a b h).2; omega
  · exact h
  · have := (due_rises b a h).2; omega
/-- **None is left out:** if a slot comes, so do all before it. And none comes after the end. -/
theorem due_all_before {w : standing.Every} {n m s : U64} (b : standing.due w m = ok (some s)) (le : n.val ≤ m.val) :
    ∃ t, standing.due w n = ok (some t) ∧ t.val ≤ s.val ∧ s.val ≤ w.until_ms.val := by
  obtain ⟨sb, top, pos⟩ := told b (due_says w m)
  have less : n.val * w.every_ms.val ≤ m.val * w.every_ms.val := Nat.mul_le_mul_right _ le
  obtain ⟨r, e, p⟩ := ends (due_says w n)
  unfold time at sb p
  cases r with
  | none => simp only at p; omega
  | some t => simp only at p; exact ⟨t, e, by omega, top⟩

/-! ## Slots of a row that changes -/

theorem top64 : (core.num.U64.MAX).val = U64.max := by simp [core.num.U64.MAX, U64.rMax, U64.max, U64.numBits]
/-- How many slots the period of `at` has already. -/
def had (w : standing.OnChange) (s : standing.Slots) (at_ : Nat) : Nat := if s.last_ms.val / w.per_ms.val < at_ / w.per_ms.val then 0 else s.here.val

theorem changed_says (w : standing.OnChange) (s : standing.Slots) (t : U64) :
    standing.changed w s t ⦃ r => match r with
      | some v => v.next.val = s.next.val + 1 ∧ v.last_ms.val = t.val ∧ s.last_ms.val < t.val ∧ t.val ≤ w.until_ms.val ∧
          v.here.val = had w s t.val + 1 ∧ v.here.val ≤ w.at_most.val
      | none => w.per_ms.val = 0 ∨ w.until_ms.val < t.val ∨ t.val ≤ s.last_ms.val ∨ s.next.val = U64.max ∨ w.at_most.val ≤ had w s t.val ⦄ := by
  unfold standing.changed
  split
  · rename_i h
    simp only [WP.spec_ok]
    exact Or.inl (by simp [h])
  rename_i h
  have nz : w.per_ms.val ≠ 0 := fun k => h (by scalar_tac)
  split
  · rename_i h1
    simp only [WP.spec_ok]
    exact Or.inr (Or.inl (by scalar_tac))
  rename_i h1
  have h1 : t.val ≤ w.until_ms.val := by scalar_tac
  split
  · rename_i h2
    simp only [WP.spec_ok]
    exact Or.inr (Or.inr (Or.inl (by scalar_tac)))
  rename_i h2
  have h2 : s.last_ms.val < t.val := by scalar_tac
  split
  · rename_i h3
    simp only [WP.spec_ok]
    exact Or.inr (Or.inr (Or.inr (Or.inl (by rw [h3]; exact top64))))
  rename_i h3
  have h3 : s.next.val ≠ U64.max := fun k => h3 (UScalar.eq_of_val_eq (k.trans top64.symm))
  have h3' : s.next.val ≤ U64.max := by scalar_tac
  step as ⟨a, ha⟩
  step as ⟨b, hb⟩
  have here_says : (if a > b then ok 0#u64 else ok s.here) ⦃ (x : U64) => x.val = had w s t.val ⦄ := by
    unfold had
    split
    · rename_i g
      have g : s.last_ms.val / w.per_ms.val < t.val / w.per_ms.val := by rw [← ha, ← hb]; scalar_tac
      simp [g]
    · rename_i g
      have g : ¬ s.last_ms.val / w.per_ms.val < t.val / w.per_ms.val := by rw [← ha, ← hb]; scalar_tac
      simp [g]
  step with here_says as ⟨x, hx⟩
  split
  · rename_i h4
    have h4 : w.at_most.val ≤ x.val := by scalar_tac
    rw [hx] at h4
    simp only [WP.spec_ok]
    exact Or.inr (Or.inr (Or.inr (Or.inr h4)))
  rename_i h4
  have h4 : x.val < w.at_most.val := by scalar_tac
  have h5 : w.at_most.val ≤ U64.max := by scalar_tac
  have room : s.next.val + 1 ≤ U64.max := by omega
  have room2 : x.val + 1 ≤ U64.max := by omega
  step as ⟨y, hy⟩
  step as ⟨z, hz⟩
  and_intros <;> first | omega | rfl | scalar_tac

/-- All the slots of a task from its beginning, by their times. What makes none changes nothing. -/
inductive Made (w : standing.OnChange) : List Nat → standing.Slots → Prop
  | begun (s) : s.next.val = 0 → s.here.val = 0 → Made w [] s
  | slot {h s v} (t : U64) : Made w h s → standing.changed w s t = ok (some v) → Made w (h ++ [t.val]) v

/-- The next slot's number is how many there were: each number comes once, and none is left out. -/
theorem numbered {w h s} (m : Made w h s) : s.next.val = h.length := by
  induction m with
  | begun s z _ => simpa using z
  | slot t _ e ih =>
    have := (told e (changed_says _ _ _)).1
    simp only [List.length_append, List.length_cons, List.length_nil]
    omega
theorem by_last {w h s} (m : Made w h s) : ∀ x ∈ h, x ≤ s.last_ms.val := by
  induction m with
  | begun => simp
  | slot t _ e ih =>
    obtain ⟨_, last, later, _⟩ := told e (changed_says _ _ _)
    intro x hx
    rcases List.mem_append.1 hx with h1 | h1
    · have := ih x h1; omega
    · have := List.mem_singleton.1 h1; omega
/-- **The slots rise,** so one time is one slot's. -/
theorem changes_rise {w h s} (m : Made w h s) : h.Pairwise (· < ·) := by
  induction m with
  | begun => exact List.Pairwise.nil
  | slot t before e ih =>
    obtain ⟨_, _, later, _⟩ := told e (changed_says _ _ _)
    rw [List.pairwise_append]
    refine ⟨ih, List.pairwise_singleton _ _, fun x hx y hy => ?_⟩
    have := by_last before x hx
    have := List.mem_singleton.1 hy
    omega

/-- How many slots lie in period `p`. -/
def within (w : standing.OnChange) (p : Nat) (h : List Nat) : Nat := (h.filter (fun t => decide (t / w.per_ms.val = p))).length
theorem within_add (w p h t) : within w p (h ++ [t]) = within w p h + if t / w.per_ms.val = p then 1 else 0 := by
  unfold within
  rw [List.filter_append, List.length_append]
  by_cases c : t / w.per_ms.val = p <;> simp [c]
theorem within_later {w : standing.OnChange} {p h} (a : ∀ x ∈ h, x / w.per_ms.val < p) : within w p h = 0 := by
  have : h.filter (fun t => decide (t / w.per_ms.val = p)) = [] := by
    rw [List.filter_eq_nil_iff]
    intro x hx
    have := a x hx
    simp only [decide_eq_true_eq]
    omega
  unfold within
  rw [this]; rfl
theorem counted {w h s} (m : Made w h s) : within w (s.last_ms.val / w.per_ms.val) h = s.here.val ∧ ∀ p, within w p h ≤ w.at_most.val := by
  induction m with
  | begun s _ z => simp [within, z]
  | @slot h s v t before e ih =>
    obtain ⟨_, last, later, _, here, most⟩ := told e (changed_says _ _ _)
    have up : s.last_ms.val / w.per_ms.val ≤ t.val / w.per_ms.val := Nat.div_le_div_right (Nat.le_of_lt later)
    have key : within w (t.val / w.per_ms.val) h = had w s t.val := by
      unfold had
      split
      · rename_i c
        exact within_later fun x hx => Nat.lt_of_le_of_lt (Nat.div_le_div_right (by_last before x hx)) c
      · rename_i c
        rw [show t.val / w.per_ms.val = s.last_ms.val / w.per_ms.val by omega]
        exact ih.1
    refine ⟨?_, fun p => ?_⟩
    · rw [last, within_add, key, if_pos rfl, here]
    · rw [within_add]
      split
      · rename_i c
        rw [← c, key]
        omega
      · have := ih.2 p
        omega
/-- **Never more in a period than the task says,** however often the row changes. -/
theorem never_more_in_a_period {w h s} (m : Made w h s) (p : Nat) : within w p h ≤ w.at_most.val := (counted m).2 p

/-! ## Whose turn it is -/

/-- Seat `j` has the turn: its time has come, and that of the next one hasn't. The last seat keeps it. -/
@[reducible] def HasTurn (due grace seats now j : Nat) : Prop := j < seats ∧ due + j * grace ≤ now ∧ (j + 1 < seats → now < due + (j + 1) * grace)

/-- **One seat has the turn at any time.** Never two: -/
theorem one_has_the_turn {due grace seats now j k : Nat} (a : HasTurn due grace seats now j) (b : HasTurn due grace seats now k) : j = k := by
  have never : ∀ {j k : Nat}, HasTurn due grace seats now j → HasTurn due grace seats now k → ¬ j < k := by
    intro j k a b lt
    have one := a.2.2 (Nat.lt_of_le_of_lt lt b.1)
    have two : (j + 1) * grace ≤ k * grace := Nat.mul_le_mul_right _ lt
    have three := b.2.1
    omega
  rcases Nat.lt_trichotomy j k with h | h | h
  · exact absurd h (never a b)
  · exact h
  · exact absurd h (never b a)

theorem turn_says (due grace seats now : U64) :
    standing.turn due grace seats now ⦃ r => match r with
      | some j => HasTurn due.val grace.val seats.val now.val j.val
      | none => seats.val = 0 ∨ grace.val = 0 ∨ now.val < due.val ⦄ := by
  unfold standing.turn
  split
  · rename_i h
    simp only [WP.spec_ok]
    exact Or.inl (by simp [h])
  rename_i h
  have some_ : seats.val ≠ 0 := fun k => h (by scalar_tac)
  split
  · rename_i h1
    simp only [WP.spec_ok]
    exact Or.inr (Or.inl (by simp [h1]))
  rename_i h1
  have nz : grace.val ≠ 0 := fun k => h1 (by scalar_tac)
  have pos : 0 < grace.val := Nat.pos_of_ne_zero nz
  split
  · rename_i h2
    simp only [WP.spec_ok]
    exact Or.inr (Or.inr (by scalar_tac))
  rename_i h2
  have h2 : due.val ≤ now.val := by scalar_tac
  step as ⟨d, hd⟩
  have hd : d.val = now.val - due.val := by scalar_tac
  step as ⟨q, hq⟩
  rw [hd] at hq
  -- It lies between `q` and `q + 1` times the grace
  have low : q.val * grace.val ≤ now.val - due.val := by rw [hq]; exact Nat.div_mul_le_self _ _
  have high : now.val - due.val < (q.val + 1) * grace.val := by
    have a := Nat.div_add_mod (now.val - due.val) grace.val
    have b := Nat.mod_lt (now.val - due.val) pos
    rw [← hq, Nat.mul_comm] at a
    rw [Nat.add_mul, Nat.one_mul]
    omega
  split
  · rename_i g
    have g : q.val < seats.val := by scalar_tac
    simp only [WP.spec_ok]
    exact ⟨g, by omega, fun _ => by omega⟩
  · rename_i g
    have g : seats.val ≤ q.val := by scalar_tac
    step as ⟨l, hl⟩
    have hl : l.val = seats.val - 1 := by scalar_tac
    have less : l.val * grace.val ≤ q.val * grace.val := Nat.mul_le_mul_right _ (by omega)
    exact ⟨by omega, by omega, fun k => by omega⟩

/-- Never none: from when the slot is due, somebody has it. -/
theorem somebody_has_the_turn {due grace seats now : U64} (s : 0 < seats.val) (g : 0 < grace.val) (begun : due.val ≤ now.val) :
    ∃ j, standing.turn due grace seats now = ok (some j) ∧ HasTurn due.val grace.val seats.val now.val j.val := by
  obtain ⟨r, e, p⟩ := ends (turn_says due grace seats now)
  cases r with
  | none => simp only at p; omega
  | some j => exact ⟨j, e, p⟩
/-- The answer is that seat, for everybody who asks at the same time. -/
theorem turn_is {due grace seats now j : U64} (s : 0 < seats.val) (g : 0 < grace.val) (begun : due.val ≤ now.val) :
    standing.turn due grace seats now = ok (some j) ↔ HasTurn due.val grace.val seats.val now.val j.val := by
  constructor
  · intro e
    have h := told e (turn_says due grace seats now)
    exact h
  · intro h
    obtain ⟨k, e, p⟩ := somebody_has_the_turn s g begun
    rw [e, UScalar.eq_of_val_eq (one_has_the_turn p h)]
/-- It only goes on: who had the turn and lost it doesn't get it back. -/
theorem turn_goes_on {due grace seats now later j k : U64} (a : standing.turn due grace seats now = ok (some j))
    (b : standing.turn due grace seats later = ok (some k)) (le : now.val ≤ later.val) : j.val ≤ k.val := by
  have a := told a (turn_says due grace seats now)
  have b := told b (turn_says due grace seats later)
  have a : HasTurn due.val grace.val seats.val now.val j.val := a
  have b : HasTurn due.val grace.val seats.val later.val k.val := b
  rcases Nat.lt_or_ge k.val j.val with h | h
  · have one := b.2.2 (Nat.lt_of_le_of_lt h a.1)
    have two : (k.val + 1) * grace.val ≤ j.val * grace.val := Nat.mul_le_mul_right _ h
    have three := a.2.1
    omega
  · exact h

/-! ## Whether it may act -/

theorem may_act_says (due late now : U64) (acted : Bool) :
    standing.may_act due late now acted ⦃ r => r = true ↔ acted = false ∧ due.val ≤ now.val ∧ now.val < due.val + late.val ⦄ := by
  unfold standing.may_act
  split
  · rename_i h
    simp [h]
  rename_i h
  have h : acted = false := by simpa using h
  split
  · rename_i h1
    have h1 : ¬ due.val ≤ now.val := by scalar_tac
    simp only [WP.spec_ok]
    constructor
    · intro k
      exact absurd k (by decide)
    · rintro ⟨_, k, _⟩
      exact absurd k h1
  rename_i h1
  have h1 : due.val ≤ now.val := by scalar_tac
  step as ⟨d, hd⟩
  have hd : d.val = now.val - due.val := by scalar_tac
  try simp only [decide_eq_true_eq]
  constructor
  · intro k
    exact ⟨h, h1, by scalar_tac⟩
  · rintro ⟨_, _, k⟩
    scalar_tac

/-- The acts of one task, each a slot and the time of its entry. The program has a row for each slot that acted, and says so. -/
inductive Acts (w : standing.Every) (late : U64) : List (Nat × Nat) → Prop
  | none : Acts w late []
  | act {h} (n d now : U64) (acted : Bool) : Acts w late h → standing.due w n = ok (some d) → (acted = true ↔ n.val ∈ h.map (·.1)) →
      standing.may_act d late now acted = ok true → Acts w late (h ++ [(n.val, now.val)])
/-- **Once:** no slot acts twice, whoever asks for it and however often. -/
theorem acts_once {w late h} (a : Acts w late h) : (h.map (·.1)).Nodup := by
  induction a with
  | none => simp
  | act n d now acted _ _ row may ih =>
    have no := ((told may (may_act_says _ _ _ _)).1 rfl).1
    have new := mt row.2 (by simp [no])
    rw [List.map_append, List.nodup_append]
    refine ⟨ih, by simp, fun x hx y hy e => ?_⟩
    have : y = n.val := by simpa using hy
    exact new (by rw [← this, ← e]; exact hx)
/-- **In time:** each from when its slot is due, before it is too late, and none for a slot after the end. -/
theorem acts_in_time {w late h} (a : Acts w late h) :
    ∀ x ∈ h, time w x.1 ≤ x.2 ∧ x.2 < time w x.1 + late.val ∧ time w x.1 ≤ w.until_ms.val := by
  induction a with
  | none => simp
  | act n d now acted _ is _ may ih =>
    obtain ⟨_, from_, before⟩ := (told may (may_act_says _ _ _ _)).1 rfl
    obtain ⟨e, ending, _⟩ := told is (due_says _ _)
    intro x hx
    rcases List.mem_append.1 hx with h1 | h1
    · exact ih x h1
    · have := List.mem_singleton.1 h1
      subst this
      simp only
      omega

/-! ## What a leaf fixes -/

theorem usize_big : 4294967295 ≤ Usize.max := by
  first
  | scalar_tac
  | skip
    have := System.Platform.numBits_eq
    simp only [Usize.max, UScalarTy.numBits, Usize.numBits] at *
    rcases this with h | h <;> simp [h]

theorem add23_says (out : alloc.vec.Vec U8) (b : Array U8 23#usize) (fits : out.val.length + 23 ≤ 4294967295) :
    standing.add23 out b ⦃ r => r.val = out.val ++ b.val ∧ r.val.length = out.val.length + 23 ⦄ := by
  unfold standing.add23 standing.add23_loop
  have lb : b.val.length = 23 := by simp
  have big := usize_big
  apply loop.spec_decr_nat (measure := fun (s : alloc.vec.Vec U8 × Usize) => 23 - s.2.val)
    (inv := fun (s : alloc.vec.Vec U8 × Usize) => s.1.val = out.val ++ b.val.take s.2.val ∧ s.2.val ≤ 23)
  · rintro ⟨o, i⟩ ⟨ho, hi⟩
    simp only at ho hi
    simp only [standing.add23_loop.body]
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
      have two : j.val ≤ 23 := by omega
      have three : 23 - j.val < 23 - i.val := by omega
      first | exact ⟨one, two, three⟩ | exact ⟨⟨one, two⟩, three⟩
    · rename_i g
      have g : 23 ≤ i.val := by scalar_tac
      simp only [WP.spec_ok]
      have all : o.val = out.val ++ b.val := by rw [ho, List.take_of_length_le (by omega)]
      exact ⟨all, by omega⟩
  · simp
theorem add32_says (out : alloc.vec.Vec U8) (b : Array U8 32#usize) (fits : out.val.length + 32 ≤ 4294967295) :
    standing.add32 out b ⦃ r => r.val = out.val ++ b.val ∧ r.val.length = out.val.length + 32 ⦄ := by
  unfold standing.add32 standing.add32_loop
  have lb : b.val.length = 32 := by simp
  have big := usize_big
  apply loop.spec_decr_nat (measure := fun (s : alloc.vec.Vec U8 × Usize) => 32 - s.2.val)
    (inv := fun (s : alloc.vec.Vec U8 × Usize) => s.1.val = out.val ++ b.val.take s.2.val ∧ s.2.val ≤ 32)
  · rintro ⟨o, i⟩ ⟨ho, hi⟩
    simp only at ho hi
    simp only [standing.add32_loop.body]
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
    standing.add8 out b ⦃ r => r.val = out.val ++ b.val ∧ r.val.length = out.val.length + 8 ⦄ := by
  unfold standing.add8 standing.add8_loop
  have lb : b.val.length = 8 := by simp
  have big := usize_big
  apply loop.spec_decr_nat (measure := fun (s : alloc.vec.Vec U8 × Usize) => 8 - s.2.val)
    (inv := fun (s : alloc.vec.Vec U8 × Usize) => s.1.val = out.val ++ b.val.take s.2.val ∧ s.2.val ≤ 8)
  · rintro ⟨o, i⟩ ⟨ho, hi⟩
    simp only at ho hi
    simp only [standing.add8_loop.body]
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

/-- The text of a leaf: each part has its own place and length. -/
def text (l : standing.Leaf) : List U8 :=
  standing.LEAF_TAG.val ++ l.salt.val ++ l.task.val ++ bytes l.n ++ l.fresh.val ++ l.result.val ++ bytes l.units ++ l.output.val ++ l.act.val

theorem leaf_says (l : standing.Leaf) : standing.leaf_text l ⦃ r => r.val = text l ∧ r.val.length = 231 ⦄ := by
  have none_ : (alloc.vec.Vec.new U8).val = [] := by simp
  unfold standing.leaf_text
  have f0 : (alloc.vec.Vec.new U8).val.length + 23 ≤ 4294967295 := by rw [none_]; simp
  step with add23_says as ⟨o0, h0, n0⟩
  have h0 : o0.val = standing.LEAF_TAG.val := by simpa using h0
  have n0 : o0.val.length = 23 := by simpa using n0
  have f1 : o0.val.length + 32 ≤ 4294967295 := by omega
  step with add32_says as ⟨o1, h1, n1⟩
  have f2 : o1.val.length + 32 ≤ 4294967295 := by omega
  step with add32_says as ⟨o2, h2, n2⟩
  step with bytes_says as ⟨a, ha⟩
  have f3 : o2.val.length + 8 ≤ 4294967295 := by omega
  step with add8_says as ⟨o3, h3, n3⟩
  have f4 : o3.val.length + 32 ≤ 4294967295 := by omega
  step with add32_says as ⟨o4, h4, n4⟩
  have f5 : o4.val.length + 32 ≤ 4294967295 := by omega
  step with add32_says as ⟨o5, h5, n5⟩
  step with bytes_says as ⟨b, hb⟩
  have f6 : o5.val.length + 8 ≤ 4294967295 := by omega
  step with add8_says as ⟨o6, h6, n6⟩
  have f7 : o6.val.length + 32 ≤ 4294967295 := by omega
  step with add32_says as ⟨o7, h7, n7⟩
  have f8 : o7.val.length + 32 ≤ 4294967295 := by omega
  step with add32_says as ⟨o8, h8, n8⟩
  refine ⟨?_, by omega⟩
  unfold text
  rw [h8, h7, h6, hb, h5, h4, h3, ha, h2, h1, h0]

theorem text_one {a b : standing.Leaf} (h : text a = text b) : a = b := by
  unfold text at h
  obtain ⟨h, act⟩ := List.append_inj' h (by simp)
  obtain ⟨h, output⟩ := List.append_inj' h (by simp)
  obtain ⟨h, units⟩ := List.append_inj' h (by simp only [bytes_length])
  obtain ⟨h, result⟩ := List.append_inj' h (by simp)
  obtain ⟨h, fresh⟩ := List.append_inj' h (by simp)
  obtain ⟨h, n⟩ := List.append_inj' h (by simp only [bytes_length])
  obtain ⟨h, task⟩ := List.append_inj' h (by simp)
  obtain ⟨_, salt⟩ := List.append_inj' h (by simp)
  have salt : a.salt = b.salt := (Aeneas.Std.Array.eq_iff _ _).2 salt
  have task : a.task = b.task := (Aeneas.Std.Array.eq_iff _ _).2 task
  have n : a.n = b.n := bytes_one n
  have fresh : a.fresh = b.fresh := (Aeneas.Std.Array.eq_iff _ _).2 fresh
  have result : a.result = b.result := (Aeneas.Std.Array.eq_iff _ _).2 result
  have units : a.units = b.units := bytes_one units
  have output : a.output = b.output := (Aeneas.Std.Array.eq_iff _ _).2 output
  have act : a.act = b.act := (Aeneas.Std.Array.eq_iff _ _).2 act
  cases a; cases b
  simp only [standing.Leaf.mk.injEq]
  exact ⟨salt, task, n, fresh, result, units, output, act⟩

/-- **A leaf fixes what it stands for:** two with the same text are of the same task and slot, with the same result, units, output and act. -/
theorem leaf_fixes {a b : standing.Leaf} {v w : alloc.vec.Vec U8} (x : standing.leaf_text a = ok v) (y : standing.leaf_text b = ok w) (same : v.val = w.val) : a = b :=
  text_one (((told x (leaf_says a)).1.symm.trans same).trans (told y (leaf_says b)).1)
/-- The same for its hash, whichever hash that is: whoever shows one leaf as two things has found two texts with one hash. -/
theorem leaf_or_collision {D : Type} (hash : List U8 → D) {a b : standing.Leaf} {v w : alloc.vec.Vec U8} (x : standing.leaf_text a = ok v)
    (y : standing.leaf_text b = ok w) (same : hash v.val = hash w.val) : a = b ∨ (v.val ≠ w.val ∧ hash v.val = hash w.val) := by
  by_cases h : v.val = w.val
  · exact Or.inl (leaf_fixes x y h)
  · exact Or.inr ⟨h, same⟩

#print axioms due_says
#print axioms due_rises
#print axioms due_once
#print axioms due_all_before
#print axioms changed_says
#print axioms numbered
#print axioms changes_rise
#print axioms never_more_in_a_period
#print axioms one_has_the_turn
#print axioms turn_says
#print axioms somebody_has_the_turn
#print axioms turn_is
#print axioms turn_goes_on
#print axioms may_act_says
#print axioms acts_once
#print axioms acts_in_time
#print axioms leaf_says
#print axioms leaf_fixes
#print axioms leaf_or_collision
end StandingProof
