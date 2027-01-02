import Aeneas
import TaskRules
/-!
When a beat may be written and until when a question can be answered, proved about the Rust itself: `TaskRules` is made from `src/rules.rs`. Each function always ends with an answer, for any numbers. When a slot is due, whose turn it is and
that it acts once is proved in `rust/private/standing/proof`. That the program asks these functions and keeps the rows they go by is tested, here and against a second writing (packages/verify/src/tasks-program.property.test.ts).
-/
open Aeneas Aeneas.Std Result
namespace TaskRulesProof

theorem told {α : Type} {x : Result α} {a : α} {p : α → Prop} (e : x = ok a) (s : WP.spec x p) : p a := by
  rw [e] at s; simpa using s

/-- What JavaScript counts exactly. -/
def most : Nat := 9007199254740992
theorem top64 : 18446744073709551615 ≤ U64.max := by
  first
  | scalar_tac
  | simp [U64.max, U64.numBits]

/-! ## What each function says -/

theorem place_says (due grace seat beat : U64) :
    task_rules.place due grace seat beat ⦃ r => match r with
      | some p => p.val = (due.val + seat.val * grace.val) / beat.val ∧ 0 < beat.val
      | none => beat.val = 0 ∨ most < due.val ∨ most < grace.val ∨ 3 < seat.val ⦄ := by
  unfold task_rules.place
  split
  · rename_i h
    simp only [WP.spec_ok]
    exact Or.inl (by simp [h])
  rename_i h
  have nz : beat.val ≠ 0 := fun k => h (by scalar_tac)
  split
  · rename_i h1
    have h1 : 9007199254740992 < due.val := by scalar_tac
    simp only [WP.spec_ok]
    exact Or.inr (Or.inl h1)
  rename_i h1
  have h1 : due.val ≤ 9007199254740992 := by scalar_tac
  split
  · rename_i h2
    have h2 : 9007199254740992 < grace.val := by scalar_tac
    simp only [WP.spec_ok]
    exact Or.inr (Or.inr (Or.inl h2))
  rename_i h2
  have h2 : grace.val ≤ 9007199254740992 := by scalar_tac
  split
  · rename_i h3
    have h3 : 3 < seat.val := by scalar_tac
    simp only [WP.spec_ok]
    exact Or.inr (Or.inr (Or.inr h3))
  rename_i h3
  have h3 : seat.val ≤ 3 := by scalar_tac
  have top := top64
  have small : seat.val * grace.val ≤ 3 * 9007199254740992 := Nat.mul_le_mul h3 h2
  have room : seat.val * grace.val ≤ U64.max := by omega
  step as ⟨m, hm⟩
  have room2 : due.val + m.val ≤ U64.max := by omega
  step as ⟨t, ht⟩
  step as ⟨p, hp⟩
  exact ⟨by rw [hp, ht, hm], Nat.pos_of_ne_zero nz⟩

theorem in_beat_says (period beat now : U64) :
    task_rules.in_beat period beat now ⦃ r => r = true ↔ 0 < beat.val ∧ now.val / beat.val = period.val + 1 ⦄ := by
  unfold task_rules.in_beat
  split
  · rename_i h
    have h : beat.val = 0 := by simp [h]
    simp [h]
  rename_i h
  have nz : beat.val ≠ 0 := fun k => h (by scalar_tac)
  have pos : 0 < beat.val := Nat.pos_of_ne_zero nz
  step as ⟨d, hd⟩
  split
  · rename_i h1
    have h1 : d.val = 0 := by simp [h1]
    rw [hd] at h1
    simp only [WP.spec_ok]
    constructor
    · intro k
      exact absurd k (by decide)
    · rintro ⟨_, k⟩
      omega
  rename_i h1
  have h1 : d.val ≠ 0 := fun k => h1 (by scalar_tac)
  step as ⟨e, he⟩
  have he : e.val = d.val - 1 := by scalar_tac
  try simp only [decide_eq_true_eq]
  constructor
  · intro k
    have k : e.val = period.val := by simpa using congrArg UScalar.val (by simpa using k : e = period)
    exact ⟨pos, by omega⟩
  · rintro ⟨_, k⟩
    have k : e = period := UScalar.eq_of_val_eq (by omega)
    simp [k]

theorem ask_until_says (first last beat answer now : U64) :
    task_rules.ask_until first last beat answer now ⦃ r => match r with
      | some t => t.val = now.val + answer.val ∧ 0 < beat.val ∧ first.val ≤ last.val ∧ last.val + 2 ≤ now.val / beat.val ∧
          t.val / beat.val ≤ first.val + 256
      | none => beat.val = 0 ∨ most < now.val ∨ most < answer.val ∨ last.val < first.val ∨ now.val / beat.val < last.val + 2 ∨
          first.val + 256 < (now.val + answer.val) / beat.val ⦄ := by
  unfold task_rules.ask_until
  split
  · rename_i h
    simp only [WP.spec_ok]
    exact Or.inl (by simp [h])
  rename_i h
  have nz : beat.val ≠ 0 := fun k => h (by scalar_tac)
  have pos : 0 < beat.val := Nat.pos_of_ne_zero nz
  split
  · rename_i h1
    have h1 : 9007199254740992 < now.val := by scalar_tac
    simp only [WP.spec_ok]
    exact Or.inr (Or.inl h1)
  rename_i h1
  have h1 : now.val ≤ 9007199254740992 := by scalar_tac
  split
  · rename_i h2
    have h2 : 9007199254740992 < answer.val := by scalar_tac
    simp only [WP.spec_ok]
    exact Or.inr (Or.inr (Or.inl h2))
  rename_i h2
  have h2 : answer.val ≤ 9007199254740992 := by scalar_tac
  split
  · rename_i h3
    have h3 : last.val < first.val := by scalar_tac
    simp only [WP.spec_ok]
    exact Or.inr (Or.inr (Or.inr (Or.inl h3)))
  rename_i h3
  have h3 : first.val ≤ last.val := by scalar_tac
  step as ⟨d, hd⟩
  split
  · rename_i h4
    have h4 : d.val < 2 := by scalar_tac
    rw [hd] at h4
    simp only [WP.spec_ok]
    exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (by omega)))))
  rename_i h4
  have h4 : 2 ≤ d.val := by scalar_tac
  step as ⟨e, he⟩
  have he : e.val = d.val - 2 := by scalar_tac
  split
  · rename_i h5
    have h5 : e.val < last.val := by scalar_tac
    have h5 : d.val < last.val + 2 := by omega
    rw [hd] at h5
    simp only [WP.spec_ok]
    exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inl h5))))
  rename_i h5
  have h5 : last.val ≤ e.val := by scalar_tac
  have h5 : last.val + 2 ≤ d.val := by omega
  have top := top64
  have room : now.val + answer.val ≤ U64.max := by omega
  step as ⟨t, ht⟩
  step as ⟨u, hu⟩
  have up : d.val ≤ u.val := by
    rw [hd, hu]
    exact Nat.div_le_div_right (by omega)
  have fits : first.val ≤ u.val := by omega
  step as ⟨v, hv⟩
  have hv : v.val = u.val - first.val := by scalar_tac
  split
  · rename_i h6
    have h6 : 256 < v.val := by scalar_tac
    have h6 : first.val + 256 < u.val := by omega
    rw [hu, ht] at h6
    simp only [WP.spec_ok]
    exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr h6))))
  rename_i h6
  have h6 : v.val ≤ 256 := by scalar_tac
  have h6 : u.val ≤ first.val + 256 := by omega
  rw [hu] at h6
  rw [hd] at h5
  simp only [WP.spec_ok]
  exact ⟨ht, pos, h3, h5, h6⟩

/-! ## What follows for the program -/

/-- **One beat at a time:** whoever writes now can write for one period only. -/
theorem one_beat {p q beat now : U64} (a : task_rules.in_beat p beat now = ok true) (b : task_rules.in_beat q beat now = ok true) : p = q := by
  have a := ((told a (in_beat_says p beat now)).1 rfl).2
  have b := ((told b (in_beat_says q beat now)).1 rfl).2
  exact UScalar.eq_of_val_eq (by omega)

/-- **A beat comes after all that belongs in it:** each turn whose leaf stands there had begun. -/
theorem beat_after_turns {due grace seat beat p now : U64} (a : task_rules.place due grace seat beat = ok (some p))
    (b : task_rules.in_beat p beat now = ok true) : due.val + seat.val * grace.val < now.val := by
  obtain ⟨hp, pos⟩ := told a (place_says due grace seat beat)
  have hb := ((told b (in_beat_says p beat now)).1 rfl).2
  have one : due.val + seat.val * grace.val < (p.val + 1) * beat.val := (Nat.div_lt_iff_lt_mul pos).1 (by omega)
  have two : (p.val + 1) * beat.val ≤ now.val := by
    rw [← hb]
    exact Nat.div_mul_le_self _ _
  omega

/-- **Nobody is asked for what they may still write:** once a question stands, none of the beats it goes by can come any more. So that one is missing stays true. -/
theorem no_beat_after_a_question {first last beat answer now t p later : U64} (a : task_rules.ask_until first last beat answer now = ok (some t))
    (le : p.val ≤ last.val) (after : now.val ≤ later.val) : task_rules.in_beat p beat later ≠ ok true := by
  intro b
  obtain ⟨_, _, _, gone, _⟩ := told a (ask_until_says first last beat answer now)
  have hb := ((told b (in_beat_says p beat later)).1 rfl).2
  have up : now.val / beat.val ≤ later.val / beat.val := Nat.div_le_div_right after
  omega

/-- **Nobody is asked for what is no longer kept:** a beat that takes the same place as one the question goes by (they are kept by their period mod 256), and is written before the time to answer is over, is an older one. So the
    answer finds the beat it needs, if it was ever written. -/
theorem kept_until_the_answer {first last beat answer now t p q when_ : U64} (a : task_rules.ask_until first last beat answer now = ok (some t))
    (from_ : first.val ≤ p.val) (b : task_rules.in_beat q beat when_ = ok true) (before : when_.val ≤ t.val) (same : q.val % 256 = p.val % 256) :
    q.val ≤ p.val := by
  obtain ⟨_, _, _, _, kept⟩ := told a (ask_until_says first last beat answer now)
  have hb := ((told b (in_beat_says q beat when_)).1 rfl).2
  have up : when_.val / beat.val ≤ t.val / beat.val := Nat.div_le_div_right before
  omega

end TaskRulesProof
#print axioms TaskRulesProof.place_says
#print axioms TaskRulesProof.in_beat_says
#print axioms TaskRulesProof.ask_until_says
#print axioms TaskRulesProof.one_beat
#print axioms TaskRulesProof.beat_after_turns
#print axioms TaskRulesProof.no_beat_after_a_question
#print axioms TaskRulesProof.kept_until_the_answer
