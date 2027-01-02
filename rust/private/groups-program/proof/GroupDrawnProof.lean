import Aeneas
import GroupRules
import GroupRulesProof
/-!
What a drawn group goes by, proved about the Rust itself: `GroupRules` is made from `src/rules.rs`.

- **No seed that was known:** whatever is dated `at` is drawn by a seed that opens more than `margin` later, if the log's members keep to their times (`seed_opens_later`). `Opened` is only said of the seed of the next hour with numbers of its
  own (`opened_says`).
- **An honest seat is behind all that a group settles,** as long as fewer than `k` lie (`honest_behind`).
- **No more than a quarter is replaced** (`few_replaced`).

That nobody can guess a seed with an honest number in it is SHA-256's. That entries are final within the margin is the log's, and the program can't see it. What follows for who can read over many epochs is in specs/tla/GroupKept.tla.
-/
open Aeneas Aeneas.Std Result
namespace GroupDrawnProof
open group_rules (Hash Ballot Draw News)
open GroupRulesProof (told same_says)

/-! ## Seeds -/

theorem hour_is : group_rules.HOUR.val = 3600000 := by simp [group_rules.HOUR]
theorem lead_is : group_rules.LEAD.val = 360000 := by simp [group_rules.LEAD]

/-- The numbers of the seed from `f` on are shown from `f - HOUR - LEAD` on. That is later than `at + margin`, and it is the first such period. -/
theorem seed_after_says (at_ margin : U64) (small : at_.val + margin.val < 2 ^ 62) :
    group_rules.seed_after at_ margin ⦃ f => at_.val + margin.val + 360000 + 3600000 < f.val ∧ f.val ≤ at_.val + margin.val + 360000 + 2 * 3600000 ∧ f.val % 3600000 = 0 ⦄ := by
  unfold group_rules.seed_after
  have h := hour_is
  have l := lead_is
  step as ⟨a, ha⟩
  step as ⟨b, hb⟩
  step as ⟨c, hc⟩
  have hc : c.val = (at_.val + margin.val + 360000) / 3600000 := by rw [hc, hb, ha, h, l]
  step as ⟨d, hd⟩
  have hd : d.val = (at_.val + margin.val + 360000) / 3600000 + 2 := by rw [hd, hc]
  step as ⟨f, hf⟩
  have hf : f.val = ((at_.val + margin.val + 360000) / 3600000 + 2) * 3600000 := by rw [hf, hd, h]
  refine ⟨by omega, by omega, by omega⟩

/-- **Whoever asks, and who is there, was settled before anybody knew the seed:** any seed that may be used opens after `at` and the whole margin. -/
theorem seed_opens_later {at_ margin first used : U64} (small : at_.val + margin.val < 2 ^ 62) (e : group_rules.seed_after at_ margin = ok first) (later : first.val ≤ used.val) :
    at_.val + margin.val < used.val - 3600000 - 360000 := by
  have s := told e (seed_after_says at_ margin small)
  omega

def Says (last : Option Draw) (now : Draw) : News → Prop
  | .Opened => ∃ l, last = some l ∧ now.from.val = l.from.val + 3600000 ∧ l.made.val < now.made.val
  | .Later => ∀ l, last = some l → l.from.val < now.from.val
  | .Old => ∃ l, last = some l ∧ now.from.val ≤ l.from.val
theorem news_says (last : Option Draw) (now : Draw) : group_rules.news last now ⦃ r => Says last now r ⦄ := by
  have h := hour_is
  unfold group_rules.news
  cases last with
  | none => simp [Says]
  | some l =>
    simp only
    split
    · rename_i g
      have g : now.from.val ≤ l.from.val := by scalar_tac
      simp only [WP.spec_ok]
      exact ⟨l, rfl, g⟩
    · rename_i g
      have g : l.from.val < now.from.val := by scalar_tac
      have later : Says (some l) now .Later := by
        intro m e
        cases e
        exact g
      step as ⟨d, hd⟩
      split
      · simp only [WP.spec_ok]; exact later
      · rename_i e
        have e : d.val = 3600000 := by
          have e : d.val = group_rules.HOUR.val := by simpa using e
          rw [e]; first | exact h | (rw [h]) | (simp [group_rules.HOUR])
        split
        · rename_i m
          simp only [WP.spec_ok]
          exact ⟨l, rfl, by omega, by scalar_tac⟩
        · simp only [WP.spec_ok]; exact later
/-- **A seed counts only if it has numbers of its own hour,** so nobody had it an hour before. -/
theorem opened_says {last : Option Draw} {now : Draw} (e : group_rules.news last now = ok .Opened) :
    ∃ l, last = some l ∧ now.from.val = l.from.val + 3600000 ∧ l.made.val < now.made.val := told (p := Says last now) e (news_says last now)

/-! ## What seats agree on -/

/-- This seat says `h`. -/
def Voice (h : Hash) (b : Ballot) : Prop := b.there = true ∧ b.what = h
noncomputable instance (h : Hash) : DecidablePred (Voice h) := Classical.decPred _
noncomputable def count (l : List Ballot) (h : Hash) : Nat := l.countP fun b => decide (Voice h b)
theorem count_push (l : List Ballot) (b : Ballot) (h : Hash) : count (l ++ [b]) h = count l h + if Voice h b then 1 else 0 := by
  unfold count; rw [List.countP_append, List.countP_singleton]; simp
theorem count_few (l : List Ballot) (h : Hash) : count l h ≤ l.length := List.countP_le_length

theorem says_says (b : Ballot) (h : Hash) : group_rules.says b h ⦃ r => r = true ↔ Voice h b ⦄ := by
  unfold group_rules.says Voice
  split
  · rename_i t
    step with same_says as ⟨r, hr⟩
    first
    | exact ⟨fun x => ⟨t, hr.1 x⟩, fun x => hr.2 x.2⟩
    | simpa [t] using hr
  · rename_i t
    simp only [WP.spec_ok, Bool.false_eq_true, false_iff]
    exact fun x => t x.1

theorem voices_says (all : Slice Ballot) (h : Hash) : group_rules.voices all h ⦃ r => r.val = count all.val h ⦄ := by
  unfold group_rules.voices group_rules.voices_loop
  have len := all.property
  apply loop.spec_decr_nat (measure := fun (p : Usize × Usize) => all.val.length - p.2.val)
    (inv := fun (p : Usize × Usize) => p.2.val ≤ all.val.length ∧ p.1.val = count (all.val.take p.2.val) h)
  · rintro ⟨n, i⟩ ⟨hi, hn⟩
    simp only at hi hn
    simp only [group_rules.voices_loop.body]
    have few : n.val ≤ i.val := by
      rw [hn]; refine Nat.le_trans (count_few _ _) ?_; rw [List.length_take]; omega
    split
    · rename_i g
      have g : i.val < all.val.length := by scalar_tac
      step as ⟨o, ho⟩
      step with says_says as ⟨b, hb⟩
      have next : count (all.val.take (i.val + 1)) h = count (all.val.take i.val) h + if Voice h o then 1 else 0 := by
        rw [List.take_succ_eq_append_getElem g, count_push, ho]
      split
      · rename_i t
        step as ⟨m, hm⟩
        step as ⟨j, hj⟩
        refine ⟨by omega, ?_, by omega⟩
        rw [hj, next, if_pos (hb.1 t), hm, hn]
      · rename_i t
        step as ⟨j, hj⟩
        refine ⟨by omega, ?_, by omega⟩
        rw [hj, next, if_neg (fun v => t (hb.2 v)), hn]; rfl
    · rename_i g
      have g : i.val = all.val.length := by scalar_tac
      rw [g, List.take_length] at hn
      simp only [WP.spec_ok]; exact hn
  · simp [count]

theorem agreed_says (all : Slice Ballot) (h : Hash) (k : Usize) : group_rules.agreed all h k ⦃ r => r = true ↔ k.val ≤ count all.val h ⦄ := by
  unfold group_rules.agreed
  step with voices_says as ⟨n, hn⟩
  first
  | (rw [← hn]; simp only [decide_eq_true_eq]; constructor <;> intro x <;> scalar_tac)
  | (simp only [WP.spec_ok, decide_eq_true_eq]; rw [← hn]; constructor <;> intro x <;> scalar_tac)

/-- If all who say it lie, they are no more than the liars. -/
theorem few_liars (h : Hash) (lies : Nat → Prop) [DecidablePred lies] : ∀ (l : List Ballot) (from_ : Nat),
    (∀ i (g : i < l.length), Voice h l[i] → lies (from_ + i)) → count l h ≤ ((List.range' from_ l.length).countP fun i => decide (lies i)) := by
  intro l
  induction l with
  | nil => intro _ _; simp [count]
  | cons b t ih =>
    intro from_ all
    have rest := ih (from_ + 1) (fun i g v => by
      have x := all (i + 1) (by simpa using g) (by simpa using v)
      have e : from_ + (i + 1) = from_ + 1 + i := by omega
      rwa [e] at x)
    unfold count at rest ⊢
    rw [List.length_cons, List.range'_succ, List.countP_cons, List.countP_cons]
    by_cases v : Voice h b
    · have x : lies from_ := by simpa using all 0 (by simp) (by simpa using v)
      simp only [v, x, decide_true, if_true]; omega
    · simp only [v, decide_false, Bool.false_eq_true, if_false]; omega

/-- **An honest seat stands behind whatever is settled,** if fewer than `k` of the group lie, whoever they are and whatever they say. -/
theorem honest_behind {all : Slice Ballot} {h : Hash} {k : Usize} (e : group_rules.agreed all h k = ok true) (lies : Nat → Prop) [DecidablePred lies]
    (few : ((List.range' 0 all.val.length).countP fun i => decide (lies i)) < k.val) : ∃ i, ∃ g : i < all.val.length, ¬ lies i ∧ Voice h all.val[i] := by
  have enough : k.val ≤ count all.val h := (told (p := fun r => r = true ↔ k.val ≤ count all.val h) e (agreed_says all h k)).1 rfl
  by_contra none
  have all_lie : ∀ i (g : i < all.val.length), Voice h all.val[i] → lies (0 + i) := by
    intro i g v
    by_contra n
    exact none ⟨i, g, by simpa using n, v⟩
  have most := few_liars h lies all.val 0 all_lie
  omega

/-! ## Replacing -/

theorem may_replace_says (before more n : U32) : group_rules.may_replace before more n ⦃ r => r = true ↔ before.val + more.val ≤ n.val / 4 ⦄ := by
  unfold group_rules.may_replace
  step as ⟨most, hm⟩
  have hm : most.val = n.val / 4 := by first | exact hm | simpa using hm
  split
  · rename_i g
    have g : n.val / 4 < more.val := by rw [← hm]; scalar_tac
    simp only [WP.spec_ok, Bool.false_eq_true, false_iff]; omega
  · rename_i g
    have g : more.val ≤ n.val / 4 := by rw [← hm]; scalar_tac
    step as ⟨left, hl⟩
    first
    | (simp only [decide_eq_true_eq]; constructor <;> intro x <;> scalar_tac)
    | (simp only [WP.spec_ok, decide_eq_true_eq]; constructor <;> intro x <;> scalar_tac)
/-- **No more than a quarter of a group is ever replaced.** -/
theorem few_replaced {before more n : U32} (e : group_rules.may_replace before more n = ok true) : before.val + more.val ≤ n.val / 4 :=
  (told (p := fun r => r = true ↔ before.val + more.val ≤ n.val / 4) e (may_replace_says before more n)).1 rfl

end GroupDrawnProof
#print axioms GroupDrawnProof.seed_after_says
#print axioms GroupDrawnProof.seed_opens_later
#print axioms GroupDrawnProof.opened_says
#print axioms GroupDrawnProof.voices_says
#print axioms GroupDrawnProof.agreed_says
#print axioms GroupDrawnProof.honest_behind
#print axioms GroupDrawnProof.few_replaced
