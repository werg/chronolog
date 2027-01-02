import Aeneas
import GroupRules
import GroupRulesProof
/-!
How long a name without a person holds and who may prove one, about the Rust itself: `GroupRules` is made from `src/rules.rs`.

- **Everybody's name ends at the same moment** (`same_end`), at least a week after it was proved and no more than five (`season_end_says`). So the end tells nobody apart, and somebody who was taken off the log stands for five weeks at most.
- **Who is new waits a day at least and eight at most** (`member_by_says`), and all who prove theirs in the same week say the same (`same_start`).

That a proof shows no more than that is the circuit's (rust/zk-seat), and what an entry gives away beside it stands in docs/PRIVATE_COMPUTE_PHASE2-4.md §5.7.
-/
open Aeneas Aeneas.Std Result
namespace GroupNamesProof
open GroupRulesProof (told)

theorem day_is : group_rules.DAY.val = 86400000 := by simp [group_rules.DAY]
theorem week_is : group_rules.WEEK.val = 604800000 := by simp [group_rules.WEEK]
theorem season_is : group_rules.SEASON.val = 2419200000 := by simp [group_rules.SEASON]

theorem season_end_is (now : U64) (small : now.val < 2 ^ 62) :
    group_rules.season_end now ⦃ e => e.val = ((now.val + 604800000) / 2419200000 + 1) * 2419200000 ⦄ := by
  unfold group_rules.season_end
  have w := week_is
  have s := season_is
  step as ⟨a, ha⟩
  step as ⟨b, hb⟩
  have hb : b.val = (now.val + 604800000) / 2419200000 := by rw [hb, ha, w, s]
  step as ⟨c, hc⟩
  have hc : c.val = (now.val + 604800000) / 2419200000 + 1 := by rw [hc, hb]
  step as ⟨e, he⟩
  rw [he, hc, s]

theorem season_end_says {now e : U64} (small : now.val < 2 ^ 62) (r : group_rules.season_end now = ok e) :
    now.val + 604800000 < e.val ∧ e.val ≤ now.val + 5 * 604800000 ∧ e.val % 2419200000 = 0 := by
  have h := told r (season_end_is now small)
  omega

/-- **The end is the same for all who prove their name from a week before one season to a week before the next.** -/
theorem same_end {one two a b : U64} (small : one.val < 2 ^ 62) (small' : two.val < 2 ^ 62) (r : group_rules.season_end one = ok a) (r' : group_rules.season_end two = ok b)
    (season : (one.val + 604800000) / 2419200000 = (two.val + 604800000) / 2419200000) : a = b := by
  have h := told r (season_end_is one small)
  have h' := told r' (season_end_is two small')
  have e : a.val = b.val := by rw [h, h', season]
  scalar_tac

theorem member_by_is (now : U64) :
    group_rules.member_by now ⦃ c => c.val = if now.val < 86400000 then 0 else (now.val - 86400000) / 604800000 * 604800000 ⦄ := by
  unfold group_rules.member_by
  have d := day_is
  have w := week_is
  split
  · rename_i g
    have g : now.val < 86400000 := by rw [← d]; scalar_tac
    simp [g]
  · rename_i g
    have g : 86400000 ≤ now.val := by rw [← d]; scalar_tac
    step as ⟨a, ha⟩
    have ha : a.val = now.val - 86400000 := by omega
    step as ⟨b, hb⟩
    have hb : b.val = (now.val - 86400000) / 604800000 := by rw [hb, ha, w]
    have few : b.val * 604800000 ≤ now.val := by rw [hb]; omega
    step as ⟨c, hc⟩
    rw [hc, hb, w, if_neg (by omega)]

theorem member_by_says {now c : U64} (day : 86400000 ≤ now.val) (r : group_rules.member_by now = ok c) :
    c.val + 86400000 ≤ now.val ∧ now.val < c.val + 86400000 + 604800000 := by
  have h := told r (member_by_is now)
  rw [if_neg (by omega)] at h
  omega

/-- **So is the day by which they have to have been there,** a week long. -/
theorem same_start {one two a b : U64} (day : 86400000 ≤ one.val) (day' : 86400000 ≤ two.val) (r : group_rules.member_by one = ok a) (r' : group_rules.member_by two = ok b)
    (week : (one.val - 86400000) / 604800000 = (two.val - 86400000) / 604800000) : a = b := by
  have h := told r (member_by_is one)
  have h' := told r' (member_by_is two)
  rw [if_neg (by omega)] at h h'
  have e : a.val = b.val := by rw [h, h', week]
  scalar_tac

end GroupNamesProof
#print axioms GroupNamesProof.season_end_says
#print axioms GroupNamesProof.same_end
#print axioms GroupNamesProof.member_by_says
#print axioms GroupNamesProof.same_start
