import Aeneas
import Grants
/-!
Laws of `rust/core/grants`, about the Lean that Charon and Aeneas make of its Rust, so about what runs. The names follow `src/tests.rs`,
which asks the same of a few numbers; here it is of all of them.

What the laws don't reach: which rows are handed to these functions. `rust/core/rights` picks the links of a line and the rules of a place.
-/
open Aeneas Std Result WP grants
namespace GrantsProof

-- Rules

theorem is_above_is (a b : U32) : is_above a b = ok (decide (a.val < b.val)) := by
  unfold is_above; simp [UScalar.lt_equiv]

theorem is_within_own_is (a : Asked) : is_within_own a = ok (decide (a.own.val ≤ a.place.val)) := by
  unfold is_within_own; simp [UScalar.le_equiv]

theorem is_asked_is (a : Asked) :
    is_asked a = ok (decide (a.own.val ≤ a.place.val) || decide (a.given.val < a.own.val) || a.sealed) := by
  unfold is_asked comes_from_above
  rw [is_within_own_is, is_above_is]
  by_cases h : a.own.val ≤ a.place.val <;> by_cases k : a.given.val < a.own.val <;> simp [h, k]

/-- What a place that governs itself decides asks nothing of those above it. -/
theorem what_a_place_decides_asks_nothing_above (a : Asked) (above : a.place.val < a.own.val)
    (within : a.own.val ≤ a.given.val) (ways : a.sealed = false) : is_asked a = ok false := by
  rw [is_asked_is]
  have h : ¬ a.own.val ≤ a.place.val := by omega
  have k : ¬ a.given.val < a.own.val := by omega
  simp [h, k, ways]

theorem a_seal_is_always_asked (a : Asked) (sealed : a.sealed = true) : is_asked a = ok true := by
  rw [is_asked_is]; simp [sealed]

theorem from_above_all_are_asked (a : Asked) (above : a.given.val < a.own.val) : is_asked a = ok true := by
  rw [is_asked_is]; simp [above]

theorem at_and_below_its_own_place_a_rule_is_asked (a : Asked) (within : a.own.val ≤ a.place.val) : is_asked a = ok true := by
  rw [is_asked_is]; simp [within]

/-- Nobody stands above their own place, and who governs nothing doesn't either. -/
theorem above_is_met_from_strictly_above_with_govern (place given : U32) (governs met named : Bool) :
    meets .Above place given governs met named = ok (governs && decide (given.val < place.val)) := by
  unfold meets; cases governs <;> simp [is_above_is]

theorem here_is_met_from_here_down (place given : U32) (governs met named : Bool) :
    meets .Here place given governs met named = ok (decide (place.val ≤ given.val)) := by
  unfold meets; simp [is_above_is]

theorem agree_and_named_are_met_by_who_says_so (place given : U32) (governs met named : Bool) :
    meets .Agree place given governs met named = ok met ∧ meets .Named place given governs met named = ok named := by
  unfold meets; simp

theorem who_governs_above_leaves_above_out (place given : U32) (above sealed : Bool) :
    may_write place given above sealed = ok (above || sealed || decide (place.val = 0) || decide (given.val < place.val)) := by
  unfold may_write
  cases above <;> cases sealed <;> simp [is_above_is]
  split
  · rename_i h; subst h; simp
  · rename_i h
    have : ¬ place.val = 0 := fun k => h (UScalar.eq_of_val_eq (by simpa using k))
    simp [this]

theorem a_rule_holds_fast_if_sealed_or_fixed (sealed fixed : Bool) : holds_fast sealed fixed = ok (sealed || fixed) := by
  unfold holds_fast; cases sealed <;> simp

/-- What holds fast is ended by somebody strictly above it, so at `/` by nobody. -/
theorem who_holds_fast_is_ended_from_above_alone (place given : U32) (fast : Bool) :
    may_end place given fast = ok (!fast || decide (given.val < place.val)) := by
  unfold may_end; cases fast <;> simp [is_above_is]

theorem nobody_ends_what_holds_fast_at_the_root (given : U32) : may_end 0#u32 given true = ok false := by
  rw [who_holds_fast_is_ended_from_above_alone]; simp

theorem a_voice_by_a_word_is_given_in_the_same_place (own given : U32) : has_voice own given = ok (decide (own.val ≤ given.val)) := by
  unfold has_voice; simp [is_above_is]

theorem only_who_governs_all_may_not_become_too_few (place : U32) (about_govern : Bool) :
    must_keep_enough place about_govern = ok (decide (place.val = 0) && about_govern) := by
  unfold must_keep_enough
  split
  · rename_i h; subst h; simp
  · rename_i h
    have : ¬ place.val = 0 := fun k => h (UScalar.eq_of_val_eq (by simpa using k))
    simp [this]

-- How many are enough

theorem a_number_needs_that_many (need among : U64) : fewest need 0#u64 among = ok need := by
  unfold fewest; simp

/-- The share `need / of` of `among`: the fewest are more than it, and one less is not. -/
theorem fewest_is_enough_and_one_less_is_not (need of among : U64) (share : need.val < of.val) (some_ : 0 < among.val) :
    fewest need of among
      ⦃ n => n.val ≤ among.val ∧ need.val * among.val < n.val * of.val ∧ (n.val - 1) * of.val ≤ need.val * among.val ⦄ := by
  have hof : 0 < of.val := by omega
  have hn : need.val ≤ U64.max := by scalar_tac
  have ha : among.val ≤ U64.max := by scalar_tac
  have product : need.val * among.val ≤ U64.max * U64.max := Nat.mul_le_mul hn ha
  have fits : need.val * among.val < of.val * among.val := Nat.mul_lt_mul_of_pos_right share some_
  have below : need.val * among.val / of.val < among.val := (Nat.div_lt_iff_lt_mul hof).2 (by rw [Nat.mul_comm among.val]; exact fits)
  have cast : ∀ x : U64, (UScalar.cast .U128 x).val = x.val := by
    intro x; simp
  unfold fewest
  rw [if_neg (by intro k; rw [k] at hof; simp at hof)]
  simp only [lift, bind_tc_ok]
  have room : U64.max * U64.max < U128.max := by simp [U64.max, U128.max, U64.numBits, U128.numBits]
  have times : (UScalar.cast .U128 need).val * (UScalar.cast .U128 among).val ≤ U128.max := by rw [cast, cast]; omega
  have divides : (UScalar.cast .U128 of).val ≠ 0 := by rw [cast]; omega
  step with U128.mul_spec as ⟨i2, h2⟩
  step with U128.div_spec as ⟨i4, h4⟩
  have e4 : i4.val = need.val * among.val / of.val := by rw [h4, h2, cast, cast, cast]
  have one : i4.val + (1#u128).val ≤ U128.max := by
    have : i4.val < among.val := e4 ▸ below
    have : U64.max < U128.max := by simp [U64.max, U128.max, U64.numBits, U128.numBits]
    simp; omega
  step with U128.add_spec as ⟨least, h5⟩
  have e5 : least.val = need.val * among.val / of.val + 1 := by rw [h5, e4]
  have le : least.val ≤ among.val := by omega
  have top : (UScalar.cast .U128 core.num.U64.MAX).val = U64.max := by
    rw [cast]; simp [core.num.U64.MAX, U64.max, U64.rMax, U64.numBits]
  have not_over : ¬ least > UScalar.cast .U128 core.num.U64.MAX := by
    intro k; have k' : (UScalar.cast .U128 core.num.U64.MAX).val < least.val := k; rw [top] at k'; omega
  rw [if_neg not_over]
  have back : (UScalar.cast .U64 least).val = least.val := by
    simp; have := among.hBounds; simp at this; omega
  simp only [spec_ok, back, e5]
  refine ⟨by omega, ?_, ?_⟩
  · have := Nat.lt_div_mul_add (a := need.val * among.val) hof
    rw [Nat.add_mul, Nat.one_mul]; exact this
  · rw [Nat.add_sub_cancel]; exact Nat.div_mul_le_self _ _

-- Lines

theorem max_loans : MAX_LOANS.val = 8 := by unfold MAX_LOANS; rfl

theorem sooner_is (a b : I64) : sooner a b ⦃ m => m.val = min a.val b.val ⦄ := by
  unfold sooner; split <;> rename_i h <;> simp only [spec_ok]
  · have : a.val < b.val := by scalar_tac
    omega
  · have : b.val ≤ a.val := by scalar_tac
    omega

theorem fewer_is (a b : U8) : fewer a b ⦃ m => m.val = min a.val b.val ⦄ := by
  unfold fewer; split <;> rename_i h <;> simp only [spec_ok]
  · have : a.val < b.val := by scalar_tac
    omega
  · have : b.val ≤ a.val := by scalar_tac
    omega

theorem given_is (place : U32) (link : Link) : given place link
    ⦃ l => l.first = place ∧ l.until = link.until ∧ l.left.val = min link.lends.val 8 ∧ l.loans.val = 0
      ∧ l.governs = link.governs ∧ l.tied = link.tied ⦄ := by
  unfold given
  step with fewer_is as ⟨i, hi⟩
  simp [hi, max_loans]

/-- One more loan: none where none may follow, else the least of the line and the link. -/
theorem lent_is (l : Line) (k : Link) : lent l k
    ⦃ o => (o = none ↔ l.left.val = 0 ∨ 8 ≤ l.loans.val) ∧
      ∀ m, o = some m → m.first = l.first ∧ m.until.val = min l.until.val k.until.val
        ∧ m.left.val = min (l.left.val - 1) k.lends.val ∧ m.loans.val = l.loans.val + 1
        ∧ m.governs = (l.governs && k.governs) ∧ m.tied = (l.tied || k.tied) ⦄ := by
  unfold lent
  split
  · rename_i h
    have : l.left.val = 0 := by rw [h]; rfl
    simp [this]
  · rename_i h
    have left : l.left.val ≠ 0 := fun z => h (UScalar.eq_of_val_eq (by simpa using z))
    split
    · rename_i full
      have : 8 ≤ l.loans.val := by have := max_loans; scalar_tac
      simp [this]
    · rename_i room
      have loans : l.loans.val < 8 := by have := max_loans; scalar_tac
      step with sooner_is as ⟨i, hi⟩
      step as ⟨i1, h1⟩
      step with fewer_is as ⟨i2, h2⟩
      step as ⟨i3, h3⟩
      have e1 : i1.val = l.left.val - 1 := by scalar_tac
      have e3 : i3.val = l.loans.val + 1 := by scalar_tac
      have open_ : ¬ (l.left.val = 0 ∨ 8 ≤ l.loans.val) := by omega
      cases hg : l.governs <;> cases ht : l.tied <;> simp [hi, h2, e1, e3, open_]

/-- A loan is never more than the line it is lent on, or than its own link. -/
theorem lent_is_never_more (l m : Line) (k : Link) (h : lent l k = ok (some m)) :
    m.first = l.first ∧ m.until.val ≤ l.until.val ∧ m.until.val ≤ k.until.val ∧ m.left.val < l.left.val
      ∧ m.left.val ≤ k.lends.val ∧ m.loans.val = l.loans.val + 1 ∧ (m.governs = true → l.governs = true ∧ k.governs = true)
      ∧ (l.tied = true → m.tied = true) := by
  have s := lent_is l k
  rw [h] at s
  simp only [spec_ok] at s
  obtain ⟨none_, facts⟩ := s
  have room : ¬ (l.left.val = 0 ∨ 8 ≤ l.loans.val) := fun c => by simpa using none_.2 c
  obtain ⟨a, b, c, d, e, f⟩ := facts m rfl
  refine ⟨a, by omega, by omega, by omega, by omega, d, ?_, ?_⟩
  · intro g; rw [e] at g; simpa using g
  · intro t; rw [f, t]; simp

/-- The line `n` that `links` make out of `l`. -/
inductive Goes : Line → List Link → Line → Prop
  | nil (l : Line) : Goes l [] l
  | cons {l m n : Line} {k : Link} {ks : List Link} : lent l k = ok (some m) → Goes m ks n → Goes l (k :: ks) n

theorem goes_adds_its_links {l n : Line} {ks : List Link} (g : Goes l ks n) (h : l.loans.val ≤ 8) :
    n.loans.val = l.loans.val + ks.length ∧ n.loans.val ≤ 8 := by
  induction g with
  | nil => simpa using h
  | @cons l m n k ks step _ ih =>
    have s := lent_is l k
    rw [step] at s
    simp only [spec_ok] at s
    have room : ¬ (l.left.val = 0 ∨ 8 ≤ l.loans.val) := fun c => by simpa using s.1.2 c
    have more := (lent_is_never_more l m k step).2.2.2.2.2.1
    have := ih (by omega)
    simp only [List.length_cons]
    omega

theorem a_line_has_eight_loans_at_most (place : U32) (first : Link) (links : List Link) (l n : Line)
    (h : given place first = ok l) (g : Goes l links n) : links.length ≤ 8 := by
  have s := given_is place first
  rw [h] at s
  simp only [spec_ok] at s
  have zero := s.2.2.2.1
  have := goes_adds_its_links g (by omega)
  omega

theorem a_gift_comes_from_gifts (l : Line) (h : may_give l = ok true) : l.loans.val = 0 ∧ 0 < l.left.val ∧ l.tied = false := by
  unfold may_give at h
  split at h
  · rename_i z
    split at h
    · rename_i p
      exact ⟨by rw [z]; rfl, by scalar_tac, by simpa using h⟩
    · simp at h
  · simp at h

theorem a_tied_line_gives_and_decides_nothing (l : Line) (tied : l.tied = true) :
    may_give l = ok false ∧ may_decide l = ok false ∧ may_make_device l = ok false := by
  refine ⟨?_, ?_, ?_⟩
  · unfold may_give; split <;> (try split) <;> simp [tied]
  · simp [may_decide, tied]
  · simp [may_make_device, tied]

theorem never_is_never_lent (l : Line) (named agent : Bool) (h : carries .Never l named agent = ok true) :
    l.loans.val = 0 ∧ named = true ∧ agent = false := by
  unfold carries at h
  simp only at h
  split at h
  · rename_i z
    split at h
    · rename_i n
      exact ⟨by rw [z]; rfl, n, by simpa using h⟩
    · simp at h
  · simp at h

theorem once_is_lent_once (l : Line) (named agent : Bool) : carries .Once l named agent = ok (decide (l.loans.val ≤ 1)) := by
  unfold carries; simp [UScalar.le_equiv]

theorem any_word_is_carried (l : Line) (named agent : Bool) : carries .Any l named agent = ok true := by
  simp [carries]

/-- What `at_least` says: from the same place, and in nothing less. -/
def AtLeast (a b : Line) : Prop :=
  a.first = b.first ∧ b.until.val ≤ a.until.val ∧ b.left.val ≤ a.left.val ∧ a.loans.val ≤ b.loans.val
    ∧ (b.governs = true → a.governs = true) ∧ (a.tied = true → b.tied = true)

theorem at_least_says (a b : Line) : at_least a b ⦃ r => r = true ↔ AtLeast a b ⦄ := by
  unfold at_least AtLeast
  split
  · rename_i hf
    split
    · rename_i hu
      have u : b.until.val ≤ a.until.val := by scalar_tac
      split
      · rename_i hl
        have l : b.left.val ≤ a.left.val := by scalar_tac
        split
        · rename_i hn
          have n : a.loans.val ≤ b.loans.val := by scalar_tac
          cases ag : a.governs <;> cases bg : b.governs <;> cases at_ : a.tied <;> cases bt : b.tied <;> simp [hf, u, l, n]
        · rename_i hn
          have n : ¬ a.loans.val ≤ b.loans.val := by scalar_tac
          simp only [spec_ok, Bool.false_eq_true, false_iff]; intro c; exact n c.2.2.2.1
      · rename_i hl
        have l : ¬ b.left.val ≤ a.left.val := by scalar_tac
        simp only [spec_ok, Bool.false_eq_true, false_iff]; intro c; exact l c.2.2.1
    · rename_i hu
      have u : ¬ b.until.val ≤ a.until.val := by scalar_tac
      simp only [spec_ok, Bool.false_eq_true, false_iff]; intro c; exact u c.2.1
  · rename_i hf
    simp only [spec_ok, Bool.false_eq_true, false_iff]; intro c; exact hf c.1

/-- What a law says of a call, it says of what came of it. -/
theorem got {α} {x : Result α} {P : α → Prop} (h : x ⦃ P ⦄) : ∃ y, x = ok y ∧ P y := by
  cases x <;> simp_all

/-- A loan goes on whatever is at least as good as a line it goes on, and what comes out is at least as good again. -/
theorem lent_keeps_at_least {a b n : Line} {k : Link} (h : AtLeast a b) (step_ : lent b k = ok (some n)) :
    ∃ m, lent a k = ok (some m) ∧ AtLeast m n := by
  obtain ⟨hf, hu, hl, hn, hg, ht⟩ := h
  have sb := lent_is b k
  rw [step_] at sb
  simp only [spec_ok] at sb
  have roomb : ¬ (b.left.val = 0 ∨ 8 ≤ b.loans.val) := fun c => by simpa using sb.1.2 c
  obtain ⟨o, ho, sa⟩ := got (lent_is a k)
  cases o with
  | none =>
    have := sa.1.1 rfl
    omega
  | some m =>
    refine ⟨m, ho, ?_⟩
    obtain ⟨a1, a2, a3, a4, a5, a6⟩ := sa.2 m rfl
    obtain ⟨b1, b2, b3, b4, b5, b6⟩ := sb.2 n rfl
    refine ⟨by rw [a1, b1, hf], by omega, by omega, by omega, ?_, ?_⟩
    · intro c
      rw [b5, Bool.and_eq_true] at c
      rw [a5, Bool.and_eq_true]
      exact ⟨hg c.1, c.2⟩
    · intro c
      rw [a6, Bool.or_eq_true] at c
      rw [b6, Bool.or_eq_true]
      exact c.imp ht id

theorem goes_keeps_at_least {b n : Line} {ks : List Link} (g : Goes b ks n) :
    ∀ a, AtLeast a b → ∃ m, Goes a ks m ∧ AtLeast m n := by
  induction g with
  | nil => exact fun a h => ⟨a, .nil a, h⟩
  | cons step_ _ ih =>
    intro a h
    obtain ⟨m, hm, al⟩ := lent_keeps_at_least h step_
    obtain ⟨m', g, al'⟩ := ih m al
    exact ⟨m', .cons hm g, al'⟩

theorem at_least_itself (a : Line) : AtLeast a a := ⟨rfl, Int.le_refl _, Nat.le_refl _, Nat.le_refl _, id, id⟩

theorem at_least_goes_on {a b c : Line} (h : AtLeast a b) (k : AtLeast b c) : AtLeast a c := by
  obtain ⟨f, u, l, n, g, t⟩ := h
  obtain ⟨f', u', l', n', g', t'⟩ := k
  exact ⟨f.trans f', by omega, by omega, by omega, g ∘ g', t' ∘ t⟩

/-- Every link only takes away. -/
theorem a_line_is_at_least_what_it_goes_to {l n : Line} {ks : List Link} (g : Goes l ks n) : AtLeast l n := by
  induction g with
  | nil l => exact at_least_itself l
  | @cons l m n k ks step_ _ ih =>
    refine at_least_goes_on ?_ ih
    obtain ⟨f, u, _, le, _, n', gov, t⟩ := lent_is_never_more l m k step_
    exact ⟨f.symm, u, by omega, by omega, fun c => (gov c).1, t⟩

theorem goes_in_two_parts {l n : Line} {xs ys : List Link} (g : Goes l (xs ++ ys) n) : ∃ m, Goes l xs m ∧ Goes m ys n := by
  induction xs generalizing l with
  | nil => exact ⟨l, .nil l, g⟩
  | cons x xs ih =>
    cases g with
    | cons step_ rest =>
      obtain ⟨m, a, b⟩ := ih rest
      exact ⟨m, .cons step_ a, b⟩

theorem goes_joined {l m n : Line} {xs ys : List Link} (a : Goes l xs m) (b : Goes m ys n) : Goes l (xs ++ ys) n := by
  induction a with
  | nil => exact b
  | cons step_ _ ih => exact .cons step_ (ih b)

/-- Links taken out of the middle of a line give one that is at least as good. This is why rounds are enough when lines are looked for. -/
theorem a_loop_is_never_better {l n : Line} {before loop after : List Link} (g : Goes l (before ++ (loop ++ after)) n) :
    ∃ n', Goes l (before ++ after) n' ∧ AtLeast n' n := by
  obtain ⟨m, a, rest⟩ := goes_in_two_parts g
  obtain ⟨m', b, c⟩ := goes_in_two_parts rest
  obtain ⟨n', d, al⟩ := goes_keeps_at_least c m (a_line_is_at_least_what_it_goes_to b)
  exact ⟨n', goes_joined a d, al⟩

/-- Why dropping a line for one that is at least as good loses nothing: it does all the other does, and `lent_keeps_at_least` after any loan. -/
theorem at_least_is_safe (a b : Line) (h : AtLeast a b) :
    (∀ at_, lives b at_ = ok true → lives a at_ = ok true) ∧ (may_lend b = ok true → may_lend a = ok true)
      ∧ (may_give b = ok true → may_give a = ok true) ∧ (may_decide b = ok true → may_decide a = ok true)
      ∧ (may_make_device b = ok true → may_make_device a = ok true)
      ∧ (∀ lend named agent, carries lend b named agent = ok true → carries lend a named agent = ok true)
      ∧ (∀ way place met named, meets way place b.first b.governs met named = ok true → meets way place a.first a.governs met named = ok true)
      ∧ a.first = b.first := by
  obtain ⟨hf, hu, hl, hn, hg, ht⟩ := h
  have untied : b.tied = false → a.tied = false := fun c => by
    cases x : a.tied
    · rfl
    · exact absurd (ht x) (by simp [c])
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, hf⟩
  · intro at_ k
    simp only [lives, ok.injEq, decide_eq_true_eq] at k ⊢
    have : at_.val ≤ b.until.val := by scalar_tac
    scalar_tac
  · intro k
    simp only [may_lend, ok.injEq, decide_eq_true_eq] at k ⊢
    have : 0 < b.left.val := by scalar_tac
    scalar_tac
  · intro k
    obtain ⟨z, p, t⟩ := a_gift_comes_from_gifts b k
    have az : a.loans = 0#u8 := UScalar.eq_of_val_eq (by simp; omega)
    have ap : a.left > 0#u8 := by scalar_tac
    unfold may_give
    rw [if_pos az, if_pos ap]
    simp [untied t]
  · intro k
    have t : b.tied = false := by simpa [may_decide] using k
    simp [may_decide, untied t]
  · intro k
    have t : b.tied = false := by
      cases x : b.tied
      · rfl
      · simp [may_make_device, x] at k
    have p : 0 < b.left.val := by
      simp only [may_make_device, t, Bool.false_eq_true, if_false, ok.injEq, decide_eq_true_eq] at k
      scalar_tac
    simp only [may_make_device, untied t, Bool.false_eq_true, if_false, ok.injEq, decide_eq_true_eq]
    scalar_tac
  · intro lend named agent k
    cases lend with
    | Any => exact any_word_is_carried a named agent
    | Once =>
      rw [once_is_lent_once] at k ⊢
      simp only [ok.injEq, decide_eq_true_eq] at k ⊢
      omega
    | Never =>
      obtain ⟨z, n, g⟩ := never_is_never_lent b named agent k
      have az : a.loans = 0#u8 := UScalar.eq_of_val_eq (by simp; omega)
      simp [carries, az, n, g]
  · intro way place met named k
    cases way with
    | Here => rw [here_is_met_from_here_down] at k ⊢; rw [hf]; exact k
    | Above =>
      rw [above_is_met_from_strictly_above_with_govern] at k ⊢
      simp only [ok.injEq, Bool.and_eq_true] at k ⊢
      exact ⟨hg k.1, hf ▸ k.2⟩
    | Agree => simpa [meets] using k
    | Named => simpa [meets] using k

-- Who came in, who ends, and what rests

theorem who_joined_further_down_is_not_among_those_here (came place : U32) :
    is_among_joined came place = ok (decide (came.val ≤ place.val)) := by
  unfold is_among_joined; simp [is_above_is]

theorem any_of_four_ends_a_power (named above governs could_give : Bool) :
    may_end_power named above governs could_give = ok (named || above || governs || could_give) := by
  unfold may_end_power; cases named <;> cases above <;> cases governs <;> simp

/-- Where whoever answers for an agent isn't in, what the agent was given rests. -/
theorem without_whoever_answers_it_rests (has_key : Bool) (place : U32) : rests has_key none place = ok true := by
  unfold rests; simp

theorem what_an_agent_was_given_rests_without_its_person_or_a_key (has_key : Bool) (came place : U32) :
    rests has_key (some came) place = ok (!has_key || !decide (came.val ≤ place.val)) := by
  unfold rests
  cases has_key <;> simp [who_joined_further_down_is_not_among_those_here]

-- Limits

/-- What has been used of a limit as a use dated `at_` finds its counter: a later period starts at nothing. -/
def UsedNow (l : Limit) (c : Count) (at_ : U64) : Nat := if at_.val / l.per.val ≤ c.period.val then c.used.val else 0
def Fits (l : Limit) (c : Count) (a at_ : U64) : Prop := UsedNow l c at_ + a.val ≤ l.n.val
/-- What a counter is after `a` was taken from it. -/
def Took (l : Limit) (c : Count) (a at_ : U64) (m : Count) : Prop :=
  m.period.val = max c.period.val (at_.val / l.per.val) ∧ m.used.val = UsedNow l c at_ + a.val

theorem period_of_is (per at_ : U64) : period_of per at_ ⦃ p => p.val = at_.val / per.val ⦄ := by
  unfold period_of
  split
  · rename_i h; subst h; simp
  · rename_i h
    have : per.val ≠ 0 := fun k => h (UScalar.eq_of_val_eq (by simpa using k))
    step as ⟨p, hp⟩
    exact hp

theorem now_of_is (l : Limit) (c : Count) (at_ : U64) : now_of l c at_
    ⦃ m => m.period.val = max c.period.val (at_.val / l.per.val) ∧ m.used.val = UsedNow l c at_ ⦄ := by
  unfold now_of UsedNow
  step with period_of_is as ⟨p, hp⟩
  split
  · rename_i h
    have : at_.val / l.per.val ≤ c.period.val := by scalar_tac
    simp [if_pos this, Nat.max_eq_left this]
  · rename_i h
    have : ¬ at_.val / l.per.val ≤ c.period.val := by scalar_tac
    simp only [spec_ok, if_neg this, hp]
    refine ⟨by omega, by simp⟩

theorem has_room_is (l : Limit) (m : Count) (a : U64) : has_room l m a ⦃ r => r = true ↔ m.used.val + a.val ≤ l.n.val ⦄ := by
  unfold has_room
  split
  · rename_i h
    have : a.val ≤ l.n.val := by scalar_tac
    step as ⟨i, hi⟩
    simp only [spec_ok, decide_eq_true_eq]
    scalar_tac
  · rename_i h
    have : ¬ a.val ≤ l.n.val := by scalar_tac
    simp only [spec_ok, Bool.false_eq_true, false_iff]
    omega

theorem after_is (m : Count) (a : U64) (room : m.used.val + a.val ≤ U64.max) :
    after m a ⦃ r => r.period = m.period ∧ r.used.val = m.used.val + a.val ⦄ := by
  unfold after
  step as ⟨i, hi⟩
  simp [hi]

theorem what_was_tried_or_done_stays (per : U64) (is_amount counted : Bool) :
    stays per is_amount counted = ok (counted || (decide (per.val ≠ 0) && !is_amount)) := by
  unfold stays
  by_cases h : per = 0#u64
  · subst h; cases counted <;> cases is_amount <;> simp
  · have : per.val ≠ 0 := fun k => h (UScalar.eq_of_val_eq (by simpa using k))
    cases counted <;> cases is_amount <;> simp [h, this]

section
variable (ls : Aeneas.Std.Slice Limit) (cs : Aeneas.Std.Slice Count) (as_ : Aeneas.Std.Slice U64) (at_ : U64)
  (hc : cs.val.length = ls.val.length) (ha : as_.val.length = ls.val.length)

/-- The second loop of `take_all`: where every limit has room, every counter is taken from. -/
theorem all_are_written (fits : ∀ j (h : j < ls.val.length), Fits ls.val[j] (cs.val[j]'(by omega)) (as_.val[j]'(by omega)) at_) :
    take_all_loop0_loop0 ls cs as_ at_ 0#usize
      ⦃ out => ∃ h : out.val.length = ls.val.length,
        ∀ j (k : j < ls.val.length), Took ls.val[j] (cs.val[j]'(by omega)) (as_.val[j]'(by omega)) at_ (out.val[j]'(by omega)) ⦄ := by
  unfold take_all_loop0_loop0
  apply loop.spec_decr_nat (fun p => ls.val.length - p.2.val)
    (fun p => p.2.val ≤ ls.val.length ∧ ∃ h : p.1.val.length = ls.val.length,
      ∀ j (k : j < ls.val.length),
        (j < p.2.val → Took ls.val[j] (cs.val[j]'(by omega)) (as_.val[j]'(by omega)) at_ (p.1.val[j]'(by omega)))
        ∧ (p.2.val ≤ j → p.1.val[j]'(by omega) = cs.val[j]'(by omega)))
  · rintro ⟨now, k⟩ ⟨hk, hlen, inv⟩
    simp only at hk hlen inv
    unfold take_all_loop0_loop0.body
    simp only
    split
    · rename_i h
      have hk' : k.val < ls.val.length := by scalar_tac
      step as ⟨l, hl⟩
      step as ⟨c, hcn⟩
      have same : c = cs.val[k.val]'(by omega) := by rw [hcn]; exact (inv k.val hk').2 (Nat.le_refl _)
      have f := fits k.val hk'
      unfold Fits at f
      step with now_of_is as ⟨c1, p1, u1⟩
      step as ⟨i1, h1⟩
      have top : l.n.val ≤ U64.max := by scalar_tac
      have room : c1.used.val + i1.val ≤ U64.max := by rw [← hl, ← same, ← h1] at f; omega
      step with after_is as ⟨c2, q1, q2⟩
      step as ⟨s, hs⟩
      step as ⟨k1, hk1⟩
      refine ⟨by omega, ⟨by simp [hs, hlen], fun j hj => ⟨?_, ?_⟩⟩, by omega⟩
      · intro below
        by_cases e : j = k.val
        · subst e
          have at_k : s.val[k.val]'(by simp [hs]; omega) = c2 := by simp [hs]
          rw [at_k]
          unfold Took
          refine ⟨by rw [q1, p1, same, hl], by rw [q2, u1, same, hl, h1]⟩
        · have was : s.val[j]'(by simp [hs]; omega) = now.val[j]'(by omega) := by
            simp [hs, List.getElem_set, Ne.symm e]
          rw [was]
          exact (inv j hj).1 (by omega)
      · intro above
        have e : j ≠ k.val := by omega
        have was : s.val[j]'(by simp [hs]; omega) = now.val[j]'(by omega) := by
          simp [hs, List.getElem_set, Ne.symm e]
        rw [was]
        exact (inv j hj).2 (by omega)
    · rename_i h
      have : ls.val.length ≤ k.val := by scalar_tac
      simp only [spec_ok]
      exact ⟨hlen, fun j hj => (inv j hj).1 (by omega)⟩
  · refine ⟨by simp, hc, fun j hj => ⟨fun h => by simp at h, fun _ => rfl⟩⟩

/-- `take_all` fails for no input. It takes from every counter where each limit has room for its amount, and otherwise from none. -/
theorem take_all_is : take_all ls cs as_ at_ ⦃ r =>
    (r.1 = true ∧ (∀ j (h : j < ls.val.length), Fits ls.val[j] (cs.val[j]'(by omega)) (as_.val[j]'(by omega)) at_)
      ∧ ∃ h : r.2.val.length = ls.val.length,
        ∀ j (k : j < ls.val.length), Took ls.val[j] (cs.val[j]'(by omega)) (as_.val[j]'(by omega)) at_ (r.2.val[j]'(by omega)))
    ∨ (r.1 = false ∧ r.2 = cs ∧ ∃ j, ∃ h : j < ls.val.length, ¬ Fits ls.val[j] (cs.val[j]'(by omega)) (as_.val[j]'(by omega)) at_) ⦄ := by
  unfold take_all
  have one : ¬ Slice.len cs != Slice.len ls := by simp; scalar_tac
  have two : ¬ Slice.len as_ != Slice.len ls := by simp; scalar_tac
  simp only [one, two, Bool.false_eq_true, if_false]
  unfold take_all_loop0
  apply loop.spec_decr_nat (fun i => ls.val.length - i.val)
    (fun i => i.val ≤ ls.val.length
      ∧ ∀ j (h : j < ls.val.length), j < i.val → Fits ls.val[j] (cs.val[j]'(by omega)) (as_.val[j]'(by omega)) at_)
  · rintro i ⟨hi, inv⟩
    unfold take_all_loop0.body
    simp only
    split
    · rename_i h
      have hi' : i.val < ls.val.length := by scalar_tac
      step as ⟨l, hl⟩
      step as ⟨c, hcn⟩
      step with now_of_is as ⟨c1, p1, u1⟩
      step as ⟨i2, h2⟩
      step with has_room_is as ⟨b, hb⟩
      have iff_ : b = true ↔ Fits ls.val[i.val] (cs.val[i.val]'(by omega)) (as_.val[i.val]'(by omega)) at_ := by
        rw [hb, u1, h2, hcn, hl]; rfl
      split
      · rename_i yes
        step as ⟨i3, h3⟩
        refine ⟨by omega, fun j hj below => ?_, by omega⟩
        by_cases e : j = i.val
        · subst e; exact iff_.1 yes
        · exact inv j hj (by omega)
      · rename_i no
        simp only [spec_ok]
        exact Or.inr ⟨by simp, by simp, i.val, hi', fun f => no (iff_.2 f)⟩
    · rename_i h
      have : ls.val.length ≤ i.val := by scalar_tac
      have fits : ∀ j (h : j < ls.val.length), Fits ls.val[j] (cs.val[j]'(by omega)) (as_.val[j]'(by omega)) at_ :=
        fun j hj => inv j hj (by omega)
      obtain ⟨out, ho, written⟩ := got (all_are_written ls cs as_ at_ hc ha fits)
      simp [ho]
      exact ⟨fits, written⟩
  · exact ⟨by simp, fun j _ h => by simp at h⟩

end

/-- What `take_all` does to one counter, use after use: each use that was taken fitted. The list is of their dates and amounts. -/
inductive Used (l : Limit) : Count → List (U64 × U64) → Count → Prop
  | nil (c : Count) : Used l c [] c
  | cons {c m n : Count} {at_ a : U64} {us : List (U64 × U64)} :
      Fits l c a at_ → Took l c a at_ m → Used l m us n → Used l c ((at_, a) :: us) n

def amounts (us : List (U64 × U64)) : Nat := (us.map fun u => u.2.val).sum

theorem periods_only_go_forward {l : Limit} {c n : Count} {us : List (U64 × U64)} (r : Used l c us n) : c.period.val ≤ n.period.val := by
  induction r with
  | nil => exact Nat.le_refl _
  | cons _ t _ ih => have := t.1; omega

/-- As long as the counter stands in one period, all that was taken adds up on it and is no more than `n`. No order of the dates is assumed: one before the
counter's period counts in that period. -/
theorem never_more_in_a_period {l : Limit} {c n : Count} {us : List (U64 × U64)} (r : Used l c us n) (same : n.period.val = c.period.val)
    (within : c.used.val ≤ l.n.val) : c.used.val + amounts us = n.used.val ∧ n.used.val ≤ l.n.val := by
  induction r with
  | nil => simpa [amounts] using within
  | @cons c m n at_ a us f t rest ih =>
    have up := periods_only_go_forward rest
    have here : at_.val / l.per.val ≤ c.period.val := by have := t.1; omega
    have kept : m.period.val = c.period.val := by have := t.1; omega
    have added : m.used.val = c.used.val + a.val := by rw [t.2, UsedNow, if_pos here]
    have fits : m.used.val ≤ l.n.val := by rw [t.2]; exact f
    have := ih (by omega) fits
    simp only [amounts, List.map_cons, List.sum_cons] at this ⊢
    omega

/-- A period's first use is counted from nothing, so all its uses together are no more than `n`. -/
theorem a_new_period_starts_at_nothing {l : Limit} {c m : Count} {a at_ : U64} (t : Took l c a at_ m) (later : c.period.val < at_.val / l.per.val) :
    m.used.val = a.val := by
  have : ¬ at_.val / l.per.val ≤ c.period.val := by omega
  rw [t.2, UsedNow, if_neg this]; omega

/-- A limit without a period is a limit on all there ever is. -/
theorem never_more_than_the_total {l : Limit} {c n : Count} {us : List (U64 × U64)} (r : Used l c us n) (no_period : l.per.val = 0)
    (start : c.used.val = 0) : amounts us ≤ l.n.val := by
  have stays_ : n.period.val = c.period.val := by
    clear start
    induction r with
    | nil => rfl
    | cons _ t _ ih =>
      have := t.1
      simp only [no_period, Nat.div_zero] at this
      omega
  have := never_more_in_a_period r stays_ (by omega)
  omega

#print axioms period_of_is
#print axioms now_of_is
#print axioms has_room_is
#print axioms after_is
#print axioms what_was_tried_or_done_stays
#print axioms all_are_written
#print axioms take_all_is
#print axioms periods_only_go_forward
#print axioms never_more_in_a_period
#print axioms a_new_period_starts_at_nothing
#print axioms never_more_than_the_total

#print axioms what_a_place_decides_asks_nothing_above
#print axioms a_seal_is_always_asked
#print axioms from_above_all_are_asked
#print axioms at_and_below_its_own_place_a_rule_is_asked
#print axioms above_is_met_from_strictly_above_with_govern
#print axioms here_is_met_from_here_down
#print axioms agree_and_named_are_met_by_who_says_so
#print axioms who_governs_above_leaves_above_out
#print axioms a_rule_holds_fast_if_sealed_or_fixed
#print axioms who_holds_fast_is_ended_from_above_alone
#print axioms nobody_ends_what_holds_fast_at_the_root
#print axioms a_voice_by_a_word_is_given_in_the_same_place
#print axioms only_who_governs_all_may_not_become_too_few
#print axioms a_number_needs_that_many
#print axioms fewest_is_enough_and_one_less_is_not
#print axioms given_is
#print axioms lent_is
#print axioms lent_is_never_more
#print axioms a_line_has_eight_loans_at_most
#print axioms a_gift_comes_from_gifts
#print axioms a_tied_line_gives_and_decides_nothing
#print axioms never_is_never_lent
#print axioms once_is_lent_once
#print axioms any_word_is_carried
#print axioms at_least_says
#print axioms lent_keeps_at_least
#print axioms a_line_is_at_least_what_it_goes_to
#print axioms a_loop_is_never_better
#print axioms at_least_is_safe
#print axioms who_joined_further_down_is_not_among_those_here
#print axioms any_of_four_ends_a_power
#print axioms without_whoever_answers_it_rests
#print axioms what_an_agent_was_given_rests_without_its_person_or_a_key

end GrantsProof
