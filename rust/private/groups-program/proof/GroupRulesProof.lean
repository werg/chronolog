import Aeneas
import GroupRules
/-!
What becomes of a try at a split run by the words of its three seats, proved about the Rust itself: `GroupRules` is made from `src/rules.rs`. Each function always ends with an answer, for any words and numbers.

Of a hash only this is used: two are the same or not. That it stands for one request, try, group, circuit and list of outputs is SHA-256's. That the program asks these functions and keeps what they say is tested, here and against a second
writing (packages/verify/src/groups-program.property.test.ts). What a seat does on its own side, as giving out nothing before the try is done, is in specs/tla/GroupLife.tla.
-/
open Aeneas Aeneas.Std Result
namespace GroupRulesProof
open group_rules (Hash Word Words Outcome)

theorem ok_ {α : Type} {a : α} {p : α → Prop} (h : p a) : WP.spec (ok a) p := (WP.spec_ok a).2 h
theorem told {α : Type} {x : Result α} {a : α} {p : α → Prop} (e : x = ok a) (s : WP.spec x p) : p a := by
  rw [e] at s; exact (WP.spec_ok a).1 s
theorem go {α β : Type} (a : α) (f : α → Result β) : (do let b ← ok a; f b) = f a := by simp
theorem ends {α : Type} {x : Result α} {p : α → Prop} (s : WP.spec x p) : ∃ a, x = ok a ∧ p a := by
  cases x with
  | ret a => exact ⟨a, rfl, (WP.spec_ok a).1 s⟩
  | vis i k => simp at s
  | div => simp at s
theorem inj {α : Type} {a b : α} (e : (ok a : Result α) = ok b) : a = b := told (p := fun x => a = x) e (ok_ rfl)
/-- The last step, whether `ok` still stands around it or not. -/
macro "by_it " t:term : tactic => `(tactic| first | exact $t | exact ok_ $t | simpa using $t)

/-! ## What each function says

Each as a function without `Result`, as anybody would write it down. -/

theorem same_says (a b : Hash) : group_rules.same a b ⦃ r => r = true ↔ a = b ⦄ := by
  obtain ⟨a1, a2⟩ := a
  obtain ⟨b1, b2⟩ := b
  unfold group_rules.same
  by_cases h : a1 = b1
  · simp [h]
  · simp [h]

open scoped Classical in
theorem same_is (a b : Hash) : group_rules.same a b = ok (decide (a = b)) := by
  obtain ⟨r, e, h⟩ := ends (same_says a b)
  have x : r = decide (a = b) := by
    by_cases c : a = b
    · rw [h.2 c]; simp [c]
    · cases r with
      | true => exact absurd (h.1 rfl) c
      | false => simp [c]
  rw [e, x]

open scoped Classical in
/-- What both say came out. -/
noncomputable def pair : Word → Word → Option Hash
  | .Done h, .Done k => if h = k then some h else none
  | _, _ => none
theorem both_is (x y : Word) : group_rules.both x y = ok (pair x y) := by
  cases x with
  | Done h =>
    cases y with
    | Done k => by_cases e : h = k <;> simp [group_rules.both, pair, same_is, e]
    | Silent => simp [group_rules.both, pair]
    | Failed => simp [group_rules.both, pair]
    | Gone s => simp [group_rules.both, pair]
  | Silent => cases y <;> simp [group_rules.both, pair]
  | Failed => cases y <;> simp [group_rules.both, pair]
  | Gone s => cases y <;> simp [group_rules.both, pair]

def no : Word → Bool
  | .Failed => true
  | .Gone _ => true
  | _ => false
theorem no_is (x : Word) : group_rules.says_no x = ok (no x) := by cases x <;> simp [group_rules.says_no, no]
def silent : Word → Bool
  | .Silent => true
  | _ => false
theorem silent_is (x : Word) : group_rules.is_silent x = ok (silent x) := by cases x <;> simp [group_rules.is_silent, silent]
def misses : Word → U8 → Bool
  | .Gone t, s => decide (t = s)
  | _, _ => false
theorem names_is (x : Word) (s : U8) : group_rules.names x s = ok (misses x s) := by cases x <;> simp [group_rules.names, misses]

def someNo (w : Words) : Bool := no w.a || no w.b || no w.c
noncomputable def result (w : Words) : Outcome :=
  match pair w.a w.b with
  | some h => .Done h
  | none => match pair w.a w.c with
    | some h => .Done h
    | none => match pair w.b w.c with
      | some h => .Done h
      | none => if someNo w = true then .Failed else .Running
theorem outcome_is (w : Words) : group_rules.outcome w = ok (result w) := by
  cases h1 : pair w.a w.b <;> cases h2 : pair w.a w.c <;> cases h3 : pair w.b w.c <;> cases n1 : no w.a <;> cases n2 : no w.b <;> cases n3 : no w.c <;>
    simp [group_rules.outcome, result, someNo, both_is, no_is, h1, h2, h3, n1, n2, n3]

/-! ## What two agree on -/

theorem pair_some {x y : Word} {h : Hash} : pair x y = some h ↔ x = .Done h ∧ y = .Done h := by
  constructor
  · intro e
    cases x with
    | Done a =>
      cases y with
      | Done b =>
        by_cases c : a = b
        · subst c
          simp [pair] at e
          subst e
          exact ⟨rfl, rfl⟩
        · simp [pair, c] at e
      | Silent => simp [pair] at e
      | Failed => simp [pair] at e
      | Gone s => simp [pair] at e
    | Silent => cases y <;> simp [pair] at e
    | Failed => cases y <;> simp [pair] at e
    | Gone s => cases y <;> simp [pair] at e
  · rintro ⟨rfl, rfl⟩
    simp [pair]

/-- The word of seat 0, 1 or 2. -/
def of (w : Words) : Nat → Word
  | 0 => w.a
  | 1 => w.b
  | _ => w.c
/-- Two seats said that `h` came out. -/
def Two (w : Words) (h : Hash) : Prop :=
  (w.a = .Done h ∧ w.b = .Done h) ∨ (w.a = .Done h ∧ w.c = .Done h) ∨ (w.b = .Done h ∧ w.c = .Done h)

theorem result_done {w : Words} {h : Hash} (e : result w = .Done h) : Two w h := by
  cases h1 : pair w.a w.b with
  | some k =>
    simp [result, h1] at e
    subst e
    exact Or.inl (pair_some.1 h1)
  | none =>
    cases h2 : pair w.a w.c with
    | some k =>
      simp [result, h1, h2] at e
      subst e
      exact Or.inr (Or.inl (pair_some.1 h2))
    | none =>
      cases h3 : pair w.b w.c with
      | some k =>
        simp [result, h1, h2, h3] at e
        subst e
        exact Or.inr (Or.inr (pair_some.1 h3))
      | none => cases n : someNo w <;> simp [result, h1, h2, h3, n] at e

/-- **Two can agree on one thing only.** So it makes no difference in which order one looks. -/
theorem one_result {w : Words} {h k : Hash} (x : Two w h) (y : Two w k) : h = k := by
  have one : ∀ {z : Word}, z = .Done h → z = .Done k → h = k := by
    intro z p q
    rw [p] at q
    simpa using q
  rcases x with ⟨p, q⟩ | ⟨p, q⟩ | ⟨p, q⟩ <;> rcases y with ⟨r, s⟩ | ⟨r, s⟩ | ⟨r, s⟩ <;> first | exact one p r | exact one q s | exact one p s | exact one q r

/-- **An honest seat stands behind what is done:** whichever one of the three lies, another one said the same. -/
theorem done_has_an_honest {w : Words} {h : Hash} (e : group_rules.outcome w = ok (.Done h)) (liar : Nat) : ∃ s, s < 3 ∧ s ≠ liar ∧ of w s = .Done h := by
  rw [outcome_is] at e
  rcases result_done (inj e) with ⟨p, q⟩ | ⟨p, q⟩ | ⟨p, q⟩
  · by_cases l : liar = 0
    · exact ⟨1, by omega, by omega, q⟩
    · exact ⟨0, by omega, by omega, p⟩
  · by_cases l : liar = 0
    · exact ⟨2, by omega, by omega, q⟩
    · exact ⟨0, by omega, by omega, p⟩
  · by_cases l : liar = 1
    · exact ⟨2, by omega, by omega, q⟩
    · exact ⟨1, by omega, by omega, p⟩
/-- And two honest ones who say the same are enough, whatever the third says: nobody can hold it up after that. -/
theorem two_are_enough {w : Words} {h : Hash} (t : Two w h) : group_rules.outcome w = ok (.Done h) := by
  rw [outcome_is]
  have some_ : ∃ k, result w = .Done k := by
    rcases t with ⟨p, q⟩ | ⟨p, q⟩ | ⟨p, q⟩
    · exact ⟨h, by simp [result, pair_some.2 ⟨p, q⟩]⟩
    · cases h1 : pair w.a w.b with
      | some k => exact ⟨k, by simp [result, h1]⟩
      | none => exact ⟨h, by simp [result, h1, pair_some.2 ⟨p, q⟩]⟩
    · cases h1 : pair w.a w.b with
      | some k => exact ⟨k, by simp [result, h1]⟩
      | none =>
        cases h2 : pair w.a w.c with
        | some k => exact ⟨k, by simp [result, h1, h2]⟩
        | none => exact ⟨h, by simp [result, h1, h2, pair_some.2 ⟨p, q⟩]⟩
  obtain ⟨k, e⟩ := some_
  rw [e, one_result t (result_done e)]

/-! ## Saying it -/

noncomputable def may (w : Words) (x : Word) : Bool :=
  match result w with
  | .Running => true
  | .Failed => no x
  | .Done _ => false
theorem may_is (w : Words) (x : Word) : group_rules.may_say w x = ok (may w x) := by
  cases h : result w <;> simp [group_rules.may_say, may, outcome_is, no_is, h]

/-- `v` is `w` with the word of seat `s`, who was silent. -/
def Put (w : Words) (s : U8) (x : Word) (v : Words) : Prop :=
  (s = 0#u8 ∧ silent w.a = true ∧ v = ⟨x, w.b, w.c⟩) ∨ (s = 1#u8 ∧ silent w.b = true ∧ v = ⟨w.a, x, w.c⟩) ∨ (s = 2#u8 ∧ silent w.c = true ∧ v = ⟨w.a, w.b, x⟩)

/-- **A word is added and none is changed,** each seat has one, and nobody misses themselves. -/
theorem say_says {w v : Words} {s : U8} {x : Word} (h : group_rules.say w s x = ok (some v)) :
    may w x = true ∧ silent x = false ∧ misses x s = false ∧ Put w s x v := by
  cases m : may w x with
  | false => simp [group_rules.say, may_is, silent_is, names_is, m] at h
  | true =>
    cases q : silent x with
    | true => simp [group_rules.say, may_is, silent_is, names_is, m, q] at h
    | false =>
      cases n : misses x s with
      | true => simp [group_rules.say, may_is, silent_is, names_is, m, q, n] at h
      | false =>
        refine ⟨rfl, rfl, rfl, ?_⟩
        simp only [group_rules.say, may_is, silent_is, names_is, m, q, n, go, bind_tc_ok, if_true, Bool.false_eq_true, if_false] at h
        by_cases z : s = 0#u8
        · rw [if_pos z] at h
          cases a : silent w.a with
          | false => simp [a] at h
          | true =>
            simp [a] at h
            exact Or.inl ⟨z, a, h.symm⟩
        · rw [if_neg z] at h
          by_cases y : s = 1#u8
          · rw [if_pos y] at h
            cases a : silent w.b with
            | false => simp [a] at h
            | true =>
              simp [a] at h
              exact Or.inr (Or.inl ⟨y, a, h.symm⟩)
          · rw [if_neg y] at h
            by_cases t : s = 2#u8
            · rw [if_pos t] at h
              cases a : silent w.c with
              | false => simp [a] at h
              | true =>
                simp [a] at h
                exact Or.inr (Or.inr ⟨t, a, h.symm⟩)
            · rw [if_neg t] at h
              simp at h

/-- **What is done stays done:** no word is taken any more. -/
theorem nothing_after_done {w : Words} {h : Hash} (e : group_rules.outcome w = ok (.Done h)) (s : U8) (x : Word) : group_rules.say w s x = ok none := by
  rw [outcome_is] at e
  have m : may w x = false := by simp [may, inj e]
  simp [group_rules.say, may_is, m]

theorem no_first {x : Word} (n : no x = true) (y : Word) : pair x y = none := by cases x <;> cases y <;> simp_all [no, pair]
theorem no_second {x : Word} (n : no x = true) (y : Word) : pair y x = none := by cases x <;> cases y <;> simp_all [no, pair]
theorem result_failed {w : Words} : result w = .Failed ↔ pair w.a w.b = none ∧ pair w.a w.c = none ∧ pair w.b w.c = none ∧ someNo w = true := by
  cases h1 : pair w.a w.b <;> cases h2 : pair w.a w.c <;> cases h3 : pair w.b w.c <;> cases n : someNo w <;> simp [result, h1, h2, h3, n]

/-- **What has failed stays failed,** so its output is never given out. -/
theorem failed_stays {w v : Words} {s : U8} {x : Word} (e : group_rules.outcome w = ok .Failed) (h : group_rules.say w s x = ok (some v)) :
    group_rules.outcome v = ok .Failed := by
  rw [outcome_is] at e
  have e := inj e
  obtain ⟨m, _, _, put⟩ := say_says h
  have n : no x = true := by simpa [may, e] using m
  obtain ⟨p1, p2, p3, _⟩ := result_failed.1 e
  rw [outcome_is]
  have r : result v = .Failed := by
    rw [result_failed]
    rcases put with ⟨_, _, k⟩ | ⟨_, _, k⟩ | ⟨_, _, k⟩
    · subst k
      exact ⟨no_first n _, no_first n _, p3, by simp [someNo, n]⟩
    · subst k
      exact ⟨no_second n _, p2, no_first n _, by simp [someNo, n]⟩
    · subst k
      exact ⟨p1, no_second n _, no_second n _, by simp [someNo, n]⟩
  rw [r]

/-! ## Who is missed -/

theorem misses_says {x : Word} {s : U8} (h : misses x s = true) : x = .Gone s := by
  cases x with
  | Gone t =>
    have e : t = s := by simpa [misses] using h
    rw [e]
  | Silent => simp [misses] at h
  | Done k => simp [misses] at h
  | Failed => simp [misses] at h

/-- **Nobody is named by one alone:** both others said it. So, as long as one of the three lies at most, an honest one did. -/
theorem missed_by_both {w : Words} {s : U8} (h : group_rules.missed w = ok (some s)) : ∀ t, t < 3 → t ≠ s.val → of w t = .Gone s := by
  have v0 : (0#u8 : U8).val = 0 := by simp
  have v1 : (1#u8 : U8).val = 1 := by simp
  have v2 : (2#u8 : U8).val = 2 := by simp
  cases b0 : misses w.b 0#u8 <;> cases c0 : misses w.c 0#u8 <;> cases a1 : misses w.a 1#u8 <;> cases c1 : misses w.c 1#u8 <;> cases a2 : misses w.a 2#u8 <;> cases b2 : misses w.b 2#u8 <;>
    simp [group_rules.missed, group_rules.both_miss, names_is, b0, c0, a1, c1, a2, b2] at h <;> subst h <;> intro t lt ne <;>
    first
    | (rw [v0] at ne
       have k : t = 1 ∨ t = 2 := by omega
       rcases k with rfl | rfl
       · exact misses_says b0
       · exact misses_says c0)
    | (rw [v1] at ne
       have k : t = 0 ∨ t = 2 := by omega
       rcases k with rfl | rfl
       · exact misses_says a1
       · exact misses_says c1)
    | (rw [v2] at ne
       have k : t = 0 ∨ t = 1 := by omega
       rcases k with rfl | rfl
       · exact misses_says a2
       · exact misses_says b2)

/-! ## The next try -/

noncomputable def over (w : Words) (late : Bool) : Bool :=
  match result w with
  | .Running => late
  | .Failed => true
  | .Done _ => false
theorem over_is (w : Words) (late : Bool) : group_rules.is_over w late = ok (over w late) := by
  cases h : result w <;> simp [group_rules.is_over, over, outcome_is, h]

def Next (w : Words) (attempt redos : U32) : Option U32 → Prop
  | some n => n.val = attempt.val + 1 ∧ n.val ≤ redos.val ∧ ∀ h, result w ≠ .Done h
  | none => True
theorem again_says (w : Words) (attempt redos : U32) (late : Bool) : group_rules.again w attempt redos late ⦃ r => Next w attempt redos r ⦄ := by
  unfold group_rules.again
  simp only [over_is, go, bind_tc_ok]
  cases m : over w late with
  | false =>
    try simp only [Bool.false_eq_true, if_false]
    by_it (True.intro : Next w attempt redos none)
  | true =>
    have nd : ∀ h, result w ≠ .Done h := by
      intro h e
      simp [over, e] at m
    try simp only [if_true]
    split
    · by_it (True.intro : Next w attempt redos none)
    · rename_i l
      have l : attempt.val < redos.val := by scalar_tac
      step as ⟨n, hn⟩
      have hn : n.val = attempt.val + 1 := by first | exact hn | simpa using hn | scalar_tac
      by_it (⟨hn, by omega, nd⟩ : Next w attempt redos (some n))

/-- **There are `redos + 1` tries at most.** -/
theorem tries_are_few {w : Words} {attempt redos n : U32} {late : Bool} (h : group_rules.again w attempt redos late = ok (some n)) :
    n.val = attempt.val + 1 ∧ n.val ≤ redos.val := by
  have t : Next w attempt redos (some n) := told (p := Next w attempt redos) h (again_says w attempt redos late)
  exact ⟨t.1, t.2.1⟩
/-- **No try comes after one that is done,** however late it is. With `nothing_after_done` and `failed_stays`: one try of a request is done at most, so at most one opens. -/
theorem none_after_done {w : Words} {k : Hash} (e : group_rules.outcome w = ok (.Done k)) (attempt redos : U32) (late : Bool) :
    group_rules.again w attempt redos late = ok none := by
  rw [outcome_is] at e
  have m : over w late = false := by simp [over, inj e]
  simp [group_rules.again, over_is, m]

/-! ## Keys serve once -/

theorem has_says (used : Slice Hash) (x : Hash) : group_rules.has used x ⦃ r => r = true ↔ x ∈ used.val ⦄ := by
  unfold group_rules.has group_rules.has_loop
  have len := used.property
  apply loop.spec_decr_nat (measure := fun (i : Usize) => used.val.length - i.val)
    (inv := fun (i : Usize) => i.val ≤ used.val.length ∧ x ∉ used.val.take i.val)
  · rintro i ⟨hi, hn⟩
    simp only [group_rules.has_loop.body]
    split
    · rename_i g
      have g : i.val < used.val.length := by scalar_tac
      step as ⟨o, ho⟩
      step with same_says as ⟨b, hb⟩
      split
      · rename_i t
        simp only [WP.spec_ok, true_iff]
        rw [← hb.1 t, ho]; exact List.getElem_mem g
      · rename_i t
        step as ⟨j, hj⟩
        refine ⟨by omega, ?_, by omega⟩
        rw [hj, List.take_succ_eq_append_getElem g, List.mem_append, List.mem_singleton]
        rintro (h | h)
        · exact hn h
        · exact t (hb.2 (ho.trans h.symm))
    · rename_i g
      have g : i.val = used.val.length := by scalar_tac
      rw [g, List.take_length] at hn
      simp only [WP.spec_ok, Bool.false_eq_true, false_iff]; exact hn
  · simp

/-- **No key serves twice:** a dealing is taken just if none of its three names was named before. -/
theorem fresh_says (used : Slice Hash) (a b c : Hash) : group_rules.fresh used a b c ⦃ r => r = true ↔ a ∉ used.val ∧ b ∉ used.val ∧ c ∉ used.val ⦄ := by
  unfold group_rules.fresh
  step with has_says as ⟨x, hx⟩
  split
  · rename_i t
    have z : false = true ↔ a ∉ used.val ∧ b ∉ used.val ∧ c ∉ used.val := ⟨fun k => Bool.noConfusion k, fun k => absurd (hx.1 t) k.1⟩
    by_it z
  rename_i ta
  step with has_says as ⟨y, hy⟩
  split
  · rename_i t
    have z : false = true ↔ a ∉ used.val ∧ b ∉ used.val ∧ c ∉ used.val := ⟨fun k => Bool.noConfusion k, fun k => absurd (hy.1 t) k.2.1⟩
    by_it z
  rename_i tb
  step with has_says as ⟨v, hv⟩
  split
  · rename_i t
    have z : false = true ↔ a ∉ used.val ∧ b ∉ used.val ∧ c ∉ used.val := ⟨fun k => Bool.noConfusion k, fun k => absurd (hv.1 t) k.2.2⟩
    by_it z
  · rename_i tc
    have z : true = true ↔ a ∉ used.val ∧ b ∉ used.val ∧ c ∉ used.val := ⟨fun _ => ⟨fun m => ta (hx.2 m), fun m => tb (hy.2 m), fun m => tc (hv.2 m)⟩, fun _ => rfl⟩
    by_it z

end GroupRulesProof
#print axioms GroupRulesProof.one_result
#print axioms GroupRulesProof.done_has_an_honest
#print axioms GroupRulesProof.two_are_enough
#print axioms GroupRulesProof.say_says
#print axioms GroupRulesProof.nothing_after_done
#print axioms GroupRulesProof.failed_stays
#print axioms GroupRulesProof.missed_by_both
#print axioms GroupRulesProof.again_says
#print axioms GroupRulesProof.tries_are_few
#print axioms GroupRulesProof.none_after_done
#print axioms GroupRulesProof.fresh_says
