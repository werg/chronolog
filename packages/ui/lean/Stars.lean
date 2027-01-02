import Ui
open Ui

/-! # A small app: stars are chosen, and given by a button -/

namespace Stars

structure Given where
  who : String
  stars : Nat
  deriving DecidableEq, BEq
structure State where
  given : List Given
  deriving DecidableEq, BEq
/-- Gives this many stars. -/
structure Command where
  stars : Nat
  deriving DecidableEq, BEq

def words (n : Nat) : String := "Give " ++ toString n ++ (if n = 1 then " star" else " stars")

/-- Owner's structured `means`: truthful and unambiguous for every valid rating 1..5. -/
def means (_ : State) (_ : Reader) (c : Command) : Option Sentence :=
  if 1 ≤ c.stars ∧ c.stars ≤ 5 then some ⟨.action, words c.stars, [], none⟩ else none

def rules : Rules where
  State := State
  Command := Command
  means := means
  start := ⟨[]⟩
  apply s tx c := if 1 ≤ c.stars ∧ c.stars ≤ 5 then .ok ⟨s.given.filter (·.who ≠ tx.who) ++ [⟨tx.who, c.stars⟩]⟩ else .error "Give one to five stars"

/-- **On any log, whoever wrote what, everything that was given is one to five stars.** -/
theorem in_order (log : List (Entry rules)) : ∀ g ∈ (rules.after log).given, 1 ≤ g.stars ∧ g.stars ≤ 5 := by
  refine Rules.always (fun s : State => ∀ g ∈ s.given, 1 ≤ g.stars ∧ g.stars ≤ 5) (fun _ h => by cases h) (fun s tx c t good h => ?_) log
  simp only [rules] at h
  split at h
  · rename_i ok
    cases h
    intro x hx
    rcases List.mem_append.mp hx with hx | hx
    · exact good x (List.mem_filter.mp hx).1
    · cases List.mem_singleton.mp hx; exact ok
  · cases h

/-- **Same words, same effect:** `words` distinguishes every valid rating 1..5. -/
theorem same_effect : rules.SameEffect := by
  intro s tx _ c₁ c₂ w h₁ h₂
  simp only [rules, means] at h₁ h₂
  split at h₁ <;> try cases h₁
  split at h₂ <;> try cases h₂
  rename_i r₁ r₂
  simp only [Option.some.injEq, Sentence.mk.injEq] at h₂
  have h1 : c₁.stars = 1 ∨ c₁.stars = 2 ∨ c₁.stars = 3 ∨ c₁.stars = 4 ∨ c₁.stars = 5 := by omega
  have h2 : c₂.stars = 1 ∨ c₂.stars = 2 ∨ c₂.stars = 3 ∨ c₂.stars = 4 ∨ c₂.stars = 5 := by omega
  have eq : c₁.stars = c₂.stars := by
    rcases h1 with h | h | h | h | h <;> rcases h2 with g | g | g | g | g
    all_goals (have hw := h₂.2.1; rw [h, g] at hw; first | omega | exact absurd hw (by decide))
  cases c₁; cases c₂; simp only at eq; subst eq; rfl

/-- **Truthfulness:** every command permitted by `means` succeeds under `apply` and records that exact star count. -/
theorem means_true (s : State) (me : Reader) (tx : Tx) (c : Command) (w : Sentence) (h : means s me c = some w) :
    rules.apply s tx c = .ok ⟨s.given.filter (·.who ≠ tx.who) ++ [⟨tx.who, c.stars⟩]⟩ ∧ w.title = words c.stars := by
  simp only [means] at h
  split at h <;> try cases h
  rename_i ok
  exact ⟨by simp [rules, ok], rfl⟩

/-- Whole-history law: the app leaks no external links or CAS fetches. -/
def promise : HistoryLaw rules := fun tr => ∀ e ∈ tr, e.links = [] ∧ e.fetches = []

structure Model where
  chosen : Nat
  trouble : Option String
inductive Happens
  | picked (stars : Nat)
  | cleared

def next (_ : Known rules) (m : Model) : Happens → Model
  | .picked n => ⟨n, none⟩
  | .cleared => { m with trouble := none }
def answered (m : Model) (_ : Command) (why : Option String) : Model := { m with trouble := why }

def total (s : State) : Nat := s.given.foldl (· + ·.stars) 0
def view (k : Known rules) (m : Model) : View Happens Command :=
  <Container maxWidth="sm">
    <Card variant="outlined">
      <CardHeader title="How was it?"/>
      <CardContent>
        <Rating aria-label="Stars" size="large" value={m.chosen} max={5} onChange={.picked}/>
        {.when m.trouble.isSome <Alert severity="error"><AlertTitle>Not given</AlertTitle>{m.trouble.getD ""}</Alert>}
        <Typography color="textSecondary">{toString (total k.state)} stars from {toString k.state.given.length}</Typography>
      </CardContent>
      <CardActions><Button variant="contained" disabled={m.chosen == 0} send={Command.mk m.chosen} after={.cleared}>{words m.chosen}</Button></CardActions>
    </Card>
  </Container>

def app : App rules where
  Model := Model
  Happens := Happens
  start := ⟨0, none⟩
  next := next
  answered := answered
  view := view

private theorem view_quiet (k : Known rules) (m : Model) : (view k m).links = [] ∧ (view k m).fetches = [] := by
  unfold view
  cases m.trouble <;> simp [ui, View.when]

/-- **The app keeps the whole-history law** (no leaks via links or image fetches; command meaning holds for all apps by `Guard.always_means`). -/
theorem keeps : app.KeepsHistory promise := by
  intro tr sent k m run
  induction run with
  | start k => intro e he; cases List.mem_singleton.mp he; exact view_quiet k _
  | told l _ ih => intro e he; rcases List.mem_append.mp he with h | h; exact ih e h; cases List.mem_singleton.mp h; exact view_quiet l _
  | answered _ _ _ ih => intro e he; rcases List.mem_append.mp he with h | h; exact ih e h; cases List.mem_singleton.mp h; exact view_quiet _ _
  | didLocal _ _ ih => intro e he; rcases List.mem_append.mp he with h | h; exact ih e h; cases List.mem_singleton.mp h; exact view_quiet _ _
  | didSend _ _ _ _ ih => intro e he; rcases List.mem_append.mp he with h | h; exact ih e h; cases List.mem_singleton.mp h; exact view_quiet _ _

/-- **Liveness:** whenever a user has picked 1..5 stars, the Give button can be pressed and accepted by the Guard. -/
theorem can_give : app.CanSend (fun _ m => 1 ≤ m.chosen ∧ m.chosen ≤ 5) (fun c => 1 ≤ c.stars ∧ c.stars ≤ 5) := by
  intro tr sent k m _ ⟨lo, hi⟩
  refine ⟨[words m.chosen], .action, ⟨m.chosen⟩, some .cleared, ⟨.action, words m.chosen, [], none⟩, .place [words m.chosen], ?_, ?_, by simp [Sentence.unread], ⟨lo, hi⟩⟩
  · have nz : (m.chosen == 0) = false := by simp; omega
    simp only [app]
    unfold view
    cases m.trouble <;> simp [ui, View.when, nz] <;>
      exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr ⟨_, List.mem_singleton.mpr rfl, ⟨rfl, rfl⟩⟩))))
  · simp [rules, means, lo, hi]

/-- **2-run non-interference:** across any two runs (even with arbitrary private state differences),
    outbound links and CAS image fetches never leak any secret state. -/
theorem no_view_leak (LowEq : Known rules → Known rules → Prop) : app.NoViewLeak LowEq := by
  intro k₁ k₂ m _
  exact ⟨(view_quiet k₁ m).1.trans (view_quiet k₂ m).1.symm, (view_quiet k₁ m).2.trans (view_quiet k₂ m).2.symm⟩

end Stars
/-- info: 'Stars.keeps' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms Stars.keeps
/-- info: 'Stars.same_effect' depends on axioms: [propext, Quot.sound] -/
#guard_msgs in #print axioms Stars.same_effect
/-- info: 'Stars.can_give' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms Stars.can_give
/-- info: 'Stars.no_view_leak' depends on axioms: [propext] -/
#guard_msgs in #print axioms Stars.no_view_leak
