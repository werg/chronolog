import Stars
open Ui

/-!
# Second generated library showcase: Radix UI (`Ui/radix.json`) over `Stars.rules`

Demonstrates "many skins, one proved brain": this entire interface is built purely with `.d.ts`-generated
Radix UI primitives (`RxBox`, `RxCard`, `RxStack`, `RxTabs`, `RxTab`, `RxSlider`, `RxSelect`, `RxOption`,
`RxSwitch`, `RxButton`, `RxAlert`, `RxSeparator`) with zero Material UI components, over the EXACT SAME
`Stars.rules`, `Stars.promise`, `Stars.same_effect`, `CommandGuard`, and Rattle `guard.wasm`.
-/

namespace RadixStars

abbrev rules := Stars.rules
abbrev promise := Stars.promise
theorem same_effect : rules.SameEffect := Stars.same_effect

structure Model where
  chosen : Nat
  mode : String
  showDetails : Bool
  trouble : Option String

inductive Happens
  | picked (stars : Nat)
  | pickedText (s : String)
  | mode (m : String)
  | details (show_ : Bool)
  | cleared

def parseStar : String → Nat
  | "1" => 1 | "2" => 2 | "3" => 3 | "4" => 4 | "5" => 5 | _ => 0

def next (_ : Known rules) (m : Model) : Happens → Model
  | .picked n => { m with chosen := n, trouble := none }
  | .pickedText s => { m with chosen := parseStar s, trouble := none }
  | .mode md => { m with mode := md }
  | .details b => { m with showDetails := b }
  | .cleared => { m with trouble := none }

def answered (m : Model) (_ : Stars.Command) (why : Option String) : Model := { m with trouble := why }

def view (k : Known rules) (m : Model) : View Happens Stars.Command :=
  <RxBox maxWidth="sm" sx={{py: 3}}>
    <RxCard title="How was it? (Radix UI)" subheader={toString (Stars.total k.state) ++ " stars from " ++ toString k.state.given.length}>
      <RxStack spacing={2}>
        <RxTabs value={m.mode} onChange={.mode}>
          <RxTab value="slider" label="Slider"/>
          <RxTab value="select" label="Menu"/>
        </RxTabs>
        {if m.mode == "select" then
          <RxSelect label="Rating" value={if m.chosen == 0 then "" else toString m.chosen} onChange={.pickedText}>
            <RxOption value="1">1 star</RxOption>
            <RxOption value="2">2 stars</RxOption>
            <RxOption value="3">3 stars</RxOption>
            <RxOption value="4">4 stars</RxOption>
            <RxOption value="5">5 stars</RxOption>
          </RxSelect>
        else
          <RxSlider label="Rating" value={m.chosen} min={1} max={5} step={1} onChange={.picked}/>}
        <RxSwitch label="Show count" checked={m.showDetails} onChange={.details}/>
        {.when m.showDetails <RxText variant="body2" muted>{"Selected: " ++ toString m.chosen}</RxText>}
        {.when m.trouble.isSome <RxAlert severity="error" title="Not given">{m.trouble.getD ""}</RxAlert>}
        <RxSeparator/>
        <RxButton variant="contained" disabled={m.chosen == 0} send={Stars.Command.mk m.chosen} after={.cleared}>{Stars.words m.chosen}</RxButton>
      </RxStack>
    </RxCard>
  </RxBox>

def app : App rules where
  Model := Model
  Happens := Happens
  start := ⟨0, "slider", false, none⟩
  next := next
  answered := answered
  view := view

private theorem view_quiet (k : Known rules) (m : Model) : (view k m).links = [] ∧ (view k m).fetches = [] := by
  unfold view
  by_cases hmode : (m.mode == "select") = true
  · simp only [hmode, ↓reduceIte]
    cases m.showDetails <;> cases m.trouble <;> simp [ui, View.when]
  · simp only [Bool.not_eq_true] at hmode
    simp only [hmode, Bool.false_eq_true, ↓reduceIte]
    cases m.showDetails <;> cases m.trouble <;> simp [ui, View.when]

/-- **The Radix UI app keeps the exact same whole-history law as `Stars`.** -/
theorem keeps : app.KeepsHistory promise := by
  intro tr sent k m run
  induction run with
  | start k => intro e he; cases List.mem_singleton.mp he; exact view_quiet k _
  | told l _ ih => intro e he; rcases List.mem_append.mp he with h | h; exact ih e h; cases List.mem_singleton.mp h; exact view_quiet l _
  | answered _ _ _ ih => intro e he; rcases List.mem_append.mp he with h | h; exact ih e h; cases List.mem_singleton.mp h; exact view_quiet _ _
  | didLocal _ _ ih => intro e he; rcases List.mem_append.mp he with h | h; exact ih e h; cases List.mem_singleton.mp h; exact view_quiet _ _
  | didSend _ _ _ _ ih => intro e he; rcases List.mem_append.mp he with h | h; exact ih e h; cases List.mem_singleton.mp h; exact view_quiet _ _

/-- **Liveness on Radix UI:** whenever 1..5 stars are selected, the Radix `RxButton` sends via the Guard. -/
theorem can_give : app.CanSend (fun _ m => 1 ≤ m.chosen ∧ m.chosen ≤ 5) (fun c => 1 ≤ c.stars ∧ c.stars ≤ 5) := by
  intro tr sent k m _ ⟨lo, hi⟩
  refine ⟨[Stars.words m.chosen], .action, ⟨m.chosen⟩, some .cleared, ⟨.action, Stars.words m.chosen, [], none, "en"⟩, .place [Stars.words m.chosen], ?_, ?_, by simp [Sentence.unread], ⟨lo, hi⟩⟩
  · have nz : (m.chosen == 0) = false := by simp; omega
    simp only [app]; unfold view
    by_cases hmode : (m.mode == "select") = true
    · simp only [hmode, ↓reduceIte]
      cases m.showDetails <;> cases m.trouble <;> simp [ui, View.when, nz] <;>
        repeat' first | exact ⟨_, List.mem_singleton.mpr rfl, ⟨rfl, rfl⟩⟩ | apply Or.inr
    · simp only [Bool.not_eq_true] at hmode
      simp only [hmode, Bool.false_eq_true, ↓reduceIte]
      cases m.showDetails <;> cases m.trouble <;> simp [ui, View.when, nz] <;>
        repeat' first | exact ⟨_, List.mem_singleton.mpr rfl, ⟨rfl, rfl⟩⟩ | apply Or.inr
  · simp [rules, Stars.rules, Stars.means, lo, hi]

/-- **2-run non-interference on Radix UI.** -/
theorem no_view_leak (LowEq : Known rules → Known rules → Prop) : app.NoViewLeak LowEq := by
  intro k₁ k₂ m _
  exact ⟨(view_quiet k₁ m).1.trans (view_quiet k₂ m).1.symm, (view_quiet k₁ m).2.trans (view_quiet k₂ m).2.symm⟩

end RadixStars
/-- info: 'RadixStars.keeps' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms RadixStars.keeps
/-- info: 'RadixStars.can_give' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms RadixStars.can_give
/-- info: 'RadixStars.no_view_leak' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms RadixStars.no_view_leak
