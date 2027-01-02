import Ui
open Ui

/-! # An owner lets a new version of the page's app take the place of the one that runs, and with it, it may be, other words for what it does -/

namespace Releases

/-- A version that somebody handed in. The log runs it once an owner lets it in, and only if its proof holds. -/
structure Waiting where
  /-- The number of what was handed in: the app with its proof, by the hash of all of it. -/
  release : String
  /-- The number of what it is held to: the words that its owner has for each command, and what it promises. -/
  words : String
  by_ : String
  /-- What they call themselves, so it may be anything. -/
  name : String
  /-- Whether that is something else than what the page is held to now. This device compared the two. -/
  changes : Bool
structure State where
  /-- Whoever looks at it may say which app the page runs. -/
  admin : Bool
  /-- The number of the version that runs. -/
  now : String
  waits : Option Waiting
inductive Command
  | take (release words : String)
  | leave (release : String)

def Waiting.called (v : Waiting) : String := if v.name ≠ "" ∧ safeText v.name = true then v.name else "Somebody without a name that can be shown"
def same_ : String := "The same as now. Its proof has to hold for them"
def other_ : String := "Others than now. What its buttons and sheets say, and what is done then, goes by this version\u2019s own words from then on"

def taking (now : String) (v : Waiting) : Sentence :=
  ⟨.sheet, "Let a new version of this page\u2019s app in", [⟨"Its number", v.release⟩, ⟨"In place of number", now⟩, ⟨"Handed in by", v.called⟩, ⟨"Their number", v.by_⟩, ⟨"What its words mean", if v.changes then other_ else same_⟩]
    ++ (if v.changes then [⟨"The number of its words", v.words⟩] else []), some "Let it in"⟩
def leaving (v : Waiting) : Sentence :=
  ⟨.sheet, "Turn a new version of this page\u2019s app down", [⟨"Its number", v.release⟩, ⟨"Handed in by", v.called⟩, ⟨"What it does", "The page stays as it is"⟩], some "Turn it down"⟩
def means (s : State) (_ : String) : Command → Option Sentence
  | .take release words => if s.admin = true then (s.waits.filter fun v => v.release = release && v.words = words).map (taking s.now) else none
  | .leave release => if s.admin = true then (s.waits.filter fun v => v.release = release).map leaving else none

def acts : Acts where
  State := State
  Command := Command
  means := fun s me => means s me.who

def titles : List String := ["Let a new version of this page\u2019s app in", "Turn a new version of this page\u2019s app down"]
theorem titled {s : State} {me : String} {c : Command} {w : Sentence} (h : means s me c = some w) : w.title ∈ titles := by
  cases c <;> simp only [means] at h <;> split at h <;> try cases h
  all_goals
    obtain ⟨p, _, rfl⟩ := Option.map_eq_some_iff.mp h
    simp [taking, leaving, titles]

/-- **Only somebody who may, and only the version that waits**, held to what it was handed in with. -/
theorem only_waiting {s : State} {me : String} {release words : String} {w : Sentence} (h : means s me (.take release words) = some w) :
    s.admin = true ∧ ∃ v, s.waits = some v ∧ v.release = release ∧ v.words = words ∧ w = taking s.now v := by
  simp only [means] at h
  split at h
  · rename_i may
    obtain ⟨v, is, rfl⟩ := Option.map_eq_some_iff.mp h
    obtain ⟨there, fits⟩ := Option.filter_eq_some_iff.mp is
    simp only [Bool.and_eq_true, decide_eq_true_eq] at fits
    exact ⟨may, v, there, fits.1, fits.2, rfl⟩
  · cases h
theorem only_admin {s : State} {me : String} {c : Command} {w : Sentence} (h : means s me c = some w) : s.admin = true := by
  cases c <;> simp only [means] at h <;> split at h <;> first | assumption | cases h

/-- **The sheet has the number of what is let in on it. If its words are others than now it says so, and has their number too.** -/
theorem says_which {s : State} {me : String} {release words : String} {w : Sentence} (h : means s me (.take release words) = some w) :
    ⟨"Its number", release⟩ ∈ w.fields ∧ ∃ v, s.waits = some v ∧
      if v.changes then ⟨"What its words mean", other_⟩ ∈ w.fields ∧ ⟨"The number of its words", words⟩ ∈ w.fields else ⟨"What its words mean", same_⟩ ∈ w.fields := by
  obtain ⟨_, v, there, rfl, rfl, rfl⟩ := only_waiting h
  refine ⟨by simp [taking], v, there, ?_⟩
  cases is : v.changes <;> simp [taking, is]

/-- **Same words, same act.** -/
theorem same_effect : acts.SameEffect := by
  intro s me c₁ c₂ w h₁ h₂
  cases c₁ <;> cases c₂ <;> simp only [acts, means] at h₁ h₂ <;> split at h₁ <;> (try contradiction) <;> split at h₂ <;> (try contradiction)
  all_goals
    obtain ⟨v, is, rfl⟩ := Option.map_eq_some_iff.mp h₁
    obtain ⟨u, there, e⟩ := Option.map_eq_some_iff.mp h₂
    obtain ⟨a, x⟩ := Option.filter_eq_some_iff.mp is
    obtain ⟨b, y⟩ := Option.filter_eq_some_iff.mp there
    simp only [Bool.and_eq_true, decide_eq_true_eq] at x y
    cases a.symm.trans b
  · rw [← x.1, ← x.2, ← y.1, ← y.2]
  · exact absurd (congrArg Sentence.title e) (by simp [taking, leaving])
  · exact absurd (congrArg Sentence.title e) (by simp [taking, leaving])
  · rw [← x, ← y]

structure Model where
  busy : Bool := false
  trouble : Option String := none
inductive Happens
  | sending

def view (k : Known acts) (m : Model) : View Happens Command :=
  match k.state.waits with
  | none => .nothing
  | some v => .when k.state.admin <Container maxWidth="sm" sx={{py: 3}}>
    <Card variant="outlined">
      <CardHeader title="A new version of this page waits for you" subheader={"Handed in by " ++ v.called}/>
      <CardContent><Stack spacing={1}>
        <Typography>{if v.changes then "What its buttons and sheets mean is other than now." else "What its buttons and sheets mean stays as it is."}</Typography>
        <Typography>Compare its number with the one that whoever made it tells you.</Typography>
        {.when m.trouble.isSome <Alert severity="error"><AlertTitle>Not done</AlertTitle>{m.trouble.getD ""}</Alert>}
      </Stack></CardContent>
      <CardActions><Button variant="contained" disabled={m.busy} sendSheet={Command.take v.release v.words} after={.sending}>See what it is</Button>
        <Button disabled={m.busy} sendSheet={Command.leave v.release} after={.sending}>Turn it down</Button></CardActions>
    </Card>
  </Container>

def app : App acts where
  Model := Model
  Happens := Happens
  start := {}
  next _ _ | .sending => { busy := true }
  answered _ _ why := { trouble := why }
  view := view

theorem silent : app.Quiet := fun k m => by
  show (view k m).links = [] ∧ (view k m).fetches = []
  unfold view
  cases k.state.waits
  · simp [ui]
  · cases k.state.admin <;> cases m.trouble <;> simp [ui, View.when]

/-! It says something: what waits can be let in or turned down, and no other. -/
section
private def s : State := ⟨true, "0a", some ⟨"1b", "2c", "bob", "Bea", false⟩⟩
private def t : State := { s with waits := some ⟨"1b", "2c", "bob", "", true⟩ }
example : (means s "ann" (.take "1b" "2c")).map (·.fields.map (·.value)) = some ["1b", "0a", "Bea", "bob", same_] := by decide +kernel
example : (means t "ann" (.take "1b" "2c")).map (·.fields.map (·.value)) = some ["1b", "0a", "Somebody without a name that can be shown", "bob", other_, "2c"] := by decide +kernel
example : (means s "ann" (.leave "1b")).isSome = true := by decide +kernel
example : [means s "ann" (.take "1c" "2c"), means s "ann" (.take "1b" "2d"), means { s with admin := false } "ann" (.take "1b" "2c"), means { s with waits := none } "ann" (.take "1b" "2c"), means s "ann" (.leave "1c")]
    = [none, none, none, none, none] := by decide +kernel
end

end Releases
/-- info: 'Releases.same_effect' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms Releases.same_effect
/-- info: 'Releases.says_which' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms Releases.says_which
