import Ui
open Ui

/-! # Who is on a page: an owner removes somebody from it, or changes what they may do -/

namespace Members

/-- What somebody may do on a page. -/
inductive Role
  | administrator
  | writer
  | reader
  deriving DecidableEq
def Role.all : List Role := [.administrator, .writer, .reader]
/-- The word for it on a button or in a list. -/
def Role.called : Role → String
  | .administrator => "Administrator"
  | .writer => "Can edit"
  | .reader => "Can read"
/-- And all of what it means, for a sheet. -/
def Role.may : Role → String
  | .administrator => "Read, write, let people in and out, and change which app this page runs"
  | .writer => "Read and write"
  | .reader => "Only read"
def Role.named (s : String) : Option Role := Role.all.find? (·.called = s)
/-- No two are said alike. -/
theorem Role.may_inj {a b : Role} (h : a.may = b.may) : a = b := by cases a <;> cases b <;> first | rfl | exact absurd h (by decide)

structure Person where
  /-- Their account, by which the log knows all of their devices. -/
  who : String
  /-- What they call themselves, so it may be anything. -/
  name : String
  role : Role
structure State where
  /-- Whoever looks at it may remove people and say what they may do. -/
  admin : Bool
  /-- All others that this can be done to. -/
  people : List Person
inductive Command
  /-- They are out, with all of their devices. -/
  | remove (who : String)
  /-- From now on that is what they may do, on all of their devices. -/
  | role (who : String) (to : Role)
def Command.who : Command → String
  | .remove who | .role who _ => who

/-- Nobody hides behind a name that can't be shown. -/
def Person.called (p : Person) : String := if p.name ≠ "" ∧ safeText p.name = true then p.name else "Somebody without a name that can be shown"

/-- `also`: what else they lose on this page. -/
def removing (also : List Field) (p : Person) (who : String) : Sentence :=
  ⟨.sheet, "Remove somebody from this page", ⟨"Who", p.called⟩ :: ⟨"Their number", who⟩ :: ⟨"What it does", "Their devices are out at once, and stay out until somebody lets them back in"⟩ :: also, some "Remove them"⟩
def changing (p : Person) (who : String) (to : Role) : Sentence :=
  ⟨.sheet, "Change what somebody may do here", [⟨"Who", p.called⟩, ⟨"Their number", who⟩, ⟨"So far", p.role.may⟩, ⟨"From now on", to.may⟩], some "Change it"⟩
def means (also : List Field) (s : State) (me : String) : Command → Option Sentence
  | .remove who => if s.admin = true ∧ who ≠ me then (s.people.find? (·.who = who)).map (removing also · who) else none
  | .role who to => if s.admin = true ∧ who ≠ me then (s.people.find? fun p => p.who = who && p.role ≠ to).map (changing · who to) else none

def acts (also : List Field) : Acts where
  State := State
  Command := Command
  means := fun s me => means also s me.who

/-- What the sheets of this part are called. No other part of a page has one of these. -/
def titles : List String := ["Remove somebody from this page", "Change what somebody may do here"]
theorem titled {also : List Field} {s : State} {me : String} {c : Command} {w : Sentence} (h : means also s me c = some w) : w.title ∈ titles := by
  cases c <;> simp only [means] at h <;> split at h <;> try cases h
  all_goals
    obtain ⟨p, _, rfl⟩ := Option.map_eq_some_iff.mp h
    simp [removing, changing, titles]

/-- **Same words, same act:** whose number stands there is who it is done to, and what they may do from then on stands there too. -/
theorem same_effect (also : List Field) : (acts also).SameEffect := by
  intro s me c₁ c₂ w h₁ h₂
  cases c₁ <;> cases c₂ <;> simp only [acts, means] at h₁ h₂ <;> split at h₁ <;> (try cases h₁) <;> split at h₂ <;> (try cases h₂)
  all_goals
    obtain ⟨p, _, rfl⟩ := Option.map_eq_some_iff.mp h₁
    obtain ⟨q, _, e⟩ := Option.map_eq_some_iff.mp h₂
    simp only [removing, changing, Sentence.mk.injEq, List.cons.injEq, Field.mk.injEq, true_and, and_true] at e
  · obtain ⟨_, rfl⟩ := e; rfl
  · exact absurd e.1 (by decide)
  · exact absurd e.1 (by decide)
  · obtain ⟨_, rfl, _, to⟩ := e; rw [Role.may_inj to]

/-- **Only somebody who may, only somebody who is there, and never themselves.** -/
theorem only_admin {also : List Field} {s : State} {me : String} {c : Command} {w : Sentence} (h : means also s me c = some w) :
    s.admin = true ∧ c.who ≠ me ∧ ∃ p ∈ s.people, p.who = c.who := by
  cases c <;> simp only [means] at h <;> split at h <;> try cases h
  all_goals
    rename_i ok
    obtain ⟨p, found, _⟩ := Option.map_eq_some_iff.mp h
    have is := List.find?_some found
    simp only [Bool.and_eq_true, decide_eq_true_eq] at is
    first
      | exact ⟨ok.1, ok.2, p, List.mem_of_find?_eq_some found, is⟩
      | exact ⟨ok.1, ok.2, p, List.mem_of_find?_eq_some found, is.1⟩

/-- Who may do what, as whoever looks at it knows it, themselves among them. -/
def State.roles (s : State) (me : String) : List (String × Role) := (if s.admin then [(me, .administrator)] else []) ++ s.people.map fun p => (p.who, p.role)
/-- And once it is done. -/
def Command.after (roles : List (String × Role)) : Command → List (String × Role)
  | .remove who => roles.filter (·.1 ≠ who)
  | .role who to => roles.map fun r => if r.1 = who then (who, to) else r
/-- **A page never loses its last administrator by this:** whoever does it is one, and stays one. -/
theorem an_administrator_stays {also : List Field} {s : State} {me : String} {c : Command} {w : Sentence} (h : means also s me c = some w) :
    (me, Role.administrator) ∈ c.after (s.roles me) := by
  obtain ⟨may, other, _⟩ := only_admin h
  have there : (me, Role.administrator) ∈ s.roles me := by simp [State.roles, may]
  cases c with
  | remove who => exact List.mem_filter.mpr ⟨there, by simpa [Command.who] using Ne.symm other⟩
  | role who to => exact List.mem_map.mpr ⟨_, there, ite_eq_right (Ne.symm other)⟩

/-- **Whatever somebody calls themselves, they can be removed.** -/
theorem anybody {also : List Field} {s : State} {me : String} {p : Person} (may : s.admin = true) (there : p ∈ s.people) (other : p.who ≠ me) :
    (means also s me (.remove p.who)).isSome = true := by
  simp only [means, may, true_and, ite_eq_left other, Option.isSome_map, List.find?_isSome]
  exact ⟨p, there, by simp⟩
/-- And be given any role that they don't have. -/
theorem any_role {also : List Field} {s : State} {me : String} {p : Person} {to : Role} (may : s.admin = true) (there : p ∈ s.people) (other : p.who ≠ me) (new : p.role ≠ to) :
    (means also s me (.role p.who to)).isSome = true := by
  simp only [means, may, true_and, ite_eq_left other, Option.isSome_map, List.find?_isSome]
  exact ⟨p, there, by simp [new]⟩

structure Model where
  trouble : Option String := none
inductive Happens
  | sending

/-- Nobody does this to themselves. -/
def State.others (s : State) (me : String) : List Person := s.people.filter (·.who ≠ me)
def view (also : List Field) (k : Known (acts also)) (m : Model) : View Happens Command :=
  .when (k.state.admin && !(k.state.others k.me.who).isEmpty) <Container maxWidth="sm" sx={{py: 3}}>
    <Card variant="outlined">
      <CardHeader title="Who is here" subheader="Whoever you remove is out at once"/>
      {.when m.trouble.isSome <CardContent><Alert severity="error"><AlertTitle>Not done</AlertTitle>{m.trouble.getD ""}</Alert></CardContent>}
      <List>{.each (k.state.others k.me.who) (·.who) fun p =>
        <ListItem><ListItemText primary={p.called}/>
          <Select size="small" aria-label={"What " ++ p.called ++ " may do"} value={p.role.called} sendChange={fun to => (Role.named to).map (Command.role p.who)} afterChange={fun _ => .sending}>{.each Role.all (·.called) fun r => <MenuItem value={r.called}>{r.called}</MenuItem>}</Select>
          <Button size="small" sendSheet={Command.remove p.who} after={.sending}>Remove</Button></ListItem>}</List>
    </Card>
  </Container>

def app (also : List Field) : App (acts also) where
  Model := Model
  Happens := Happens
  start := {}
  next _ m | .sending => { m with trouble := none }
  answered m _ why := { m with trouble := why }
  view := view also

theorem silent (also : List Field) : (app also).Quiet := fun k m => by
  show (view also k m).links = [] ∧ (view also k m).fetches = []
  unfold view
  cases k.state.admin && !(k.state.others k.me.who).isEmpty <;> cases m.trouble <;> simp [ui, View.when, View.each]

/-! It says something: an owner can remove somebody, whatever they are called, and give them another role, and each kind that doesn't fit is refused. -/
section
private def s : State := ⟨true, [⟨"ann", "Ada", .administrator⟩, ⟨"bob", "Bea", .writer⟩, ⟨"eve", "\u200d", .administrator⟩]⟩
example : (means [] s "ann" (.remove "bob")).map (·.fields.map (·.value)) = some ["Bea", "bob", "Their devices are out at once, and stay out until somebody lets them back in"] := by decide +kernel
example : (means [] s "ann" (.remove "eve")).map (·.fields.map (·.value) |>.head?) = some (some "Somebody without a name that can be shown") := by decide +kernel
example : (means [] s "ann" (.role "bob" .reader)).map (·.fields.map (·.value)) = some ["Bea", "bob", "Read and write", "Only read"] := by decide +kernel
example : [means [] s "ann" (.remove "ann"), means [] s "ann" (.remove "carl"), means [] { s with admin := false } "bob" (.remove "eve")] = [none, none, none] := by decide +kernel
/-- Nobody changes their own role, one that somebody has already is no change, and whoever may not do it can't. -/
example : [means [] s "ann" (.role "ann" .reader), means [] s "ann" (.role "bob" .writer), means [] s "ann" (.role "carl" .writer), means [] { s with admin := false } "bob" (.role "bob" .administrator)] = [none, none, none, none] := by decide +kernel
end

end Members
/-- info: 'Members.same_effect' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms Members.same_effect
/-- info: 'Members.anybody' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms Members.anybody
/-- info: 'Members.an_administrator_stays' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms Members.an_administrator_stays
