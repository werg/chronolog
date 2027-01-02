import Members
open Ui Members

/-! # An owner invites people to a page by a link, and takes it back -/

namespace Invites

/-- How many can join with one link. -/
inductive Uses
  | one
  | ten
  | hundred
  deriving DecidableEq
def Uses.all : List Uses := [.one, .ten, .hundred]
def Uses.called : Uses → String
  | .one => "One person"
  | .ten => "10 people"
  | .hundred => "100 people"
def Uses.words : Uses → String
  | .one => "Whoever has the link, and only the first who does"
  | .ten => "Whoever has the link, the first 10 who do"
  | .hundred => "Whoever has the link, the first 100 who do"
/-- And for how long. -/
inductive Days
  | day
  | week
  | month
  deriving DecidableEq
def Days.all : List Days := [.day, .week, .month]
def Days.called : Days → String
  | .day => "1 day"
  | .week => "7 days"
  | .month => "30 days"
theorem Uses.words_inj {a b : Uses} (h : a.words = b.words) : a = b := by cases a <;> cases b <;> first | rfl | exact absurd h (by decide)
theorem Days.called_inj {a b : Days} (h : a.called = b.called) : a = b := by cases a <;> cases b <;> first | rfl | exact absurd h (by decide)

/-- An invitation that somebody can still join with. What it is joined with, the log doesn't say. -/
structure Invitation where
  id : String
  role : Role
  /-- How many can join with it, and how many did. -/
  uses : Nat
  used : Nat
  /-- Until it ends, begun ones too. -/
  days : Nat
structure State where
  /-- Whoever looks at it may invite people. -/
  admin : Bool
  there : List Invitation
  /-- The link of the last invitation, which people join with. Only the device that made it has it, and only until its page is closed. -/
  made : Option String := none
inductive Command
  | invite (role : Role) (uses : Uses) (days : Days)
  | withdraw (id : String)

def inviting (role : Role) (uses : Uses) (days : Days) : Sentence :=
  ⟨.sheet, "Invite to this page", [⟨"Who can join with it", uses.words⟩, ⟨"What they may do here", role.may⟩, ⟨"For how long", days.called⟩,
    ⟨"The link", "Only you are shown it, and whoever you give it to can pass it on"⟩], some "Make the link"⟩
def withdrawing (i : Invitation) (id : String) : Sentence :=
  ⟨.sheet, "Take back an invitation", [⟨"Its number", id⟩, ⟨"What people may do who join with it", i.role.may⟩, ⟨"What it does", "Nobody can join with it any more. Whoever has already, stays"⟩], some "Take it back"⟩
def means (s : State) (_ : String) : Command → Option Sentence
  | .invite role uses days => if s.admin = true then some (inviting role uses days) else none
  | .withdraw id => if s.admin = true then (s.there.find? (·.id = id)).map (withdrawing · id) else none

def acts : Acts where
  State := State
  Command := Command
  means := fun s me => means s me.who

def titles : List String := ["Invite to this page", "Take back an invitation"]
theorem titled {s : State} {me : String} {c : Command} {w : Sentence} (h : means s me c = some w) : w.title ∈ titles := by
  cases c <;> simp only [means] at h <;> split at h <;> try cases h
  · simp [inviting, titles]
  · obtain ⟨p, _, rfl⟩ := Option.map_eq_some_iff.mp h
    simp [withdrawing, titles]

/-- **Same words, same act:** who can join with it, what they may do and for how long all stand there, and which one is taken back. -/
theorem same_effect : acts.SameEffect := by
  intro s me c₁ c₂ w h₁ h₂
  cases c₁ <;> cases c₂ <;> simp only [acts, means] at h₁ h₂ <;> split at h₁ <;> (try contradiction) <;> split at h₂ <;> (try contradiction)
  · cases h₁
    simp only [inviting, Option.some.injEq, Sentence.mk.injEq, List.cons.injEq, Field.mk.injEq, true_and, and_true] at h₂
    obtain ⟨u, r, d⟩ := h₂
    rw [Uses.words_inj u, Role.may_inj r, Days.called_inj d]
  · cases h₁
    obtain ⟨_, _, e⟩ := Option.map_eq_some_iff.mp h₂
    exact absurd (congrArg Sentence.title e) (by simp [withdrawing, inviting])
  · cases h₂
    obtain ⟨_, _, e⟩ := Option.map_eq_some_iff.mp h₁
    exact absurd (congrArg Sentence.title e) (by simp [withdrawing, inviting])
  · obtain ⟨p, _, rfl⟩ := Option.map_eq_some_iff.mp h₁
    obtain ⟨q, _, e⟩ := Option.map_eq_some_iff.mp h₂
    simp only [withdrawing, Sentence.mk.injEq, List.cons.injEq, Field.mk.injEq, true_and, and_true] at e
    rw [e.1]

/-- **Only somebody who may.** -/
theorem only_admin {s : State} {me : String} {c : Command} {w : Sentence} (h : means s me c = some w) : s.admin = true := by
  cases c <;> simp only [means] at h <;> split at h <;> first | assumption | cases h
/-- **The sheet says who can join with it and what they may do then.** -/
theorem says_who {s : State} {me : String} {role : Role} {uses : Uses} {days : Days} {w : Sentence} (h : means s me (.invite role uses days) = some w) :
    ⟨"Who can join with it", uses.words⟩ ∈ w.fields ∧ ⟨"What they may do here", role.may⟩ ∈ w.fields ∧ ⟨"For how long", days.called⟩ ∈ w.fields := by
  simp only [means] at h
  split at h <;> cases h
  simp [inviting]
/-- **A link is in no sentence, and changes none.** So it goes into nothing that is sent. That it goes nowhere by itself either is `silent`. -/
theorem link_stays (s : State) (me : String) (c : Command) (l : Option String) : means { s with made := l } me c = means s me c := by cases c <;> rfl

structure Model where
  role : Role := .writer
  uses : Uses := .one
  days : Days := .week
  trouble : Option String := none
inductive Happens
  | role (it : String)
  | uses (it : String)
  | days (it : String)
  | sending

def next (_ : Known acts) (m : Model) : Happens → Model
  | .role s => { m with role := (Role.named s).getD m.role }
  | .uses s => { m with uses := (Uses.all.find? (·.called = s)).getD m.uses }
  | .days s => { m with days := (Days.all.find? (·.called = s)).getD m.days }
  | .sending => { m with trouble := none }

def Invitation.says (i : Invitation) : String :=
  toString i.used ++ " of " ++ toString i.uses ++ " joined, ends in " ++ toString i.days ++ (if i.days = 1 then " day" else " days")

def view (k : Known acts) (m : Model) : View Happens Command :=
  .when k.state.admin <Container maxWidth="sm" sx={{py: 3}}>
    <Card variant="outlined">
      <CardHeader title="Invite people" subheader="Whoever has the link can join with it"/>
      <CardContent><Stack spacing={2}>
        <Select fullWidth label="They" value={m.role.called} onChange={.role}>{.each Role.all (·.called) fun r => <MenuItem value={r.called}>{r.called}</MenuItem>}</Select>
        <Select fullWidth label="For" value={m.uses.called} onChange={.uses}>{.each Uses.all (·.called) fun u => <MenuItem value={u.called}>{u.called}</MenuItem>}</Select>
        <Select fullWidth label="Ends after" value={m.days.called} onChange={.days}>{.each Days.all (·.called) fun d => <MenuItem value={d.called}>{d.called}</MenuItem>}</Select>
        {.when m.trouble.isSome <Alert severity="error"><AlertTitle>Not done</AlertTitle>{m.trouble.getD ""}</Alert>}
        {.when k.state.made.isSome <Alert severity="success"><AlertTitle>Copy this link and give it to them</AlertTitle>It is shown only here, and only until you close this page</Alert>}
        {.when k.state.made.isSome <TextField label="Invitation link" value={k.state.made.getD ""} fullWidth={true}/>}
      </Stack></CardContent>
      <CardActions><Button variant="contained" sendSheet={Command.invite m.role m.uses m.days} after={.sending}>Invite</Button></CardActions>
      <List>{.each k.state.there (·.id) fun i =>
        <ListItem><ListItemText primary={i.role.called} secondary={i.says}/>
          <Button size="small" sendSheet={Command.withdraw i.id} after={.sending}>Take back</Button></ListItem>}</List>
    </Card>
  </Container>

def app : App acts where
  Model := Model
  Happens := Happens
  start := {}
  next := next
  answered m _ why := { m with trouble := why }
  view := view

theorem silent : app.Quiet := fun k m => by
  show (view k m).links = [] ∧ (view k m).fetches = []
  unfold view
  cases k.state.admin <;> cases m.trouble <;> cases k.state.made <;> simp [ui, View.when, View.each]

/-! It says something: an administrator can invite and take it back, and nobody else. -/
section
private def s : State := ⟨true, [⟨"17", .writer, 1, 0, 7⟩], some "https://a.example/#invite=00"⟩
example : (means s "ann" (.invite .reader .ten .day)).map (·.fields.map (·.value)) =
  some ["Whoever has the link, the first 10 who do", "Only read", "1 day", "Only you are shown it, and whoever you give it to can pass it on"] := by decide +kernel
example : (means s "ann" (.withdraw "17")).map (·.fields.map (·.value) |>.take 2) = some ["17", "Read and write"] := by decide +kernel
example : [means s "ann" (.withdraw "18"), means { s with admin := false } "ann" (.withdraw "17"), means { s with admin := false } "ann" (.invite .reader .one .day)] = [none, none, none] := by decide +kernel
end

end Invites
/-- info: 'Invites.same_effect' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms Invites.same_effect
/-- info: 'Invites.silent' depends on axioms: [propext, Quot.sound] -/
#guard_msgs in #print axioms Invites.silent
