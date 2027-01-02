import Members
import Invites
import Releases
open Ui

/-! # All that an owner does to a page itself, whatever app it runs: who is on it, who may join, and which version of the app it is -/

namespace Owner

structure State where
  people : Members.State
  invites : Invites.State
  release : Releases.State
inductive Command
  | people (c : Members.Command)
  | invites (c : Invites.Command)
  | release (c : Releases.Command)

/-- `also`: what else somebody loses who is removed from this page. -/
def means (also : List Field) (s : State) (me : String) : Command → Option Sentence
  | .people c => Members.means also s.people me c
  | .invites c => Invites.means s.invites me c
  | .release c => Releases.means s.release me c
def acts (also : List Field) : Acts where
  State := State
  Command := Command
  means := fun s me => means also s me.who

def titles : List String := Members.titles ++ Invites.titles ++ Releases.titles
theorem titled {also : List Field} {s : State} {me : String} {c : Command} {w : Sentence} (h : means also s me c = some w) : w.title ∈ titles := by
  cases c
  · exact List.mem_append_left _ (List.mem_append_left _ (Members.titled h))
  · exact List.mem_append_left _ (List.mem_append_right _ (Invites.titled (me := me) h))
  · exact List.mem_append_right _ (Releases.titled (me := me) h)

private theorem apart {a b : List String} {t : String} (no : ∀ x ∈ a, x ∉ b) (ha : t ∈ a) (hb : t ∈ b) : False := no t ha hb
/-- **Same words, same act**, for all of them: no words of one part are words of another. -/
theorem same_effect (also : List Field) : (acts also).SameEffect := by
  intro s me c₁ c₂ w h₁ h₂
  cases c₁ <;> cases c₂
  · exact congrArg _ (Members.same_effect also s.people me _ _ w h₁ h₂)
  · exact (apart (by decide) (Members.titled h₁) (Invites.titled (me := me.who) h₂)).elim
  · exact (apart (by decide) (Members.titled h₁) (Releases.titled (me := me.who) h₂)).elim
  · exact (apart (by decide) (Members.titled h₂) (Invites.titled (me := me.who) h₁)).elim
  · exact congrArg _ (Invites.same_effect s.invites me _ _ w h₁ h₂)
  · exact (apart (by decide) (Invites.titled (me := me.who) h₁) (Releases.titled (me := me.who) h₂)).elim
  · exact (apart (by decide) (Members.titled h₂) (Releases.titled (me := me.who) h₁)).elim
  · exact (apart (by decide) (Invites.titled (me := me.who) h₂) (Releases.titled (me := me.who) h₁)).elim
  · exact congrArg _ (Releases.same_effect s.release me _ _ w h₁ h₂)

/-- **Nobody does any of it who may not.** -/
theorem only_admin {also : List Field} {s : State} {me : String} {c : Command} {w : Sentence} (h : means also s me c = some w) :
    s.people.admin = true ∨ s.invites.admin = true ∨ s.release.admin = true := by
  cases c
  · exact .inl (Members.only_admin h).1
  · exact .inr (.inl (Invites.only_admin (me := me) h))
  · exact .inr (.inr (Releases.only_admin (me := me) h))

structure Model where
  people : Members.Model := {}
  invites : Invites.Model := {}
  release : Releases.Model := {}
inductive Happens
  | people (it : Members.Happens)
  | invites (it : Invites.Happens)
  | release (it : Releases.Happens)

def app (also : List Field) : App (acts also) where
  Model := Model
  Happens := Happens
  start := {}
  next k m
    | .people e => { m with people := (Members.app also).next ⟨k.state.people, k.me⟩ m.people e }
    | .invites e => { m with invites := Invites.app.next ⟨k.state.invites, k.me⟩ m.invites e }
    | .release e => { m with release := Releases.app.next ⟨k.state.release, k.me⟩ m.release e }
  answered m c why := match c with
    | .people c => { m with people := (Members.app also).answered m.people c why }
    | .invites c => { m with invites := Invites.app.answered m.invites c why }
    | .release c => { m with release := Releases.app.answered m.release c why }
  view k m := .both (.named "release" ((Releases.app.view ⟨k.state.release, k.me⟩ m.release).map .release .release))
    (.both (.named "people" (((Members.app also).view ⟨k.state.people, k.me⟩ m.people).map .people .people))
      (.named "invites" ((Invites.app.view ⟨k.state.invites, k.me⟩ m.invites).map .invites .invites)))

theorem silent (also : List Field) : (app also).Quiet := fun k m => by
  have r := Releases.silent ⟨k.state.release, k.me⟩ m.release
  have p := Members.silent also ⟨k.state.people, k.me⟩ m.people
  have i := Invites.silent ⟨k.state.invites, k.me⟩ m.invites
  exact ⟨List.append_eq_nil_iff.mpr ⟨(View.map_links _).trans r.1, List.append_eq_nil_iff.mpr ⟨(View.map_links _).trans p.1, (View.map_links _).trans i.1⟩⟩,
    List.append_eq_nil_iff.mpr ⟨(View.map_fetches _).trans r.2, List.append_eq_nil_iff.mpr ⟨(View.map_fetches _).trans p.2, (View.map_fetches _).trans i.2⟩⟩⟩

/-! ## Beside an app over a topic alone -/

inductive Nothing
  | nothing
inductive Never
/-- The ledger of a page that has none: nothing can go there. -/
def none : Signed where
  State := Nothing
  Command := Never
  means _ _ c := nomatch c
  langs := []
  bytes _ c _ := nomatch c
def silence : App (none : World) where
  Model := Nothing
  Happens := Never
  start := .nothing
  next _ m _ := m
  view _ _ := .nothing

/-- What a page is about whose topic has these rules, with all that its owner does to the page itself. -/
def beside (r : Rules) : Together := ⟨none, r, acts []⟩
/-- **Same words, same effect** for both, if it is so for the topic. -/
theorem beside_same_effect {r : Rules} (same : r.SameEffect) : (beside r).SameEffect := ⟨fun _ _ c => (nomatch c), same, same_effect []⟩
/-- The app, and under it what only an administrator sees. -/
def under {r : Rules} (p : App (r : World)) : App (beside r : World) := .together (t := beside r) silence p (app []) fun _ _ => [.topic, .log]
theorem under_silent {r : Rules} {p : App (r : World)} (quiet : p.Quiet) : (under p).Quiet :=
  App.Quiet.together (t := beside r) (l := silence) (fun _ _ => ⟨rfl, rfl⟩) quiet (silent [])
/-- **What anybody has the app write is still what the app itself has for it:** nothing of the owner's part ever writes to the topic. -/
theorem under_did {r : Rules} {p : App (r : World)} {k : Known (beside r : World)} {m : (under p).Model} {words : List String} {kind : PlaceKind} {c : r.Command} {after}
    (did : ((under p).view k m).Did words (.send kind (.topic c) after)) : ∃ after, (p.view ⟨k.state.topic, k.me.of r.langs⟩ m.topic).Did words (.send kind c after) :=
  (App.together_did (t := beside r) did).2

end Owner
/-- info: 'Owner.same_effect' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms Owner.same_effect
/-- info: 'Owner.silent' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms Owner.silent
