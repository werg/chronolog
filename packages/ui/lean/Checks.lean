import Board
open Ui

/-! What is proved says something: the Guard enforces `means` for any app, preconditions catch post-click races,
    open modals mask background elements, and all theorems use only Lean's three standard axioms. -/

namespace Checks
open Board

def known : Known rules := ⟨⟨[⟨"a", "Write the plan", "", "todo", "ann"⟩]⟩, ⟨"ann", "en"⟩⟩

example : (rules.apply ⟨[]⟩ ⟨"d", "ann", "a", 0⟩ (.add "Write the plan" "todo")).toOption.map (·.tasks.map (·.title)) = some ["Write the plan"] := by decide
example : (rules.apply known.state ⟨"d", "bob", "b", 0⟩ (.remove "a" "Write the plan")).toOption.isNone := by decide
example : (rules.apply known.state ⟨"d", "ann", "b", 0⟩ (.remove "a" "Write the plan")).toOption.isSome := by decide
/-- Post-click race: if Bob rewrote "Write the plan" to "Contract for Monday", Ann's delete of "Write the plan" is refused. -/
example : (rules.apply ⟨[⟨"a", "Contract for Monday", "", "todo", "ann"⟩]⟩ ⟨"d", "ann", "b", 0⟩ (.remove "a" "Write the plan")).toOption.isNone := by decide
example : (rules.apply known.state ⟨"d", "bob", "b", 0⟩ (.move "a" "Write the plan" "nowhere")).toOption.isNone := by decide

/-- Modal masking: when `editView` (`<Drawer open>`) is open, the background board's "Tasks" heading is masked from `View.Says`. -/
example : ¬(view known { editing := some ⟨⟨"a", "Write the plan", "", "todo", "ann"⟩, "Write the plan", ""⟩ }).Says "Tasks" := by
  intro h
  simp [view, editView, Draft.fresh, View.when, boardView, cardView, View.all, ui, known, State.find, Model.found, lanes, words, english, labels] at h

set_option linter.unusedSimpArgs false in
/-- Somebody can drop a card, and the Guard checks `means` and accepts it. -/
theorem dropped : (view known {}).Did ["Write the plan", "Done"] (.send .action (.move "a" "Write the plan" "done") (some .cleared)) := by
  shown [view, boardView, cardView, Model.found, known, View.all, View.hasModal, words, english, labels]
  exact Or.inl ⟨"a", "done", ["Write the plan"], ⟨⟨"todo", "To do"⟩, by simp [lanes, words, english], _, ⟨rfl, rfl⟩, rfl, rfl⟩, ["Done"], ⟨⟨"done", "Done"⟩, by simp [lanes, words, english], rfl, rfl⟩, rfl, by decide⟩

/-- **Somebody's hand on one card can't change another.** The form shows "Old draft", its button says "Save", and an app would send what it likes of the other card with it. -/
def two : State := ⟨[⟨"a", "Old draft", "", "todo", "ann"⟩, ⟨"b", "Contract for Monday", "", "todo", "bob"⟩]⟩
def saved (c : Command) (r : Read) : Option (List String) := (means english two "ann" c).map (·.unread r)
example : saved (.write "b" "Contract for Monday" "" "gone" "") (.form ["Save"] [⟨"Title", "Old draft"⟩, ⟨"Notes", ""⟩] ["Edit card: Old draft"]) = some ["Edit card: Contract for Monday", "Title", "Title"] := by decide
/-- Nor can it leave out what they typed, or send it with something else. -/
example : saved (.write "a" "Old draft" "" "New" "") (.form ["Save"] [⟨"Title", "New"⟩, ⟨"Notes", "Call Bea first"⟩] ["Edit card: Old draft"]) = some ["Notes", "Notes"] := by decide
example : saved (.write "a" "Old draft" "" "New" "Call Bea first") (.form ["Save"] [⟨"Title", "New"⟩, ⟨"Notes", "Call Bea first"⟩] ["Edit card: Old draft"]) = some [] := by decide

/-- **Two cards of one name are told apart on a sheet**, and no place on the page sends for either of them. -/
def twins : State := ⟨[⟨"a", "Old draft", "The first", "todo", "ann"⟩, ⟨"b", "Old draft", "", "done", "ann"⟩]⟩
example : (means english twins "ann" (.remove "a" "Old draft")).map (fun s => (s.kind, s.sheet, s.unread (.place ["Remove Old draft"]))) =
    some (.sheet, ["Remove card", "Card", "Old draft", "In", "To do", "Its notes", "The first", "Its number", "a", "Remove"], ["Remove card"]) := by decide

/-- A name that joins letters or emoji is fine, and nothing that nobody would see. -/
example : [safeText "👩\u200d💻 “ship it”", safeText "Old\u200d draft", safeText "\u202etfard dlO", safeText "two\nlines", safeLines "two\nlines"] = [true, false, false, false, true] := by decide

example : (safeText "👩\u200d💻 “ship it”" && safeLines "two\nlines") = true := by simp only [safeText, safeLines, safeLit, Bool.and_self]
set_option linter.unusedSimpArgs false in
example : safeText "two\nlines" = false := by
  fail_if_success (simp only [safeText, safeLit]; done)
  decide

/-- Even an app that tries to send a disallowed command (removing Bob's card) is stopped by the Guard's `means` check. -/
example : rules.means known.state ⟨"bob", "en"⟩ (.remove "a" "Write the plan") = none := by decide
/-- Bob is told why, and Ann, who can remove it, is told nothing. Nor is a reason shown that has something hidden in it. -/
example : rules.refusal known.state ⟨"bob", "en"⟩ (.remove "a" "Write the plan") = some notYours := by decide +kernel
example : rules.refusal known.state ⟨"ann", "en"⟩ (.remove "a" "Write the plan") = none := by decide +kernel
example : World.refusal { State := Unit, Command := Unit, means := fun _ _ _ => none, why := fun _ _ _ => some "\u202e00.05 evah uoY" } () ⟨"ann", "en"⟩ () = none := by decide +kernel

/-! Somebody who reads German has all of it in German, and nothing goes out over words of two languages. -/
def ann : Reader := ⟨"ann", "de"⟩
example : (rules.means known.state ann (.remove "a" "Write the plan")).map (·.title) = some "Entfernen: Write the plan" := by decide +kernel
example : rules.refusal known.state ⟨"bob", "de"⟩ (.remove "a" "Write the plan") = some german.notYours := by decide +kernel
def savedInGerman (r : Read) : Option (List String) := (rules.means two ann (.write "a" "Old draft" "" "New" "")).map (·.unread r)
example : savedInGerman (.form ["Speichern"] [⟨"Titel", "New"⟩, ⟨"Notizen", ""⟩] ["Karte bearbeiten: Old draft"]) = some [] := by decide +kernel
example : savedInGerman (.form ["Speichern"] [⟨"Title", "New"⟩, ⟨"Notes", ""⟩] ["Karte bearbeiten: Old draft"]) = some ["Titel", "Notizen", "Title", "Notes"] := by decide +kernel
example : savedInGerman (.form ["Save"] [⟨"Titel", "New"⟩, ⟨"Notizen", ""⟩] ["Karte bearbeiten: Old draft"]) = some ["Speichern"] := by decide +kernel
/-- On a page of several parts, each says what it says in a language that it has, and that it does: here the owner's acts have none but English. -/
def page : Together := ⟨{ State := Unit, Command := Unit, means := fun _ _ _ => none, bytes := fun _ _ _ => none, langs := [] }, rules, { State := Unit, Command := Unit, means := fun _ me _ => some { title := "Let in (" ++ me.lang ++ ")" } }⟩
def here : Each Unit State Unit := ⟨(), known.state, ()⟩
def removes (title : String) : One Unit Command Unit := .topic (.remove "a" title)
def letsIn : One Unit Command Unit := .log ()
example : page.toWorld.langs = ["en", "de", "en"] := rfl
example : [page.toWorld.lang ann (removes ""), page.toWorld.lang ann letsIn] = ["de", "en"] := by decide +kernel
example : ((page.toWorld.means here ann letsIn).map (·.title), (page.toWorld.means here ann (removes "Write the plan")).map (·.title)) =
    (some "Let in (en)", some "Entfernen: Write the plan") := by decide +kernel

/-! One app over several of a kind: the smallest program elsewhere, which takes numbers, and an app that gives it one. -/
def till : Signed where
  State := Nat
  Command := Nat
  means has _ n := if n ≤ has then some { title := "Give " ++ n.repr } else none
  why has _ _ := some ("You have " ++ has.repr)
  bytes has n once := some (⟨#[has.toUInt8, n.toUInt8]⟩ ++ once)
def giving : App till where
  Model := Nat
  Happens := Unit
  start := 0
  next _ m _ := m + 1
  view _ _ := .el "Button" {} [.sendHere "onClick" .action (3 : Nat) (some ())] .nothing
def shops : List (At Nat) := [⟨"Club", "ann", 5⟩, ⟨"Shop", "ann", 2⟩]
def says (all : List (At Nat)) (name : String) (n : Nat) : Option Sentence := till.many.means all ⟨"", "en"⟩ (⟨name, n⟩ : To Nat)
/-- It says which one it is for, and the bytes come of that one. -/
example : (says shops "Club" 3).map (·.title) = some "Club: Give 3" := by decide
example : (till.many.bytes shops (⟨"Club", (3 : Nat)⟩ : To Nat) .empty).map (·.data) = some #[5, 3] := by decide
/-- What one of them can't do, nothing goes out for, though another could. The same if two have one name, if there is none, or if a name could be taken for words. -/
example : [says shops "Shop" 3, says (shops ++ shops) "Club" 3, says shops "Bank" 3, says [⟨"Club: Give 1, or", "ann", 5⟩] "Club: Give 1, or" 3].map Option.isNone = [true, true, true, true] := by decide
/-- Why not is said by the one that it is for, and only where that one is what refuses: not where it can be sent, where there is none, or where the name is at fault. -/
def whyNot (all : List (At Nat)) (name : String) (n : Nat) : Option String := till.many.toWorld.refusal all ⟨"", "en"⟩ (⟨name, n⟩ : To Nat)
example : [whyNot shops "Shop" 3, whyNot shops "Club" 3, whyNot shops "Bank" 3, whyNot [⟨"Club: Give 1, or", "ann", 2⟩] "Club: Give 1, or" 3] = [some "You have 2", none, none, none] := by decide +kernel
/-- A command of a form has more to it than a button says, so it stands on a sheet under the name. -/
example : (Sentence.on "Club" { kind := .form, title := "Offer", fields := [⟨"What", "a"⟩] }).sheet = ["Club: Offer", "What", "a", "Club: Offer"] := by decide
/-- What is kept for one of them is that one's alone. -/
def pressed : List (To Nat) := giving.many.next ⟨shops, ⟨"", "en"⟩⟩ giving.many.start (⟨"Club", ()⟩ : To Unit)
example : [To.of 0 pressed "Club", To.of 0 pressed "Shop"] = [1, 0] := by decide
theorem till_plain : till.Plain := by
  intro s me c w h
  simp only [till] at h; split at h <;> cases h
  exact .inr ⟨rfl, rfl⟩
/-- It can be pressed, and is for the one under whose name it stands. -/
example : ∃ tr sent m, Guard.Run giving.many tr sent ⟨shops, ⟨"", "en"⟩⟩ m ∧ (sent.filterMap (App.manySent "Club")).length = 1 ∧ (sent.filterMap (App.manySent "Shop")).length = 0 := by
  have start := Guard.Run.start (p := giving.many) ⟨shops, ⟨"", "en"⟩⟩
  have did : (giving.many.view ⟨shops, ⟨"", "en"⟩⟩ giving.many.start).Did [] (.send .action (⟨"Club", (3 : Nat)⟩ : To Nat) (some (⟨"Club", ()⟩ : To Unit))) := by
    refine .inl ⟨.inr ⟨.inl ⟨rfl, _, List.mem_cons_self, ?_⟩, .inl rfl⟩, .inl rfl⟩
    exact ⟨rfl, rfl⟩
  exact ⟨_, _, _, .didSend (read := .place ["Club: Give 3"]) (sentence := { title := "Club: Give 3" }) start did (by decide) (by decide), rfl, rfl⟩

end Checks

/-- info: 'Ui.App.many_part' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms Ui.App.many_part
/-- info: 'Ui.App.together_ledger' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms Ui.App.together_ledger
/-- info: 'Ui.App.Part.run' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms Ui.App.Part.run
/-- info: 'Ui.Signed.many_same_effect' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms Ui.Signed.many_same_effect

/-- info: 'Board.keeps' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms Board.keeps
/-- info: 'Board.same_effect' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms Board.same_effect
/-- info: 'Board.in_order' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms Board.in_order
/-- info: 'Ui.Guard.always_means' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms Ui.Guard.always_means
/-- info: 'Ui.Guard.always_read' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms Ui.Guard.always_read
/-- info: 'Ui.Guard.same_words_same_effect' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms Ui.Guard.same_words_same_effect
