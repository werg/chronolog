import Board
open Ui

/-! What is proved says something: the Guard enforces `means` for any app, preconditions catch post-click races,
    open modals mask background elements, and all theorems use only Lean's three standard axioms. -/

namespace Checks
open Board

def known : Known rules := ⟨⟨[⟨"a", "Write the plan", "", "todo", "ann"⟩]⟩, "ann"⟩

example : (rules.apply ⟨[]⟩ ⟨"d", "ann", "a", 0⟩ (.add "Write the plan" "todo")).toOption.map (·.tasks.map (·.title)) = some ["Write the plan"] := by decide
example : (rules.apply known.state ⟨"d", "bob", "b", 0⟩ (.remove "a" "Write the plan")).toOption.isNone := by decide
example : (rules.apply known.state ⟨"d", "ann", "b", 0⟩ (.remove "a" "Write the plan")).toOption.isSome := by decide
/-- Post-click race: if Bob rewrote "Write the plan" to "Contract for Monday", Ann's delete of "Write the plan" is refused. -/
example : (rules.apply ⟨[⟨"a", "Contract for Monday", "", "todo", "ann"⟩]⟩ ⟨"d", "ann", "b", 0⟩ (.remove "a" "Write the plan")).toOption.isNone := by decide
example : (rules.apply known.state ⟨"d", "bob", "b", 0⟩ (.move "a" "Write the plan" "nowhere")).toOption.isNone := by decide

/-- Modal masking: when `editView` (`<Drawer open>`) is open, the background board's "Tasks" heading is masked from `View.Says`. -/
example : ¬(view known { editing := some ⟨⟨"a", "Write the plan", "", "todo", "ann"⟩, "Write the plan", ""⟩ }).Says "Tasks" := by
  intro h
  simp [view, editView, Draft.fresh, View.when, boardView, cardView, View.all, ui, known, State.find, Model.found, lanes] at h

/-- Somebody can drop a card, and the Guard checks `means` and accepts it. -/
theorem dropped : (view known {}).Did ["Write the plan", "Done"] (.send .action (.move "a" "Write the plan" "done") (some .cleared)) := by
  shown [view, boardView, cardView, Model.found, known, View.all, View.hasModal]
  exact Or.inl ⟨"a", "done", ["Write the plan"], ⟨⟨"todo", "To do"⟩, by simp [lanes], _, ⟨rfl, rfl⟩, rfl, rfl⟩, ["Done"], ⟨⟨"done", "Done"⟩, by simp [lanes], rfl, rfl⟩, rfl, by decide⟩

/-- **Somebody's hand on one card can't change another.** The form shows "Old draft", its button says "Save", and an app would send what it likes of the other card with it. -/
def two : State := ⟨[⟨"a", "Old draft", "", "todo", "ann"⟩, ⟨"b", "Contract for Monday", "", "todo", "bob"⟩]⟩
def saved (c : Command) (r : Read) : Option (List String) := (means two "ann" c).map (·.unread r)
example : saved (.write "b" "Contract for Monday" "" "gone" "") (.form ["Save"] [⟨"Title", "Old draft"⟩, ⟨"Notes", ""⟩] ["Edit card: Old draft"]) = some ["Edit card: Contract for Monday", "Title", "Title"] := by decide
/-- Nor can it leave out what they typed, or send it with something else. -/
example : saved (.write "a" "Old draft" "" "New" "") (.form ["Save"] [⟨"Title", "New"⟩, ⟨"Notes", "Call Bea first"⟩] ["Edit card: Old draft"]) = some ["Notes", "Notes"] := by decide
example : saved (.write "a" "Old draft" "" "New" "Call Bea first") (.form ["Save"] [⟨"Title", "New"⟩, ⟨"Notes", "Call Bea first"⟩] ["Edit card: Old draft"]) = some [] := by decide

/-- **Two cards of one name are told apart on a sheet**, and no place on the page sends for either of them. -/
def twins : State := ⟨[⟨"a", "Old draft", "The first", "todo", "ann"⟩, ⟨"b", "Old draft", "", "done", "ann"⟩]⟩
example : (means twins "ann" (.remove "a" "Old draft")).map (fun s => (s.kind, s.sheet, s.unread (.place ["Remove Old draft"]))) =
    some (.sheet, ["Remove card", "Card", "Old draft", "In", "To do", "Its notes", "The first", "Its number", "a", "Remove"], ["Remove card"]) := by decide

/-- A name that joins letters or emoji is fine, and nothing that nobody would see. -/
example : [safeText "👩\u200d💻 “ship it”", safeText "Old\u200d draft", safeText "\u202etfard dlO", safeText "two\nlines", safeLines "two\nlines"] = [true, false, false, false, true] := by decide

/-- Even an app that tries to send a disallowed command (removing Bob's card) is stopped by the Guard's `means` check. -/
example : rules.means known.state "bob" (.remove "a" "Write the plan") = none := by decide

end Checks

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
