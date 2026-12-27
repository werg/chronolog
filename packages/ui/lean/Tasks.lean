import Board
import Owner
open Ui

/-!
# A page with a task board

It is `Board`, and under it all that the page's owner does to the page itself: who is on it, who may join, and which version of the app it is. Any app over a topic of its own gets that so.
-/

namespace Tasks

def rules : Together := Owner.beside Board.rules
/-- **Same words, same effect**, for the cards and for the owner's acts. -/
theorem same_effect : rules.SameEffect := Owner.beside_same_effect Board.same_effect
def app : App rules := Owner.under Board.app
def promise : HistoryLaw rules := quiet rules
/-- **The app keeps the whole-history law**, since both are quiet. -/
theorem keeps : app.KeepsHistory promise := (Owner.under_silent Board.silent).keeps

end Tasks

/-- info: 'Tasks.keeps' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms Tasks.keeps
/-- info: 'Tasks.same_effect' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms Tasks.same_effect
