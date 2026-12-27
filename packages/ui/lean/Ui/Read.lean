import Ui.Means

/-!
# What has to be read before a command goes out

The tab says what stood where somebody acted (`Read`), in the shape of the gesture. `Sentence.unread` compares that with
the owner's sentence. It gives what is missing or too much, and the Guard sends only if that is nothing. The Guard runs
this very function (`Ui.Sentence.unread`), and `Guard.Run` asks for the same.

There are no exceptions: what a sentence says is either read or the command stays here. So an owner whose words
can't tell two things apart has to say more about them, and may ask for a sheet to have the room for it.
-/

namespace Ui

/-- What stood where somebody acted, each text as it is on the screen, in its order. -/
inductive Read
  /-- All that there is on a button. -/
  | place (words : List String)
  /-- One control: what it is called, and what somebody set it to. -/
  | control (name value : String)
  /-- A form: all that there is on its button, its controls with what is in them, and all else that can be read in it. -/
  | form (button : List String) (controls : List Field) (around : List String)
  /-- What can be read on the thing that was dragged, and all that the place is called where it was dropped. -/
  | drag (what onto : List String)
  /-- All that there is on the Guard's own sheet. -/
  | sheet (words : List String)
  deriving DecidableEq

/-- What stands on the button of a form or a sheet. -/
def Sentence.button (s : Sentence) : String := s.confirm.getD s.title

/-- What stands on a sheet. Nothing is shown of an empty text. -/
def Sentence.sheet (s : Sentence) : List String :=
  (s.title :: s.fields.flatMap (fun f => [f.label, f.value]) ++ [s.button]).filter (fun t => decide (t ≠ ""))

def Field.isIn (controls : List Field) (around : List String) (f : Field) : Bool :=
  controls.elem f || (around.elem f.label && around.elem f.value)

/-- What keeps a command here: what of its sentence wasn't there, and what was there that isn't of the sentence. -/
def Sentence.unread (s : Sentence) : Read → List String
  | .place words => if decide (s.kind = .action) && s.fields.isEmpty && decide (words = [s.title]) then [] else [s.title]
  | .control name value => if decide (s.kind = .input) && decide (s.fields = [⟨name, value⟩]) then [] else [name]
  | .form button controls around =>
      if decide (s.kind = .form) && decide (button = [s.button]) then
        (if around.elem s.title then [] else [s.title])
          ++ (s.fields.filter fun f => !f.isIn controls around).map (·.label)
          ++ (controls.filter fun c => !s.fields.elem c).map (·.label)
      else [s.button]
  | .drag what onto => match s.fields with
      | [a, b] => if decide (s.kind = .action) && what.elem a.value && decide (onto = [b.value]) then [] else [a.value, b.value]
      | _ => [s.title]
  | .sheet words => if decide (s.kind = .sheet) && decide (words = s.sheet) then [] else [s.title]

/-- **A button that sends has just the owner's words on it**, all of them and no others. -/
theorem Sentence.read_place {s : Sentence} {words : List String} (h : s.unread (.place words) = []) :
    s.kind = .action ∧ s.fields = [] ∧ words = [s.title] := by
  simp only [unread] at h; split at h
  · rename_i ok; simpa [and_assoc] using ok
  · cases h

/-- **What a control sends is what somebody set it to.** -/
theorem Sentence.read_control {s : Sentence} {name value : String} (h : s.unread (.control name value) = []) :
    s.kind = .input ∧ s.fields = [⟨name, value⟩] := by
  simp only [unread] at h; split at h
  · rename_i ok; simpa using ok
  · cases h

/-- **A form sends just what is in it:** its title and each field can be read, and no control has anything that isn't sent. -/
theorem Sentence.read_form {s : Sentence} {button : List String} {controls : List Field} {around : List String}
    (h : s.unread (.form button controls around) = []) :
    s.kind = .form ∧ button = [s.button] ∧ s.title ∈ around ∧
      (∀ f ∈ s.fields, f ∈ controls ∨ (f.label ∈ around ∧ f.value ∈ around)) ∧ ∀ c ∈ controls, c ∈ s.fields := by
  simp only [unread] at h; split at h
  · rename_i ok
    obtain ⟨⟨title, fields⟩, rest⟩ := by simpa only [List.append_eq_nil_iff, List.map_eq_nil_iff, List.filter_eq_nil_iff] using h
    simp only [Bool.and_eq_true, decide_eq_true_eq] at ok
    refine ⟨ok.1, ok.2, ?_, fun f hf => ?_, fun c hc => ?_⟩
    · split at title
      · exact List.elem_iff.mp (by assumption)
      · cases title
    · have in_ : f.isIn controls around = true := by simpa using fields f hf
      simpa [Field.isIn] using in_
    · exact List.elem_iff.mp (by simpa using rest c hc)
  · cases h

/-- **What is moved, and where to, is what somebody dragged and dropped it on.** -/
theorem Sentence.read_drag {s : Sentence} {what onto : List String} (h : s.unread (.drag what onto) = []) :
    s.kind = .action ∧ ∃ a b, s.fields = [a, b] ∧ a.value ∈ what ∧ onto = [b.value] := by
  simp only [unread] at h; split at h
  · split at h
    · rename_i ok; simp only [Bool.and_eq_true, decide_eq_true_eq] at ok
      exact ⟨ok.1.1, _, _, by assumption, List.elem_iff.mp ok.1.2, ok.2⟩
    · cases h
  · cases h

/-- **A sheet that sends has all of the owner's words on it**, and no others. -/
theorem Sentence.read_sheet {s : Sentence} {words : List String} (h : s.unread (.sheet words) = []) : s.kind = .sheet ∧ words = s.sheet := by
  simp only [unread] at h; split at h
  · rename_i ok; simpa using ok
  · cases h

-- ---- What a text may have in it

/-- These join what stands before and after them, in Persian and in emoji. Elsewhere nobody would see them. -/
def joiner (c : Char) : Bool := c.toNat == 0x200C || c.toNat == 0x200D
/-- A character after another one. `lines`: whether the text may go over several lines. -/
def safeAfter (lines : Bool) (it : Char × Char) : Bool :=
  safeChar it.1 || (lines && it.1 == '\n') || (joiner it.1 && 0x600 ≤ it.2.toNat && !joiner it.2)
def safe (lines : Bool) (s : String) : Bool := (s.toList.zip (' ' :: s.toList)).all (safeAfter lines)
/-- Nothing in it is hidden or turns the text around. -/
def safeText (s : String) : Bool := safe false s
/-- The same for a text of several lines. -/
def safeLines (s : String) : Bool := safe true s

/-- The Guard sends nothing that isn't safe to read, also where an owner's `means` forgot to look. -/
def Sentence.safe (s : Sentence) : Bool :=
  safeText s.title && safeText s.lang && s.confirm.toList.all safeText && s.fields.all fun f => safeText f.label && safeLines f.value

/-- The owner's sentence as a sheet, for a command that no place on the page stands for. -/
def Sentence.asSheet (s : Sentence) : Sentence := { s with kind := .sheet }

end Ui
