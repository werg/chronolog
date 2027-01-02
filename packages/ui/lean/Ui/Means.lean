import Ui.Attr

/-!
# Structured command meaning, name provenance, and text hygiene

`means` returns a structured `Sentence` rather than a raw English string so the renderer can fill
sending places directly, localize owner-approved wording templates, support icon accessible names,
and show who gave every display name (provenance). What of it has to be read is in `Ui.Read`.
-/

namespace Ui

/-- Who gave a display name, so a stranger's self-chosen name cannot pose as a contact or directory entry. -/
inductive NameSource
  | contacts
  | directory
  | issuer
  | app
  | selfDeclared (id : String)
  deriving DecidableEq, BEq

/-- A display name together with who vouches for it. -/
structure Named where
  name : String
  source : NameSource
  deriving DecidableEq, BEq

/-- A character that can be seen: no controls, no marks that turn a text around, and nothing of no width. -/
def safeChar (c : Char) : Bool :=
  let n := c.toNat
  n ≥ 0x20 && n ≠ 0x7F &&
  !(0x80 ≤ n && n ≤ 0x9F) &&
  !(0x200B ≤ n && n ≤ 0x200F) &&
  !(0x202A ≤ n && n ≤ 0x202E) &&
  !(0x2066 ≤ n && n ≤ 0x2069) &&
  n ≠ 0xFEFF

@[ui] def NameSource.tag : NameSource → String
  | .contacts => "contacts"
  | .directory => "directory"
  | .issuer => "issuer"
  | .app => "app"
  | .selfDeclared id => "self-declared " ++ id

/-- Always shows both the name and who gave it. -/
@[ui] def Named.display (n : Named) : String := n.name ++ " (" ++ n.source.tag ++ ")"

/-- One labelled value of a form, a drag, a control or a sheet. All of it has to be read (`Ui.Read`). -/
structure Field where
  label : String
  value : String
  deriving DecidableEq

/-- The four sending places that the renderer fills directly from `means`. -/
inductive PlaceKind
  | action   -- button, icon button, or drag-and-drop pair
  | input    -- checkbox, switch, select, slider, or shared text editor
  | form     -- whole form (title, visible fields, and submit button together)
  | sheet    -- Guard-rendered Top-Layer confirmation sheet
  deriving DecidableEq, BEq

/-- A structured sentence for a command, with owner-approved wording and optional accessible icon label.
    Which language it is in is no part of it: the Guard says that beside it (`World.lang`), so no sentence can claim another one. -/
structure Sentence where
  kind : PlaceKind := .action
  title : String
  fields : List Field := []
  confirm : Option String := none
  deriving DecidableEq, BEq

end Ui
