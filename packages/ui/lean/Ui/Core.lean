import Ui.Attr
import Ui.Means

/-!
# What is on the screen

A screen is texts and library elements in one another (`View E C`), where:
- `E` is purely local UI events (never emit commands),
- `C` is commands placed directly in the view on one of the four sending places (`PlaceKind`).

Open modals mask background sibling views from both `Says` and interaction (`DidLocal` / `DidSend`).
CAS image fetches (`cas`) and outbound links (`link`) are tracked in `View` for 2-run leak-freedom laws.
-/

namespace Ui

/-- A plain value. `num 125 2` is 1.25. -/
inductive Val
  | flag (is : Bool)
  | num (n : Int) (places : Nat)
  | text (s : String)
  | list (xs : List Val)
  | fields (xs : List (String × Val))
instance : Coe Bool Val := ⟨.flag⟩
instance : Coe Nat Val := ⟨(.num · 0)⟩
instance : Coe Int Val := ⟨(.num · 0)⟩
instance : Coe String Val := ⟨.text⟩
instance : Coe (List Val) Val := ⟨.list⟩
instance : Coe (List (String × Val)) Val := ⟨.fields⟩
instance {A : Type} [Coe A Val] : Coe (List A) Val := ⟨fun xs => .list (xs.map Coe.coe)⟩
instance (n : Nat) : OfNat Val n := ⟨.num n 0⟩
instance : OfScientific Val := ⟨fun m down e => if down then .num m e else .num (m * 10 ^ e) 0⟩

/-- What an element is given. -/
structure Is where
  /-- Texts that can be read on it, each by the name that the library has for it, such as `label`. -/
  says : List (String × String) := []
  /-- All else that it is given. Nobody can count on having read any of it. -/
  looks : List (String × Val) := []
  /-- By this an element around it knows it, such as a tab among tabs. -/
  value : Option String := none
  /-- By this it is known as a place where another can be put. -/
  place : Option String := none
  /-- Nobody can do anything with it. -/
  off : Bool := false
  /-- What lies in it isn't to be seen now, as in a dialog that isn't open. -/
  shut : Bool := false
  /-- Whether this element, when open, masks background siblings (Dialog, Drawer, Menu, Popover). -/
  modal : Bool := false
  /-- Content-addressed image hash fetched by this element (tracked by no-leak laws). -/
  cas : Option String := none
  /-- External link destination (tracked by no-leak laws). -/
  link : Option String := none

@[ui] def Is.words (is : Is) : List String := is.says.map (·.2)

/-- What an element's handler produces: either a purely local event `E`, or a command `C` with its sending-place kind and optional local follow-up `E`. -/
inductive On (E C : Type)
  -- Purely local UI handlers (cannot send a command by type)
  | here (name : String) (e : E)
  | tells (name : String) (f : Val → Option E)
  | picks (name : String) (f : String → Option E)
  | moves (name : String) (f : (what onto : String) → Option E)
  -- Sending places (carry a command `C`, filled and checked by the Guard from `means`)
  | sendHere (name : String) (kind : PlaceKind) (c : C) (after : Option E := none)
  | sendTells (name : String) (kind : PlaceKind) (f : Val → Option C) (after : Val → Option E := fun _ => none)
  | sendPicks (name : String) (kind : PlaceKind) (f : String → Option C) (after : String → Option E := fun _ => none)
  | sendMoves (name : String) (kind : PlaceKind) (f : (what onto : String) → Option C) (after : (what onto : String) → Option E := fun _ _ => none)

inductive View (E C : Type)
  | nothing
  | text (s : String)
  | both (a b : View E C)
  /-- Among others of its kind it is this one, wherever it stands. -/
  | named (key : String) (a : View E C)
  /-- It goes to a place of its own in the element around it, such as `startIcon`. -/
  | slot (name : String) (a : View E C)
  | el (name : String) (is : Is) (on : List (On E C)) (inside : View E C)

variable {E C : Type}

def On.text (name : String) (f : String → E) : On E C := .tells name fun | .text s => some (f s) | _ => none
def On.flag (name : String) (f : Bool → E) : On E C := .tells name fun | .flag b => some (f b) | _ => none
def On.num (name : String) (f : Nat → E) : On E C := .tells name fun | .num (.ofNat n) 0 => some (f n) | _ => none

def On.sendText (name : String) (kind : PlaceKind) (f : String → Option C) (after : String → Option E := fun _ => none) : On E C :=
  .sendTells name kind (fun | .text s => f s | _ => none) (fun | .text s => after s | _ => none)
def On.sendFlag (name : String) (kind : PlaceKind) (f : Bool → Option C) (after : Bool → Option E := fun _ => none) : On E C :=
  .sendTells name kind (fun | .flag b => f b | _ => none) (fun | .flag b => after b | _ => none)
def On.sendNum (name : String) (kind : PlaceKind) (f : Nat → Option C) (after : Nat → Option E := fun _ => none) : On E C :=
  .sendTells name kind (fun | .num (.ofNat n) 0 => f n | _ => none) (fun | .num (.ofNat n) 0 => after n | _ => none)

instance : Coe String (View E C) := ⟨.text⟩
instance : Inhabited (View E C) := ⟨.nothing⟩

def View.all (xs : List (View E C)) : View E C := xs.foldr .both .nothing
def View.each {A : Type} (xs : List A) (key : A → String) (f : A → View E C) : View E C := .all (xs.map fun a => .named (key a) (f a))
def View.when (b : Bool) (v : View E C) : View E C := if b then v else .nothing

/-- Whether an open modal/drawer/menu/popover is active anywhere inside `v`. -/
@[ui] def View.hasModal : View E C → Bool
  | .nothing => false
  | .text _ => false
  | .both a b => a.hasModal || b.hasModal
  | .named _ a => a.hasModal
  | .slot _ a => a.hasModal
  | .el _ is _ i => if is.shut then false else is.modal || i.hasModal

/-- All CAS image hashes fetched by visible parts of `v` (for 2-run leak-freedom laws). -/
@[ui] def View.fetches : View E C → List String
  | .nothing => []
  | .text _ => []
  | .both a b => a.fetches ++ b.fetches
  | .named _ a => a.fetches
  | .slot _ a => a.fetches
  | .el _ is _ i => if is.shut then [] else is.cas.toList ++ i.fetches

/-- All external links exposed by visible parts of `v` (for 2-run leak-freedom laws). -/
@[ui] def View.links : View E C → List String
  | .nothing => []
  | .text _ => []
  | .both a b => a.links ++ b.links
  | .named _ a => a.links
  | .slot _ a => a.links
  | .el _ is _ i => if is.shut then [] else is.link.toList ++ i.links

/-- All words in `v` (not masked by modals). -/
@[ui] def View.words : View E C → List String
  | .nothing => []
  | .text s => [s]
  | .both a b => a.words ++ b.words
  | .named _ a => a.words
  | .slot _ a => a.words
  | .el _ is _ i => is.words ++ if is.shut then [] else i.words

@[ui] def Is.reads (is : Is) (i : View E C) : List String := is.words ++ if is.shut then [] else i.words
@[ui] def Is.called (is : Is) (i : View E C) : List String := if is.says.isEmpty then is.reads i else is.words

/-- What can be read on the one in there that has this value, if somebody can choose it. -/
def View.pick (k : String) : View E C → Option (List String)
  | .nothing => none
  | .text _ => none
  | .both a b => match a.pick k with | some w => some w | none => b.pick k
  | .named _ a => a.pick k
  | .slot _ a => a.pick k
  | .el _ is _ i => if is.value = some k ∧ is.off = false then some (is.reads i) else i.pick k

/-- What the place in there is called that is known by this. -/
def View.called (k : String) : View E C → Option (List String)
  | .nothing => none
  | .text _ => none
  | .both a b => match a.called k with | some w => some w | none => b.called k
  | .named _ a => a.called k
  | .slot _ a => a.called k
  | .el _ is _ i => if is.place = some k ∧ is.off = false then some (is.called i) else i.called k

/-- Something can be read on the screen; an open modal masks background siblings. -/
@[ui] def View.Says : View E C → String → Prop
  | .nothing, _ => False
  | .text t, s => s = t
  | .both a b, s => (a.Says s ∧ (b.hasModal = false ∨ a.hasModal = true)) ∨ (b.Says s ∧ (a.hasModal = false ∨ b.hasModal = true))
  | .named _ a, s => a.Says s
  | .slot _ a, s => a.Says s
  | .el _ is _ i, s => s ∈ is.words ∨ (is.shut = false ∧ i.Says s)

@[ui] def View.Picks : View E C → (k : String) → (words : List String) → Prop
  | .nothing, _, _ => False
  | .text _, _, _ => False
  | .both a b, k, w => a.Picks k w ∨ b.Picks k w
  | .named _ a, k, w => a.Picks k w
  | .slot _ a, k, w => a.Picks k w
  | .el _ is _ i, k, w => (is.value = some k ∧ is.off = false ∧ is.reads i = w) ∨ i.Picks k w

@[ui] def View.Calls : View E C → (k : String) → (words : List String) → Prop
  | .nothing, _, _ => False
  | .text _, _, _ => False
  | .both a b, k, w => a.Calls k w ∨ b.Calls k w
  | .named _ a, k, w => a.Calls k w
  | .slot _ a, k, w => a.Calls k w
  | .el _ is _ i, k, w => (is.place = some k ∧ is.off = false ∧ is.called i = w) ∨ i.Calls k w

/-- Outcome of one gesture: either a purely local event `E` or at most one command `C` with its sending-place kind and optional local follow-up `E`. -/
inductive Outcome (E C : Type)
  | local_ (e : E)
  | send (kind : PlaceKind) (c : C) (after : Option E)
  deriving DecidableEq

/-- What a tab sends of a gesture. -/
inductive Event
  | here
  | tells (v : Val)
  | picks (k : String)
  | moves (what onto : String)

/-- Relational semantics of a handler `On E C`. -/
def On.Comes (is : Is) (i : View E C) (words : List String) (out : Outcome E C) : On E C → Prop
  | .here _ x => is.reads i = words ∧ out = .local_ x
  | .tells _ f => is.reads i = words ∧ ∃ v e, f v = some e ∧ out = .local_ e
  | .picks _ f => ∃ k w e, i.Picks k w ∧ is.words ++ w = words ∧ f k = some e ∧ out = .local_ e
  | .moves _ f => ∃ a b w x e, i.Picks a w ∧ i.Calls b x ∧ w ++ x = words ∧ f a b = some e ∧ out = .local_ e
  | .sendHere _ kind c after => is.reads i = words ∧ out = .send kind c after
  | .sendTells _ kind f after => is.reads i = words ∧ ∃ v c, f v = some c ∧ out = .send kind c (after v)
  | .sendPicks _ kind f after => ∃ k w c, i.Picks k w ∧ is.words ++ w = words ∧ f k = some c ∧ out = .send kind c (after k)
  | .sendMoves _ kind f after => ∃ a b w x c, i.Picks a w ∧ i.Calls b x ∧ w ++ x = words ∧ f a b = some c ∧ out = .send kind c (after a b)

section
variable {is : Is} {i : View E C} {words : List String} {out : Outcome E C} {name : String}
@[ui] theorem On.here_comes {x : E} : (On.here name x : On E C).Comes is i words out ↔ is.reads i = words ∧ out = .local_ x := .rfl
@[ui] theorem On.tells_comes {f : Val → Option E} : (On.tells name f : On E C).Comes is i words out ↔ is.reads i = words ∧ ∃ v e, f v = some e ∧ out = .local_ e := .rfl
@[ui] theorem On.picks_comes {f : String → Option E} : (On.picks name f : On E C).Comes is i words out ↔ ∃ k w e, i.Picks k w ∧ is.words ++ w = words ∧ f k = some e ∧ out = .local_ e := .rfl
@[ui] theorem On.moves_comes {f : String → String → Option E} : (On.moves name f : On E C).Comes is i words out ↔ ∃ a b w x e, i.Picks a w ∧ i.Calls b x ∧ w ++ x = words ∧ f a b = some e ∧ out = .local_ e := .rfl
@[ui] theorem On.sendHere_comes {kind c after} : (On.sendHere name kind c after : On E C).Comes is i words out ↔ is.reads i = words ∧ out = .send kind c after := .rfl
@[ui] theorem On.sendTells_comes {kind f after} : (On.sendTells name kind f after : On E C).Comes is i words out ↔ is.reads i = words ∧ ∃ v c, f v = some c ∧ out = .send kind c (after v) := .rfl
@[ui] theorem On.sendPicks_comes {kind f after} : (On.sendPicks name kind f after : On E C).Comes is i words out ↔ ∃ k w c, i.Picks k w ∧ is.words ++ w = words ∧ f k = some c ∧ out = .send kind c (after k) := .rfl
@[ui] theorem On.sendMoves_comes {kind f after} : (On.sendMoves name kind f after : On E C).Comes is i words out ↔ ∃ a b w x c, i.Picks a w ∧ i.Calls b x ∧ w ++ x = words ∧ f a b = some c ∧ out = .send kind c (after a b) := .rfl
end

/-- Somebody acted on an unmasked element on the screen. Open modals mask background siblings. -/
@[ui] def View.Did (words : List String) (out : Outcome E C) : View E C → Prop
  | .nothing => False
  | .text _ => False
  | .both a b => (a.Did words out ∧ (b.hasModal = false ∨ a.hasModal = true)) ∨ (b.Did words out ∧ (a.hasModal = false ∨ b.hasModal = true))
  | .named _ a => a.Did words out
  | .slot _ a => a.Did words out
  | .el _ is on i => (is.off = false ∧ ∃ o ∈ on, o.Comes is i words out) ∨ (is.shut = false ∧ i.Did words out)

-- ---- Executable semantics for the Workers

def On.comes (is : Is) (i : View E C) (name : String) (ev : Event) : On E C → Option (List String × Outcome E C)
  | .here n e => if n = name then match ev with | .here => some (is.reads i, .local_ e) | _ => none else none
  | .tells n f => if n = name then match ev with | .tells v => (f v).map fun e => (is.reads i, .local_ e) | _ => none else none
  | .picks n f => if n = name then match ev with
      | .picks k => match i.pick k with | some w => (f k).map fun e => (is.words ++ w, .local_ e) | none => none
      | _ => none else none
  | .moves n f => if n = name then match ev with
      | .moves a b => match i.pick a, i.called b with | some w, some x => (f a b).map fun e => (w ++ x, .local_ e) | _, _ => none
      | _ => none else none
  | .sendHere n kind c after => if n = name then match ev with | .here => some (is.reads i, .send kind c after) | _ => none else none
  | .sendTells n kind f after => if n = name then match ev with | .tells v => (f v).map fun c => (is.reads i, .send kind c (after v)) | _ => none else none
  | .sendPicks n kind f after => if n = name then match ev with
      | .picks k => match i.pick k with | some w => (f k).map fun c => (is.words ++ w, .send kind c (after k)) | none => none
      | _ => none else none
  | .sendMoves n kind f after => if n = name then match ev with
      | .moves a b => match i.pick a, i.called b with | some w, some x => (f a b).map fun c => (w ++ x, .send kind c (after a b)) | _, _ => none
      | _ => none else none

def first {A B : Type} (f : A → Option B) : List A → Option B
  | [] => none
  | a :: as => match f a with | some b => some b | none => first f as

/-- What comes of a gesture at this very element. -/
def View.comes (name : String) (ev : Event) : View E C → Option (List String × Outcome E C)
  | .el _ is on i => if is.off then none else first (On.comes is i name ev) on
  | _ => none

/-- Extract the static sending command and kind of an element's `sendHere` handler, if any (used by the Guard to fill sending places directly from `means`). -/
def View.staticSend : View E C → Option (PlaceKind × C)
  | .el _ is on _ => if is.shut then none else first (fun | .sendHere _ kind c _ => some (kind, c) | _ => none) on
  | _ => none

/-- An unmasked element is somewhere on the screen (respecting `shut` and open `modal` masking). -/
inductive View.Has (u : View E C) : View E C → Prop
  | here : Has u u
  | left {a b} : Has u a → (b.hasModal = false ∨ a.hasModal = true) → Has u (.both a b)
  | right {a b} : Has u b → (a.hasModal = false ∨ b.hasModal = true) → Has u (.both a b)
  | named {k a} : Has u a → Has u (.named k a)
  | slot {n a} : Has u a → Has u (.slot n a)
  | inside {n is on i} : is.shut = false → Has u i → Has u (.el n is on i)

theorem View.pick_picks {k w} : ∀ {v : View E C}, v.pick k = some w → v.Picks k w
  | .both a b, h => by
    simp only [View.pick] at h; split at h
    · cases h; exact .inl (pick_picks ‹_›)
    · exact .inr (pick_picks h)
  | .named _ a, h => pick_picks (v := a) h
  | .slot _ a, h => pick_picks (v := a) h
  | .el _ is _ i, h => by
    simp only [View.pick] at h; split at h
    · rename_i c; cases h; exact .inl ⟨c.1, c.2, rfl⟩
    · exact .inr (pick_picks h)

theorem View.called_calls {k w} : ∀ {v : View E C}, v.called k = some w → v.Calls k w
  | .both a b, h => by
    simp only [View.called] at h; split at h
    · cases h; exact .inl (called_calls ‹_›)
    · exact .inr (called_calls h)
  | .named _ a, h => called_calls (v := a) h
  | .slot _ a, h => called_calls (v := a) h
  | .el _ is _ i, h => by
    simp only [View.called] at h; split at h
    · rename_i c; cases h; exact .inl ⟨c.1, c.2, rfl⟩
    · exact .inr (called_calls h)

theorem On.comes_is {o : On E C} {is i name ev words out} (h : o.comes is i name ev = some (words, out)) : o.Comes is i words out := by
  cases o <;> simp only [On.comes] at h <;> split at h <;> try cases h
  · split at h <;> cases h; exact ⟨rfl, rfl⟩
  · split at h
    · obtain ⟨x, hx, is⟩ := Option.map_eq_some_iff.mp h; cases is; exact ⟨rfl, _, x, hx, rfl⟩
    · cases h
  · split at h
    · split at h
      · obtain ⟨x, hx, is⟩ := Option.map_eq_some_iff.mp h; cases is; exact ⟨_, _, x, View.pick_picks (by assumption), rfl, hx, rfl⟩
      · cases h
    · cases h
  · split at h
    · split at h
      · obtain ⟨x, hx, is⟩ := Option.map_eq_some_iff.mp h; cases is; exact ⟨_, _, _, _, x, View.pick_picks (by assumption), View.called_calls (by assumption), rfl, hx, rfl⟩
      · cases h
    · cases h
  · split at h <;> cases h; exact ⟨rfl, rfl⟩
  · split at h
    · obtain ⟨x, hx, is⟩ := Option.map_eq_some_iff.mp h; cases is; exact ⟨rfl, _, x, hx, rfl⟩
    · cases h
  · split at h
    · split at h
      · obtain ⟨x, hx, is⟩ := Option.map_eq_some_iff.mp h; cases is; exact ⟨_, _, x, View.pick_picks (by assumption), rfl, hx, rfl⟩
      · cases h
    · cases h
  · split at h
    · split at h
      · obtain ⟨x, hx, is⟩ := Option.map_eq_some_iff.mp h; cases is; exact ⟨_, _, _, _, x, View.pick_picks (by assumption), View.called_calls (by assumption), rfl, hx, rfl⟩
      · cases h
    · cases h

theorem first_is {A B : Type} {f : A → Option B} {b : B} : ∀ {xs : List A}, first f xs = some b → ∃ x ∈ xs, f x = some b
  | [], h => by cases h
  | x :: xs, h => by
    simp only [first] at h
    split at h
    · cases h; exact ⟨x, List.mem_cons_self, by assumption⟩
    · obtain ⟨y, hy, is⟩ := first_is h; exact ⟨y, List.mem_cons_of_mem _ hy, is⟩

/-- **What the device computes is what the proofs are about**, for every unmasked element on the screen. -/
theorem View.comes_did {u v : View E C} {name ev words out} (has : u.Has v) (h : u.comes name ev = some (words, out)) : v.Did words out := by
  induction has with
  | here =>
    cases u with
    | el n is on i =>
      cases off : is.off <;> simp [View.comes, off] at h
      obtain ⟨o, ho, is_⟩ := first_is h
      exact Or.inl ⟨off, o, ho, On.comes_is is_⟩
    | _ => simp [View.comes] at h
  | left _ ok ih => exact Or.inl ⟨ih, ok⟩
  | right _ ok ih => exact Or.inr ⟨ih, ok⟩
  | named _ ih => exact ih
  | slot _ ih => exact ih
  | inside shut _ ih => exact Or.inr ⟨shut, ih⟩

-- ---- Helper simp lemmas for lists & combinators

@[ui] theorem On.text_comes {is : Is} {i : View E C} {words out name} {f : String → E} :
    (On.text name f : On E C).Comes is i words out ↔ is.reads i = words ∧ ∃ s, out = .local_ (f s) := by
  simp only [On.text, On.Comes]
  refine and_congr_right fun _ => ⟨fun ⟨v, e, h, ho⟩ => ?_, fun ⟨s, ho⟩ => ⟨.text s, f s, rfl, ho⟩⟩
  cases v <;> simp at h; subst h; exact ⟨_, ho⟩

@[ui] theorem On.flag_comes {is : Is} {i : View E C} {words out name} {f : Bool → E} :
    (On.flag name f : On E C).Comes is i words out ↔ is.reads i = words ∧ ∃ b, out = .local_ (f b) := by
  simp only [On.flag, On.Comes]
  refine and_congr_right fun _ => ⟨fun ⟨v, e, h, ho⟩ => ?_, fun ⟨b, ho⟩ => ⟨.flag b, f b, rfl, ho⟩⟩
  cases v <;> simp only [reduceCtorEq, Option.some.injEq] at h; subst h; exact ⟨_, ho⟩

@[ui] theorem On.num_comes {is : Is} {i : View E C} {words out name} {f : Nat → E} :
    (On.num name f : On E C).Comes is i words out ↔ is.reads i = words ∧ ∃ n, out = .local_ (f n) := by
  simp only [On.num, On.Comes]
  refine and_congr_right fun _ => ⟨fun ⟨v, e, h, ho⟩ => ?_, fun ⟨n, ho⟩ => ⟨.num (.ofNat n) 0, f n, rfl, ho⟩⟩
  split at h
  · cases h; exact ⟨_, ho⟩
  · cases h

@[ui] theorem View.hasModal_all {xs : List (View E C)} : (View.all xs).hasModal = xs.any View.hasModal := by
  induction xs with
  | nil => rfl
  | cons x xs ih => show (View.both x (View.all xs)).hasModal = _; simp [View.hasModal, ih]

@[ui] theorem View.hasModal_each {A : Type} {xs : List A} {key} {f : A → View E C} : (View.each xs key f).hasModal = xs.any fun a => (f a).hasModal := by
  simp [View.each, View.hasModal_all, List.any_map, Function.comp_def, View.hasModal]

@[ui] theorem View.hasModal_when {b : Bool} {v : View E C} : (View.when b v).hasModal = (b && v.hasModal) := by
  cases b <;> simp [View.when, View.hasModal]

@[ui] theorem View.did_when {b : Bool} {v : View E C} {words out} : (View.when b v).Did words out ↔ b = true ∧ v.Did words out := by
  cases b <;> simp [View.when, View.Did]

@[ui] theorem View.says_when {b : Bool} {v : View E C} {s} : (View.when b v).Says s ↔ b = true ∧ v.Says s := by
  cases b <;> simp [View.when, View.Says]

@[ui] theorem View.words_all {xs : List (View E C)} : (View.all xs).words = xs.flatMap View.words := by
  induction xs with
  | nil => rfl
  | cons x xs ih => show (View.both x (View.all xs)).words = _; simp [View.words, ih]

@[ui] theorem View.words_each {A : Type} {xs : List A} {key} {f : A → View E C} : (View.each xs key f).words = xs.flatMap fun a => (f a).words := by
  simp only [View.each, View.words_all, List.flatMap_map]; rfl

@[ui] theorem View.words_when {b : Bool} {v : View E C} : (View.when b v).words = if b then v.words else [] := by
  cases b <;> simp [View.when, View.words]

@[ui] theorem View.fetches_all {xs : List (View E C)} : (View.all xs).fetches = xs.flatMap View.fetches := by
  induction xs with
  | nil => rfl
  | cons x xs ih => show (View.both x (View.all xs)).fetches = _; simp [View.fetches, ih]

@[ui] theorem View.links_all {xs : List (View E C)} : (View.all xs).links = xs.flatMap View.links := by
  induction xs with
  | nil => rfl
  | cons x xs ih => show (View.both x (View.all xs)).links = _; simp [View.links, ih]

@[ui] theorem View.picks_all {xs : List (View E C)} {k w} : (View.all xs).Picks k w ↔ ∃ v ∈ xs, v.Picks k w := by
  induction xs with
  | nil => simp [View.all, View.Picks]
  | cons x xs ih => show (View.both x (View.all xs)).Picks k w ↔ _; simp only [View.Picks, ih]; simp

@[ui] theorem View.picks_each {A : Type} {xs : List A} {key} {f : A → View E C} {k w} : (View.each xs key f).Picks k w ↔ ∃ a ∈ xs, (f a).Picks k w := by
  simp only [View.each, View.picks_all, List.mem_map]
  exact ⟨fun ⟨_, ⟨a, ha, is⟩, h⟩ => by subst is; exact ⟨a, ha, h⟩, fun ⟨a, ha, h⟩ => ⟨_, ⟨a, ha, rfl⟩, h⟩⟩

@[ui] theorem View.calls_all {xs : List (View E C)} {k w} : (View.all xs).Calls k w ↔ ∃ v ∈ xs, v.Calls k w := by
  induction xs with
  | nil => simp [View.all, View.Calls]
  | cons x xs ih => show (View.both x (View.all xs)).Calls k w ↔ _; simp only [View.Calls, ih]; simp

@[ui] theorem View.calls_each {A : Type} {xs : List A} {key} {f : A → View E C} {k w} : (View.each xs key f).Calls k w ↔ ∃ a ∈ xs, (f a).Calls k w := by
  simp only [View.each, View.calls_all, List.mem_map]
  exact ⟨fun ⟨_, ⟨a, ha, is⟩, h⟩ => by subst is; exact ⟨a, ha, h⟩, fun ⟨a, ha, h⟩ => ⟨_, ⟨a, ha, rfl⟩, h⟩⟩

end Ui
