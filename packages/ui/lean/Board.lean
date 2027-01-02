import Ui
open Ui

/-! # An app: what a group has to do, on a board, in a table and in numbers -/

namespace Board

structure Task where
  key : String
  title : String
  notes : String
  lane : String
  /-- Who wrote it. -/
  by_ : String
  deriving DecidableEq, BEq
structure State where
  tasks : List Task
  deriving DecidableEq, BEq

/-- What changes or removes a card says what somebody saw of it, and is refused if that isn't so any more when it reaches the log:
    `write` replaces title and notes, so it goes by both, and the others by the title. -/
inductive Command
  | add (title lane : String)
  | move (task expectedTitle lane : String)
  | write (task expectedTitle expectedNotes title notes : String)
  | remove (task expectedTitle : String)
  deriving DecidableEq, BEq

def untitled : String := "A card needs a title"
def notYours : String := "Only whoever wrote a card can remove it"
def changed : String := "This card was changed before your edit arrived"
/-- All that the owner says of this app's commands, in one language. An app takes what its fields and lanes are called from here too, since a form is sent only if they are called so. -/
structure Words where
  lang : String
  todo : String
  doing : String
  review : String
  done : String
  card : String
  in_ : String
  itsNotes : String
  itsNumber : String
  title : String
  notes : String
  newTitle : String
  newNotes : String
  to_ : String
  newCard : String
  /-- Before the name of a lane. -/
  addTo : String
  moveCard : String
  move : String
  /-- Before the title of a card, as `removing` is. -/
  editing : String
  editCard : String
  save : String
  removing : String
  removeCard : String
  remove : String
  untitled : String
  notYours : String
  changed : String
def english : Words where
  lang := "en"
  todo := "To do"
  doing := "Doing"
  review := "Review"
  done := "Done"
  card := "Card"
  in_ := "In"
  itsNotes := "Its notes"
  itsNumber := "Its number"
  title := "Title"
  notes := "Notes"
  newTitle := "New title"
  newNotes := "New notes"
  to_ := "To"
  newCard := "New card"
  addTo := "Add to "
  moveCard := "Move card"
  move := "Move"
  editing := "Edit card: "
  editCard := "Edit card"
  save := "Save"
  removing := "Remove "
  removeCard := "Remove card"
  remove := "Remove"
  untitled := untitled
  notYours := notYours
  changed := changed
def german : Words where
  lang := "de"
  todo := "Zu tun"
  doing := "In Arbeit"
  review := "Prüfung"
  done := "Fertig"
  card := "Karte"
  in_ := "Liegt in"
  itsNotes := "Ihre Notizen"
  itsNumber := "Ihre Nummer"
  title := "Titel"
  notes := "Notizen"
  newTitle := "Neuer Titel"
  newNotes := "Neue Notizen"
  to_ := "Nach"
  newCard := "Neue Karte"
  addTo := "Anlegen unter "
  moveCard := "Karte verschieben"
  move := "Verschieben"
  editing := "Karte bearbeiten: "
  editCard := "Karte bearbeiten"
  save := "Speichern"
  removing := "Entfernen: "
  removeCard := "Karte entfernen"
  remove := "Entfernen"
  untitled := "Eine Karte braucht einen Titel"
  notYours := "Nur wer eine Karte geschrieben hat, kann sie entfernen"
  changed := "Diese Karte wurde geändert, bevor deine Änderung ankam"
def words (lang : String) : Words := if lang = "de" then german else english

structure Lane where
  key : String
  label : String
  deriving DecidableEq, BEq
def lanes (say : Words) : List Lane := [⟨"todo", say.todo⟩, ⟨"doing", say.doing⟩, ⟨"review", say.review⟩, ⟨"done", say.done⟩]
def isLane (l : String) : Bool := (lanes english).any (·.key = l)
def laneLabel (say : Words) (l : String) : Option String := ((lanes say).find? (·.key = l)).map (·.label)
def State.find (s : State) (key : String) : Option Task := s.tasks.find? (·.key = key)
/-- No other card is called that. -/
def State.only (s : State) (key title : String) : Bool := s.tasks.all fun t => decide (t.title = title → t.key = key)
def change (s : State) (key : String) (as_ : Task → Bool) (f : Task → Task) : Except String State :=
  match s.find key with
  | none => .error "There is no such card"
  | some t => if !as_ t then .error changed
      else .ok { s with tasks := s.tasks.map fun x => if x.key = key then f x else x }

/-- Which card it is, where another one has the same name: all that somebody can tell them apart by. -/
def Task.which (t : Task) (say : Words) : List Field := [⟨say.card, t.title⟩, ⟨say.in_, (laneLabel say t.lane).getD t.lane⟩, ⟨say.itsNotes, t.notes⟩, ⟨say.itsNumber, t.key⟩]

/-- What each command says. A card is known by its title. If two have the same, a sheet says more of the one that is meant. -/
def means (say : Words) (s : State) (me : String) : Command → Option Sentence
  | .add title l => match laneLabel say l with
      | some ln => if title ≠ "" then some { kind := .form, title := say.newCard, fields := [⟨say.title, title⟩], confirm := some (say.addTo ++ ln) } else none
      | none => none
  | .move k expected l => match s.find k, laneLabel say l with
      | some t, some ln =>
          if t.title ≠ expected then none
          else if s.only k expected then some { title := say.moveCard, fields := [⟨say.card, expected⟩, ⟨say.to_, ln⟩] }
          else some { kind := .sheet, title := say.moveCard, fields := ⟨say.to_, ln⟩ :: t.which say, confirm := some say.move }
      | _, _ => none
  | .write k expected expectedNotes title notes => match s.find k with
      | some t =>
          if t.title ≠ expected ∨ t.notes ≠ expectedNotes ∨ title = "" then none
          else if s.only k expected then some { kind := .form, title := say.editing ++ expected, fields := [⟨say.title, title⟩, ⟨say.notes, notes⟩], confirm := some say.save }
          else some { kind := .sheet, title := say.editCard, fields := ⟨say.newTitle, title⟩ :: ⟨say.newNotes, notes⟩ :: t.which say, confirm := some say.save }
      | none => none
  | .remove k expected => match s.find k with
      | some t =>
          if t.title ≠ expected ∨ t.by_ ≠ me then none
          else if s.only k expected then some { title := say.removing ++ expected }
          else some { kind := .sheet, title := say.removeCard, fields := t.which say, confirm := some say.remove }
      | none => none

/-- Why a card can't be saved or removed, where its button is. What somebody else changed meanwhile the app itself shows. -/
def why (say : Words) (s : State) (me : String) : Command → Option String
  | .add title _ => if title = "" then some say.untitled else none
  | .move _ _ _ => none
  | .write _ _ _ title _ => if title = "" then some say.untitled else none
  | .remove k _ => match s.find k with
      | some t => if t.by_ = me then none else some say.notYours
      | none => none

def rules : Rules where
  State := State
  Command := Command
  means := fun s me => means (words me.lang) s me.who
  why := fun s me => why (words me.lang) s me.who
  langs := ["en", "de"]
  start := ⟨[]⟩
  apply s tx
    | .add title l => if title = "" then .error untitled else if !isLane l then .error "There is no such lane"
        else if (s.find tx.id).isSome then .error "That card is there" else .ok { s with tasks := s.tasks ++ [⟨tx.id, title, "", l, tx.who⟩] }
    | .move k expectedTitle l => if isLane l then change s k (·.title == expectedTitle) ({ · with lane := l }) else .error "There is no such lane"
    | .write k expectedTitle expectedNotes title notes =>
        if title = "" then .error untitled else change s k (fun t => t.title == expectedTitle && t.notes == expectedNotes) ({ · with title, notes })
    | .remove k expectedTitle => match s.find k with
        | none => .error "There is no such card"
        | some t => if t.title ≠ expectedTitle then .error changed
            else if t.by_ = tx.who then .ok { s with tasks := s.tasks.filter (·.key ≠ k) } else .error notYours

/-- **Whoever is told that it is in their language has it in their language:** there are words for each that the rules name. -/
theorem spoken : ∀ lang ∈ rules.langs, (words lang).lang = lang := by
  intro lang h
  simp only [rules, List.mem_cons, List.not_mem_nil, or_false] at h
  rcases h with rfl | rfl <;> decide

/-- **On any log, whoever wrote what, every card is in a lane that there is and has a title.** -/
theorem in_order (log : List (Entry rules)) : ∀ t ∈ (rules.after log).tasks, isLane t.lane = true ∧ t.title ≠ "" := by
  have changed : ∀ {s : State} {k as_ f t}, change s k as_ f = .ok t → (∀ x ∈ s.tasks, isLane x.lane = true ∧ x.title ≠ "") →
      (∀ x : Task, isLane x.lane = true ∧ x.title ≠ "" → isLane (f x).lane = true ∧ (f x).title ≠ "") → ∀ x ∈ t.tasks, isLane x.lane = true ∧ x.title ≠ "" := by
    intro s k as_ f t h good keep x hx
    unfold change at h
    split at h
    · cases h
    · split at h
      · cases h
      · cases h
        obtain ⟨y, hy, rfl⟩ := List.mem_map.mp hx
        split
        · exact keep y (good y hy)
        · exact good y hy
  refine Rules.always (fun s : State => ∀ t ∈ s.tasks, isLane t.lane = true ∧ t.title ≠ "") (fun _ h => by cases h) (fun s tx c t good h => ?_) log
  cases c with
  | add title l =>
    simp only [rules] at h
    repeat' split at h
    all_goals cases h
    rename_i some_ lane _
    intro x hx
    rcases List.mem_append.mp hx with hx | hx
    · exact good x hx
    · cases List.mem_singleton.mp hx; exact ⟨by simpa using lane, some_⟩
  | move k exp l =>
    simp only [rules] at h
    split at h
    · rename_i lane; exact changed h good fun x hx => ⟨lane, hx.2⟩
    · cases h
  | write k exp expNotes title notes =>
    simp only [rules] at h
    split at h
    · cases h
    · rename_i some_; exact changed h good fun x hx => ⟨hx.1, some_⟩
  | remove k exp =>
    simp only [rules] at h
    repeat' split at h
    all_goals cases h
    exact fun x hx => good x (List.mem_filter.mp hx).1

private theorem laneLabel_is {say : Words} {l ln : String} (h : laneLabel say l = some ln) :
    (l = "todo" ∧ ln = say.todo) ∨ (l = "doing" ∧ ln = say.doing) ∨ (l = "review" ∧ ln = say.review) ∨ (l = "done" ∧ ln = say.done) := by
  unfold laneLabel lanes at h
  simp only [List.find?_cons, List.find?_nil] at h
  split at h
  · simp_all
  · split at h
    · simp_all
    · split at h
      · simp_all
      · split at h <;> simp_all

private theorem words_are (lang : String) : words lang = english ∨ words lang = german := by
  unfold words
  split
  · exact .inr rfl
  · exact .inl rfl
/-- All that a language has to do for it: no two lanes are called the same. -/
private theorem laneLabel_inj {say : Words} (one : say = english ∨ say = german) {l₁ l₂ ln : String} (h₁ : laneLabel say l₁ = some ln) (h₂ : laneLabel say l₂ = some ln) : l₁ = l₂ := by
  have a := laneLabel_is h₁
  have b := laneLabel_is h₂
  rcases one with rfl | rfl <;> rcases a with ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩ <;>
    rcases b with ⟨rfl, h⟩ | ⟨rfl, h⟩ | ⟨rfl, h⟩ | ⟨rfl, h⟩ <;>
    first | rfl | exact absurd h (by decide)

private theorem str_append_left_inj {p a b : String} (h : p ++ a = p ++ b) : a = b := by
  have hl : (p ++ a).toList = (p ++ b).toList := congrArg String.toList h
  rw [String.toList_append, String.toList_append] at hl
  simpa using congrArg String.ofList (List.append_cancel_left hl)

private theorem find_key {s : State} {k : String} {t : Task} (h : s.find k = some t) : t ∈ s.tasks ∧ t.key = k :=
  ⟨List.mem_of_find?_eq_some h, by simpa using List.find?_some h⟩

/-- Of cards that nobody shares a title with, the title says which one it is. -/
private theorem only_one {s : State} {k₁ k₂ title : String} {t₂ : Task} (h₁ : s.only k₁ title = true) (h₂ : s.find k₂ = some t₂) (is : t₂.title = title) : k₁ = k₂ := by
  have := List.all_eq_true.mp h₁ t₂ (find_key h₂).1
  simp only [decide_eq_true_eq] at this
  exact (this is).symm.trans (find_key h₂).2

/-- **Same words, same effect:** what a command says leaves no doubt which card, lane, title and notes it is about. -/
private theorem same {say : Words} (one : say = english ∨ say = german) (s : State) (tx : Tx) (c₁ c₂ : Command) (w : Sentence)
    (h₁ : means say s tx.who c₁ = some w) (h₂ : means say s tx.who c₂ = some w) : rules.apply s tx c₁ = rules.apply s tx c₂ := by
  have key : ∀ {k t}, s.find k = some t → t.key = k := fun h => (find_key h).2
  have was : ∀ {k e n t m}, means say s tx.who (.write k e n t m) = some w → ∃ x, s.find k = some x ∧ e = x.title ∧ n = x.notes := by
    intro k e n t m h
    simp only [means] at h
    repeat' (split at h <;> try cases h)
    all_goals (rename_i x is ok _; simp only [not_or, Decidable.not_not] at ok; exact ⟨x, is, ok.1.symm, ok.2.1.symm⟩)
  cases c₁ <;> cases c₂
  case write.write k₁ e₁ n₁ _ _ k₂ e₂ n₂ _ _ =>
    obtain ⟨x₁, f₁, rfl, rfl⟩ := was h₁
    obtain ⟨x₂, f₂, rfl, rfl⟩ := was h₂
    have k : k₁ = k₂ := by
      simp only [means, Task.which, f₁, f₂] at h₁ h₂
      repeat' (split at h₁ <;> try cases h₁)
      all_goals repeat' (split at h₂ <;> try cases h₂)
      all_goals simp only [Option.some.injEq, Sentence.mk.injEq, List.cons.injEq, Field.mk.injEq, true_and, and_true] at h₂
      · rename_i only₁ _ _
        exact only_one only₁ f₂ (str_append_left_inj h₂.1)
      · rw [← key f₁, ← key f₂, h₂.2.2.2.2.2]
    subst k
    cases f₁.symm.trans f₂
    simp only [means, Task.which, f₁] at h₁ h₂
    repeat' (split at h₁ <;> try cases h₁)
    all_goals repeat' (split at h₂ <;> try cases h₂)
    all_goals simp_all
  all_goals simp only [means, Task.which] at h₁ h₂
  all_goals repeat' (split at h₁ <;> try cases h₁)
  all_goals repeat' (split at h₂ <;> try cases h₂)
  all_goals simp_all only [Option.some.injEq, Sentence.mk.injEq, List.cons.injEq, Field.mk.injEq, not_or, Decidable.not_not, reduceCtorEq, false_and, and_false, true_and, and_true]
  · rename_i l₁ _ _ _ _ is₁ _ _ _ is₂ _
    have ln := str_append_left_inj h₂.2
    subst ln; rw [laneLabel_inj one is₁ is₂]
  · rename_i k₁ e l₁ k₂ l₂ _ _ _ _ _ is₁ _ _ t₂ _ only₁ f₂ is _ is₂
    rw [only_one only₁ f₂ is, laneLabel_inj one is₁ is₂]
  · rename_i f₁ is₁ _ _ _ _ _ _ f₂ is₂ _
    rw [← key f₁, ← key f₂, h₂.2.2.2.2, laneLabel_inj one is₁ is₂]
  · rename_i only₁ f₂ is₂ _
    have e := str_append_left_inj h₂
    subst e
    rw [only_one only₁ f₂ is₂.1]
  · rename_i f₁ _ _ _ _ f₂ _
    rw [← key f₁, ← key f₂, h₂.2.2.2]
/-- The same of the rules, in each language. -/
theorem same_effect : rules.SameEffect := fun s tx lang c₁ c₂ w h₁ h₂ => same (words_are lang) s tx c₁ c₂ w h₁ h₂

/-- **What can be sent in this state is done in this state**, and refused if what they saw of the card isn't so any more. -/
theorem means_true {say : Words} {s : State} {tx : Tx} {c : Command} {w : Sentence} (h : means say s tx.who c = some w) (new : s.find tx.id = none) : (rules.apply s tx c).isOk = true := by
  have lane : ∀ {l ln}, laneLabel say l = some ln → isLane l = true := fun h => by rcases laneLabel_is h with ⟨rfl, _⟩ | ⟨rfl, _⟩ | ⟨rfl, _⟩ | ⟨rfl, _⟩ <;> decide
  cases c <;> simp only [means] at h
  all_goals repeat' (split at h <;> try cases h)
  all_goals first
    | simp_all [rules, change, lane ‹_›, Except.isOk, Except.toBool]
    | simp_all [rules, change, Except.isOk, Except.toBool]

/-- **Nothing has a reason that the log would take:** what the page says can't be done, no other way does either. -/
theorem why_refused {say : Words} {s : State} {tx : Tx} {c : Command} {t : String} (h : why say s tx.who c = some t) : (rules.apply s tx c).isOk = false := by
  cases c with
  | add title l =>
    simp only [why] at h
    split at h
    · rename_i empty; simp [rules, empty, Except.isOk, Except.toBool]
    · cases h
  | move k e l => simp [why] at h
  | write k e n title notes =>
    simp only [why] at h
    split at h
    · rename_i empty; simp [rules, empty, Except.isOk, Except.toBool]
    · cases h
  | remove k e =>
    simp only [why] at h
    split at h
    · rename_i x found
      split at h
      · cases h
      · rename_i other
        simp only [rules, found]
        split
        · rfl
        · simp [other, Except.isOk, Except.toBool]
    · cases h

theorem refused_if_changed (s : State) (tx : Tx) (k title notes title' notes' : String) (t : Task) (found : s.find k = some t) (changed : t.title ≠ title ∨ t.notes ≠ notes) :
    (rules.apply s tx (.write k title notes title' notes')).isOk = false := by
  simp only [rules]
  split
  · rfl
  · rcases changed with h | h <;> simp [change, found, h, Except.isOk, Except.toBool]
theorem not_removed_if_changed (s : State) (tx : Tx) (k title : String) (t : Task) (found : s.find k = some t) (changed : t.title ≠ title) :
    (rules.apply s tx (.remove k title)).isOk = false := by
  simp [rules, found, changed, Except.isOk, Except.toBool]

-- ---- What somebody has before them

inductive Tab | board | table | numbers
structure Draft where
  /-- The card as they saw it when they began. -/
  was : Task
  title : String
  notes : String
structure Sorting where
  column : String
  down : Bool
structure Model where
  tab : Tab := .board
  search : String := ""
  sort : Sorting := ⟨"title", false⟩
  /-- The title of a card to be added, while somebody writes one. -/
  adding : Option String := none
  editing : Option Draft := none
  /-- What was refused last, and why. -/
  refused : Option String := none
/-- Purely local UI events — can NEVER send a command. -/
inductive Happens
  | show_ (t : Tab)
  | search (s : String)
  | sort (column : String)
  | open_ (task : String)
  | draft (d : Draft)
  | adding (title : Option String)
  | noted
  | cleared
  /-- They have seen what somebody else made of the card meanwhile, and go on from there. -/
  | seen (now_ : Task)

def Tab.key : Tab → String | .board => "board" | .table => "table" | .numbers => "numbers"
def Tab.of (k : String) : Tab := if k = "table" then .table else if k = "numbers" then .numbers else .board

abbrev V := View Happens Command
def Model.found (m : Model) (s : State) : List Task := if m.search = "" then s.tasks else s.tasks.filter fun t => holds t.title m.search
def laneName (lang l : String) : String := (laneLabel (words lang) l).getD l
def cell (lang column : String) (t : Task) : String := if column = "lane" then laneName lang t.lane else t.title

/-- What the app says for itself. That is its author's and no owner's, and no command goes by it. -/
structure Labels where
  tasks : String
  search : String
  notDone : String
  view : String
  board : String
  table : String
  numbers : String
  lane : String
  cards : String
  gone : String
  overtaken : String
  replace : String
  close : String
  cancel : String
  what : String
def labels (lang : String) : Labels :=
  if lang = "de" then ⟨"Aufgaben", "Suchen", "Das wurde nicht gemacht", "Ansicht", "Tafel", "Tabelle", "Zahlen", "Spalte", "Karten", "Jemand hat diese Karte inzwischen entfernt", "Jemand hat diese Karte inzwischen geändert",
    "Durch meine ersetzen", "Schließen", "Abbrechen", "Was ist zu tun?"⟩
  else ⟨"Tasks", "Search", "That was not done", "View", "Board", "Table", "Numbers", "Lane", "Cards", "Somebody removed this card meanwhile", "Somebody changed this card meanwhile", "Replace it with mine", "Close", "Cancel", "What is there to do?"⟩
/-- The log refuses in the same words for everybody. What there are others for is said in theirs. -/
def answer (lang why : String) : String := if why = changed then (words lang).changed else if why = untitled then (words lang).untitled else if why = notYours then (words lang).notYours else why

def cardView (t : Task) : V :=
  <Draggable value={t.key}><Card variant="outlined"><CardActionArea onClick={.open_ t.key} sx={{p: 1.5}}>{t.title}</CardActionArea></Card></Draggable>
def boardView (lang : String) (s : State) (m : Model) : V :=
  <DragArea sendMove={fun k l => match s.find k with
      | some t => if t.lane == l then none else some (.move k t.title l)
      | none => none} afterMove={fun _ _ => .cleared}>
    <Box sx={{display: "grid", gridAutoFlow: "column", gridAutoColumns: "minmax(168px, 1fr)", gap: 1.5, overflowX: "auto"}}>
      {.each (lanes (words lang)) (·.key) fun l =>
        <Droppable value={l.key} label={l.label}>
          <Stack spacing={1} sx={{minHeight: 200}}>{.each ((m.found s).filter (·.lane = l.key)) (·.key) cardView}</Stack>
        </Droppable>}
    </Box>
  </DragArea>

def heading (m : Model) (column label : String) : V :=
  <TableCell><TableSortLabel active={m.sort.column == column} direction={if m.sort.down then "desc" else "asc"} onClick={.sort column}>{label}</TableSortLabel></TableCell>
def Sorting.before (by_ : Sorting) (lang : String) (a b : Task) : Bool := if by_.down then upTo (cell lang by_.column b) (cell lang by_.column a) else upTo (cell lang by_.column a) (cell lang by_.column b)
def tableView (lang : String) (s : State) (m : Model) : V :=
  <TableContainer><Table>
    <TableHead><TableRow>{heading m "title" (words lang).title}{heading m "lane" (labels lang).lane}</TableRow></TableHead>
    <TableBody>{.each (sorted (m.sort.before lang) (m.found s)) (·.key) fun t =>
      <TableRow hover>
        <TableCell><Button size="small" onClick={.open_ t.key}>{t.title}</Button></TableCell>
        <TableCell>{laneName lang t.lane}</TableCell>
      </TableRow>}</TableBody>
  </Table></TableContainer>
def numbersView (lang : String) (s : State) (m : Model) : V :=
  <BarChart height={280} xAxis={[{scaleType: "band", data: (lanes (words lang)).map (·.label)}]} series={[{label: (labels lang).cards, data: (lanes (words lang)).map fun l => ((m.found s).filter (·.lane = l.key)).length}]}/>

/-- The card is still as they saw it. -/
def Draft.fresh (d : Draft) (s : State) : Bool := (s.find d.was.key).any fun t => t.title == d.was.title && t.notes == d.was.notes
def editView (k : Known rules) (d : Draft) : V :=
  <Drawer anchor="right" open onClose={.noted}>
    <DialogTitle>{(words k.me.lang).editing ++ d.was.title}</DialogTitle>
    <DialogContent>
      <Stack spacing={2} sx={{pt: 1, width: "min(400px, 80vw)"}}>
        {match k.state.find d.was.key with
          | none => <Alert severity="warning">{(labels k.me.lang).gone}</Alert>
          | some t => .when (!d.fresh k.state) <Alert severity="warning"><AlertTitle>{(labels k.me.lang).overtaken}</AlertTitle><Typography>{t.title}</Typography><Typography>{t.notes}</Typography><Button color="inherit" size="small" onClick={.seen t}>{(labels k.me.lang).replace}</Button></Alert>}
        <TextField label={(words k.me.lang).title} value={d.title} error={d.title == ""} onChange={fun t => .draft { d with title := t }}/>
        <TextField label={(words k.me.lang).notes} multiline minRows={5} value={d.notes} onChange={fun t => .draft { d with notes := t }}/>
      </Stack>
    </DialogContent>
    <DialogActions>
      <Button color="error" disabled={!(d.fresh k.state && (k.state.find d.was.key).any (·.by_ == k.me.who))} send={Command.remove d.was.key d.was.title} after={.noted}>{(words k.me.lang).remove}</Button>
      <Button onClick={.noted}>{(labels k.me.lang).close}</Button>
      <Button variant="contained" disabled={d.title == "" || !d.fresh k.state} sendForm={Command.write d.was.key d.was.title d.was.notes d.title d.notes} after={.noted}>{(words k.me.lang).save}</Button>
    </DialogActions>
  </Drawer>
def addView (lang title : String) : V :=
  <Dialog fullWidth maxWidth="xs" open onClose={.adding none}>
    <DialogTitle>{(words lang).newCard}</DialogTitle>
    <DialogContent><TextField fullWidth autoFocus margin="dense" label={(words lang).title} placeholder={(labels lang).what} value={title} onChange={fun t => .adding (some t)} sendEnter={Command.add title "todo"} after={.adding none}/></DialogContent>
    <DialogActions><Button onClick={.adding none}>{(labels lang).cancel}</Button><Button variant="contained" disabled={title == ""} sendForm={Command.add title "todo"} after={.adding none}>{(words lang).addTo ++ (words lang).todo}</Button></DialogActions>
  </Dialog>

def view (k : Known rules) (m : Model) : V := .all [
  <Container maxWidth="lg" sx={{py: 3}}>
    <Stack spacing={2}>
      <Typography variant="h5">{(labels k.me.lang).tasks}</Typography>
      <Stack direction="row" spacing={2} sx={{justifyContent: "space-between"}}>
        <TextField size="small" type="search" label={(labels k.me.lang).search} value={m.search} onChange={.search}/>
        <Button variant="contained" onClick={.adding (some "")}>{(words k.me.lang).newCard}</Button>
      </Stack>
      {match m.refused with
        | some why => <Alert severity="error"><AlertTitle>{(labels k.me.lang).notDone}</AlertTitle>{answer k.me.lang why}</Alert>
        | none => .nothing}
      <Tabs aria-label={(labels k.me.lang).view} value={m.tab.key} onChange={fun t => .show_ (.of t)}><Tab value="board" label={(labels k.me.lang).board}/><Tab value="table" label={(labels k.me.lang).table}/><Tab value="numbers" label={(labels k.me.lang).numbers}/></Tabs>
      {match m.tab with
        | .board => boardView k.me.lang k.state m
        | .table => tableView k.me.lang k.state m
        | .numbers => numbersView k.me.lang k.state m}
    </Stack>
  </Container>,
  match m.editing with | some d => editView k d | none => .nothing,
  match m.adding with | some t => addView k.me.lang t | none => .nothing]

def next (k : Known rules) (m : Model) : Happens → Model
  | .show_ t => { m with tab := t }
  | .search s => { m with search := s }
  | .sort c => { m with sort := ⟨c, m.sort.column = c && !m.sort.down⟩ }
  | .open_ t => { m with editing := (k.state.find t).map fun x => ⟨x, x.title, x.notes⟩, refused := none }
  | .draft d => { m with editing := some d }
  | .adding t => { m with adding := t, refused := none }
  | .noted => { m with editing := none }
  | .cleared => { m with refused := none }
  | .seen now_ => { m with editing := m.editing.map fun d => { d with was := now_ } }

/-- What was refused is there again to go on with, unless they have begun something else. -/
def answered (m : Model) (c : Command) : Option String → Model
  | none => { m with refused := none }
  | some why => match c with
    | .add title _ => { m with refused := some why, adding := m.adding <|> some title }
    | .write k title notes title' notes' => { m with refused := some why, editing := m.editing <|> some ⟨⟨k, title, notes, "", ""⟩, title', notes'⟩ }
    | _ => { m with refused := some why }

def app : App rules where
  Model := Model
  Happens := Happens
  start := {}
  next := next
  answered := answered
  view := view

/-- Whole-history law: the board app never leaks drafts via links or CAS image fetches. -/
def promise : HistoryLaw rules := fun tr => ∀ e ∈ tr, e.links = [] ∧ e.fetches = []

private theorem list_flatMap_nil {A : Type} {xs : List A} {f : A → List String} (h : ∀ x ∈ xs, f x = []) : xs.flatMap f = [] := by
  induction xs with
  | nil => rfl
  | cons x xs ih => simp [h x List.mem_cons_self, ih fun y hy => h y (List.mem_cons_of_mem _ hy)]

private theorem view_quiet (k : Known rules) (m : Model) : (view k m).links = [] ∧ (view k m).fetches = [] := by
  have hb : ∀ lang, (boardView lang k.state m).links = [] ∧ (boardView lang k.state m).fetches = [] := by
    intro lang
    unfold boardView
    simp only [ui, View.each, View.links_all, View.fetches_all, List.flatMap_map]
    exact ⟨list_flatMap_nil fun _ _ => by simp [ui, cardView],
           list_flatMap_nil fun _ _ => by simp [ui, cardView]⟩
  have ht : ∀ lang, (tableView lang k.state m).links = [] ∧ (tableView lang k.state m).fetches = [] := by
    intro lang
    unfold tableView heading
    simp only [ui, View.each, View.links_all, View.fetches_all, List.flatMap_map, List.append_nil]
    exact ⟨list_flatMap_nil fun _ _ => by simp [ui], list_flatMap_nil fun _ _ => by simp [ui]⟩
  have hn : ∀ lang, (numbersView lang k.state m).links = [] ∧ (numbersView lang k.state m).fetches = [] := by
    intro lang
    unfold numbersView; simp [ui]
  have he : ∀ d, (editView k d).links = [] ∧ (editView k d).fetches = [] := fun d => by
    unfold editView; cases k.state.find d.was.key <;> cases d.fresh k.state <;> simp [ui, View.when]
  have ha : ∀ lang t, (addView lang t).links = [] ∧ (addView lang t).fetches = [] := fun lang t => by unfold addView; simp [ui]
  unfold view
  cases m.refused <;> cases m.tab <;> cases m.editing <;> cases m.adding <;>
    simp [ui, View.all, hb, ht, hn, he, ha]

theorem silent : app.Quiet := view_quiet

/-- **The app keeps the whole-history law** (command meaning and one-gesture-one-command hold for every app via `Guard.always_means`). -/
theorem keeps : app.KeepsHistory promise := by
  intro tr sent k m run
  induction run with
  | start k => intro e he; cases List.mem_singleton.mp he; exact view_quiet k _
  | told l _ ih => intro e he; rcases List.mem_append.mp he with h | h; exact ih e h; cases List.mem_singleton.mp h; exact view_quiet l _
  | answered _ _ _ ih => intro e he; rcases List.mem_append.mp he with h | h; exact ih e h; cases List.mem_singleton.mp h; exact view_quiet _ _
  | didLocal _ _ ih => intro e he; rcases List.mem_append.mp he with h | h; exact ih e h; cases List.mem_singleton.mp h; exact view_quiet _ _
  | didSend _ _ _ _ ih => intro e he; rcases List.mem_append.mp he with h | h; exact ih e h; cases List.mem_singleton.mp h; exact view_quiet _ _

end Board
