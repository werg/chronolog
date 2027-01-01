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

structure Lane where
  key : String
  label : String
  deriving DecidableEq, BEq
def lanes : List Lane := [⟨"todo", "To do"⟩, ⟨"doing", "Doing"⟩, ⟨"review", "Review"⟩, ⟨"done", "Done"⟩]
def isLane (l : String) : Bool := lanes.any (·.key = l)
def laneLabel (l : String) : Option String := (lanes.find? (·.key = l)).map (·.label)
def State.find (s : State) (key : String) : Option Task := s.tasks.find? (·.key = key)
/-- No other card is called that. -/
def State.only (s : State) (key title : String) : Bool := s.tasks.all fun t => decide (t.title = title → t.key = key)
def changed : String := "This card was changed before your edit arrived"
def change (s : State) (key : String) (as_ : Task → Bool) (f : Task → Task) : Except String State :=
  match s.find key with
  | none => .error "There is no such card"
  | some t => if !as_ t then .error changed
      else .ok { s with tasks := s.tasks.map fun x => if x.key = key then f x else x }

/-- Which card it is, where another one has the same name: all that somebody can tell them apart by. -/
def Task.which (t : Task) : List Field := [⟨"Card", t.title⟩, ⟨"In", (laneLabel t.lane).getD t.lane⟩, ⟨"Its notes", t.notes⟩, ⟨"Its number", t.key⟩]

/-- What each command says. A card is known by its title. If two have the same, a sheet says more of the one that is meant. -/
def means (s : State) (me : String) : Command → Option Sentence
  | .add title l => match laneLabel l with
      | some ln => if title ≠ "" then some { kind := .form, title := "New card", fields := [⟨"Title", title⟩], confirm := some ("Add to " ++ ln) } else none
      | none => none
  | .move k expected l => match s.find k, laneLabel l with
      | some t, some ln =>
          if t.title ≠ expected then none
          else if s.only k expected then some { title := "Move card", fields := [⟨"Card", expected⟩, ⟨"To", ln⟩] }
          else some { kind := .sheet, title := "Move card", fields := ⟨"To", ln⟩ :: t.which, confirm := some "Move" }
      | _, _ => none
  | .write k expected expectedNotes title notes => match s.find k with
      | some t =>
          if t.title ≠ expected ∨ t.notes ≠ expectedNotes ∨ title = "" then none
          else if s.only k expected then some { kind := .form, title := "Edit card: " ++ expected, fields := [⟨"Title", title⟩, ⟨"Notes", notes⟩], confirm := some "Save" }
          else some { kind := .sheet, title := "Edit card", fields := ⟨"New title", title⟩ :: ⟨"New notes", notes⟩ :: t.which, confirm := some "Save" }
      | none => none
  | .remove k expected => match s.find k with
      | some t =>
          if t.title ≠ expected ∨ t.by_ ≠ me then none
          else if s.only k expected then some { title := "Remove " ++ expected }
          else some { kind := .sheet, title := "Remove card", fields := t.which, confirm := some "Remove" }
      | none => none

def untitled : String := "A card needs a title"
def notYours : String := "Only whoever wrote a card can remove it"
/-- Why a card can't be saved or removed, where its button is. What somebody else changed meanwhile the app itself shows. -/
def why (s : State) (me : String) : Command → Option String
  | .add title _ => if title = "" then some untitled else none
  | .move _ _ _ => none
  | .write _ _ _ title _ => if title = "" then some untitled else none
  | .remove k _ => match s.find k with
      | some t => if t.by_ = me then none else some notYours
      | none => none

def rules : Rules where
  State := State
  Command := Command
  means := means
  why := why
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

private theorem laneLabel_is {l ln : String} (h : laneLabel l = some ln) :
    (l = "todo" ∧ ln = "To do") ∨ (l = "doing" ∧ ln = "Doing") ∨ (l = "review" ∧ ln = "Review") ∨ (l = "done" ∧ ln = "Done") := by
  unfold laneLabel lanes at h
  simp only [List.find?_cons, List.find?_nil] at h
  split at h
  · simp_all
  · split at h
    · simp_all
    · split at h
      · simp_all
      · split at h <;> simp_all

private theorem laneLabel_inj {l₁ l₂ ln : String} (h₁ : laneLabel l₁ = some ln) (h₂ : laneLabel l₂ = some ln) : l₁ = l₂ := by
  have a := laneLabel_is h₁
  have b := laneLabel_is h₂
  rcases a with ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩ <;>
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
theorem same_effect : rules.SameEffect := by
  intro s tx c₁ c₂ w h₁ h₂
  have key : ∀ {k t}, s.find k = some t → t.key = k := fun h => (find_key h).2
  have was : ∀ {k e n t m}, rules.means s tx.who (.write k e n t m) = some w → ∃ x, s.find k = some x ∧ e = x.title ∧ n = x.notes := by
    intro k e n t m h
    simp only [rules, means] at h
    repeat' (split at h <;> try cases h)
    all_goals (rename_i x is ok _; simp only [not_or, Decidable.not_not] at ok; exact ⟨x, is, ok.1.symm, ok.2.1.symm⟩)
  cases c₁ <;> cases c₂
  case write.write k₁ e₁ n₁ _ _ k₂ e₂ n₂ _ _ =>
    obtain ⟨x₁, f₁, rfl, rfl⟩ := was h₁
    obtain ⟨x₂, f₂, rfl, rfl⟩ := was h₂
    have k : k₁ = k₂ := by
      simp only [rules, means, Task.which, f₁, f₂] at h₁ h₂
      repeat' (split at h₁ <;> try cases h₁)
      all_goals repeat' (split at h₂ <;> try cases h₂)
      all_goals simp only [Option.some.injEq, Sentence.mk.injEq, List.cons.injEq, Field.mk.injEq, true_and, and_true] at h₂
      · rename_i only₁ _ _
        exact only_one only₁ f₂ (str_append_left_inj h₂.1)
      · rw [← key f₁, ← key f₂, h₂.2.2.2.2.2]
    subst k
    cases f₁.symm.trans f₂
    simp only [rules, means, Task.which, f₁] at h₁ h₂
    repeat' (split at h₁ <;> try cases h₁)
    all_goals repeat' (split at h₂ <;> try cases h₂)
    all_goals simp_all
  all_goals simp only [rules, means, Task.which] at h₁ h₂
  all_goals repeat' (split at h₁ <;> try cases h₁)
  all_goals repeat' (split at h₂ <;> try cases h₂)
  all_goals simp_all only [Option.some.injEq, Sentence.mk.injEq, List.cons.injEq, Field.mk.injEq, not_or, Decidable.not_not, reduceCtorEq, false_and, and_false, true_and, and_true]
  · rename_i l₁ _ _ _ _ is₁ _ _ _ is₂ _
    have ln := str_append_left_inj h₂.2
    subst ln; rw [laneLabel_inj is₁ is₂]
  · rename_i k₁ e l₁ k₂ l₂ _ _ _ _ _ is₁ _ _ t₂ _ only₁ f₂ is _ is₂
    rw [only_one only₁ f₂ is, laneLabel_inj is₁ is₂]
  · rename_i f₁ is₁ _ _ _ _ _ _ f₂ is₂ _
    rw [← key f₁, ← key f₂, h₂.2.2.2.2, laneLabel_inj is₁ is₂]
  · rename_i only₁ f₂ is₂ _
    have e := str_append_left_inj h₂
    subst e
    rw [only_one only₁ f₂ is₂.1]
  · rename_i f₁ _ _ _ _ f₂ _
    rw [← key f₁, ← key f₂, h₂.2.2.2]

/-- **What can be sent in this state is done in this state**, and refused if what they saw of the card isn't so any more. -/
theorem means_true {s : State} {tx : Tx} {c : Command} {w : Sentence} (h : means s tx.who c = some w) (new : s.find tx.id = none) : (rules.apply s tx c).isOk = true := by
  have lane : ∀ {l ln}, laneLabel l = some ln → isLane l = true := fun h => by rcases laneLabel_is h with ⟨rfl, _⟩ | ⟨rfl, _⟩ | ⟨rfl, _⟩ | ⟨rfl, _⟩ <;> decide
  cases c <;> simp only [means] at h
  all_goals repeat' (split at h <;> try cases h)
  all_goals first
    | simp_all [rules, change, lane ‹_›, Except.isOk, Except.toBool]
    | simp_all [rules, change, Except.isOk, Except.toBool]

/-- **Nothing has a reason that the log would take:** what the page says can't be done, no other way does either. -/
theorem why_refused {s : State} {tx : Tx} {c : Command} {t : String} (h : why s tx.who c = some t) : (rules.apply s tx c).isOk = false := by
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
def laneName (l : String) : String := (laneLabel l).getD l
def cell (column : String) (t : Task) : String := if column = "lane" then laneName t.lane else t.title

def cardView (t : Task) : V :=
  <Draggable value={t.key}><Card variant="outlined"><CardActionArea onClick={.open_ t.key} sx={{p: 1.5}}>{t.title}</CardActionArea></Card></Draggable>
def boardView (s : State) (m : Model) : V :=
  <DragArea sendMove={fun k l => match s.find k with
      | some t => if t.lane == l then none else some (.move k t.title l)
      | none => none} afterMove={fun _ _ => .cleared}>
    <Box sx={{display: "grid", gridAutoFlow: "column", gridAutoColumns: "minmax(168px, 1fr)", gap: 1.5, overflowX: "auto"}}>
      {.each lanes (·.key) fun l =>
        <Droppable value={l.key} label={l.label}>
          <Stack spacing={1} sx={{minHeight: 200}}>{.each ((m.found s).filter (·.lane = l.key)) (·.key) cardView}</Stack>
        </Droppable>}
    </Box>
  </DragArea>

def heading (m : Model) (column label : String) : V :=
  <TableCell><TableSortLabel active={m.sort.column == column} direction={if m.sort.down then "desc" else "asc"} onClick={.sort column}>{label}</TableSortLabel></TableCell>
def Sorting.before (by_ : Sorting) (a b : Task) : Bool := if by_.down then upTo (cell by_.column b) (cell by_.column a) else upTo (cell by_.column a) (cell by_.column b)
def tableView (s : State) (m : Model) : V :=
  <TableContainer><Table>
    <TableHead><TableRow>{heading m "title" "Title"}{heading m "lane" "Lane"}</TableRow></TableHead>
    <TableBody>{.each (sorted m.sort.before (m.found s)) (·.key) fun t =>
      <TableRow hover>
        <TableCell><Button size="small" onClick={.open_ t.key}>{t.title}</Button></TableCell>
        <TableCell>{laneName t.lane}</TableCell>
      </TableRow>}</TableBody>
  </Table></TableContainer>
def numbersView (s : State) (m : Model) : V :=
  <BarChart height={280} xAxis={[{scaleType: "band", data: lanes.map (·.label)}]} series={[{label: "Cards", data: lanes.map fun l => ((m.found s).filter (·.lane = l.key)).length}]}/>

/-- The card is still as they saw it. -/
def Draft.fresh (d : Draft) (s : State) : Bool := (s.find d.was.key).any fun t => t.title == d.was.title && t.notes == d.was.notes
def editView (k : Known rules) (d : Draft) : V :=
  <Drawer anchor="right" open onClose={.noted}>
    <DialogTitle>{"Edit card: " ++ d.was.title}</DialogTitle>
    <DialogContent>
      <Stack spacing={2} sx={{pt: 1, width: "min(400px, 80vw)"}}>
        {match k.state.find d.was.key with
          | none => <Alert severity="warning">Somebody removed this card meanwhile</Alert>
          | some t => .when (!d.fresh k.state) <Alert severity="warning"><AlertTitle>Somebody changed this card meanwhile</AlertTitle><Typography>{t.title}</Typography><Typography>{t.notes}</Typography><Button color="inherit" size="small" onClick={.seen t}>Replace it with mine</Button></Alert>}
        <TextField label="Title" value={d.title} error={d.title == ""} onChange={fun t => .draft { d with title := t }}/>
        <TextField label="Notes" multiline minRows={5} value={d.notes} onChange={fun t => .draft { d with notes := t }}/>
      </Stack>
    </DialogContent>
    <DialogActions>
      <Button color="error" disabled={!(d.fresh k.state && (k.state.find d.was.key).any (·.by_ == k.me))} send={Command.remove d.was.key d.was.title} after={.noted}>Remove</Button>
      <Button onClick={.noted}>Close</Button>
      <Button variant="contained" disabled={d.title == "" || !d.fresh k.state} sendForm={Command.write d.was.key d.was.title d.was.notes d.title d.notes} after={.noted}>Save</Button>
    </DialogActions>
  </Drawer>
def addView (title : String) : V :=
  <Dialog fullWidth maxWidth="xs" open onClose={.adding none}>
    <DialogTitle>New card</DialogTitle>
    <DialogContent><TextField fullWidth autoFocus margin="dense" label="Title" placeholder="What is there to do?" value={title} onChange={fun t => .adding (some t)} sendEnter={Command.add title "todo"} after={.adding none}/></DialogContent>
    <DialogActions><Button onClick={.adding none}>Cancel</Button><Button variant="contained" disabled={title == ""} sendForm={Command.add title "todo"} after={.adding none}>Add to To do</Button></DialogActions>
  </Dialog>

def view (k : Known rules) (m : Model) : V := .all [
  <Container maxWidth="lg" sx={{py: 3}}>
    <Stack spacing={2}>
      <Typography variant="h5">Tasks</Typography>
      <Stack direction="row" spacing={2} sx={{justifyContent: "space-between"}}>
        <TextField size="small" type="search" label="Search" value={m.search} onChange={.search}/>
        <Button variant="contained" onClick={.adding (some "")}>New card</Button>
      </Stack>
      {match m.refused with
        | some why => <Alert severity="error"><AlertTitle>That was not done</AlertTitle>{why}</Alert>
        | none => .nothing}
      <Tabs aria-label="View" value={m.tab.key} onChange={fun t => .show_ (.of t)}><Tab value="board" label="Board"/><Tab value="table" label="Table"/><Tab value="numbers" label="Numbers"/></Tabs>
      {match m.tab with
        | .board => boardView k.state m
        | .table => tableView k.state m
        | .numbers => numbersView k.state m}
    </Stack>
  </Container>,
  match m.editing with | some d => editView k d | none => .nothing,
  match m.adding with | some t => addView t | none => .nothing]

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
  have hb : (boardView k.state m).links = [] ∧ (boardView k.state m).fetches = [] := by
    unfold boardView
    simp only [ui, View.each, View.links_all, View.fetches_all, List.flatMap_map]
    exact ⟨list_flatMap_nil fun _ _ => by simp [ui, cardView],
           list_flatMap_nil fun _ _ => by simp [ui, cardView]⟩
  have ht : (tableView k.state m).links = [] ∧ (tableView k.state m).fetches = [] := by
    unfold tableView heading
    simp only [ui, View.each, View.links_all, View.fetches_all, List.flatMap_map, List.append_nil]
    exact ⟨list_flatMap_nil fun _ _ => by simp [ui], list_flatMap_nil fun _ _ => by simp [ui]⟩
  have hn : (numbersView k.state m).links = [] ∧ (numbersView k.state m).fetches = [] := by
    unfold numbersView; simp [ui]
  have he : ∀ d, (editView k d).links = [] ∧ (editView k d).fetches = [] := fun d => by
    unfold editView; cases k.state.find d.was.key <;> cases d.fresh k.state <;> simp [ui, View.when]
  have ha : ∀ t, (addView t).links = [] ∧ (addView t).fetches = [] := fun t => by unfold addView; simp [ui]
  unfold view
  cases m.refused <;> cases m.tab <;> cases m.editing <;> cases m.adding <;>
    simp [ui, View.all, hb.1, hb.2, ht.1, ht.2, hn.1, hn.2, he, ha]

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
