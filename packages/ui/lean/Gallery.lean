import Ui
open Ui

/-! # One of everything, for a test in browsers (`packages/ui/test/gallery.ts`).
    Exercises all four sending places (action, direct input, whole form, confirmation sheet) and local controls. -/

namespace Gallery

structure State where
  heard : List String
  deriving DecidableEq, BEq
structure Command where
  kind : PlaceKind
  label : String
  what : String
  fields : List Field := []
  deriving DecidableEq

def means (_ : State) (_ : String) (c : Command) : Option Sentence :=
  some ⟨c.kind, c.label, c.fields, if c.kind = .form then some "Keep it" else none, "en"⟩

def rules : Rules where
  State := State
  Command := Command
  means := means
  start := ⟨[]⟩
  apply s _ c := .ok ⟨s.heard ++ [c.what]⟩

def promise : HistoryLaw rules := fun _ => True

/-- What was set last at each place. -/
abbrev Model := List (String × String)
inductive Happens
  | setLocal (at_ what : String)
  | show_ (what : String)
def Model.get (m : Model) (at_ : String) (or_ : String := "") : String := ((m.find? (·.1 = at_)).map (·.2)).getD or_
def Model.nat (m : Model) (at_ : String) (or_ : Nat) : Nat := ((List.range 101).find? fun n => toString n = m.get at_).getD or_
def set (m : Model) (at_ what : String) : Model := (at_, what) :: m.filter (·.1 ≠ at_)
def next (_ : Known rules) (m : Model) : Happens → Model
  | .setLocal a w => set (if a = "Shown" then m else set m "Shown" "") a w
  | .show_ w => set m "Shown" w

abbrev V := View Happens Command
def yes (b : Bool) : String := if b then "yes" else "no"
def on (b : Bool) : String := if b then "on" else "off"
def cmd (k : PlaceKind) (lbl a w : String) : Command := ⟨k, lbl, a ++ ": " ++ w, []⟩
/-- What a control called `lbl` sends: the owner says what it was set to in the words that stand there. -/
def ctl (lbl a w : String) (words : String := w) : Option Command := some ⟨.input, lbl, a ++ ": " ++ w, [⟨lbl, words⟩]⟩
def part (title : String) (v : V) : V := <Card variant="outlined"><CardHeader title={title}/><CardContent><Stack spacing={2} sx={{alignItems: "flex-start"}}>{v}</Stack></CardContent></Card>
def fruits : List (String × String) := [("a", "Apple"), ("b", "Banana"), ("c", "Cherry")]
def fruitName (k : String) : String := ((fruits.find? (·.1 == k)).map (·.2)).getD k

def pressed : V := part "Pressed" <| .all [
  <ButtonGroup variant="outlined">
    <Button send={cmd .action "One" "Button" "one"} after={.setLocal "Button" "one"}>One</Button>
    <Button send={cmd .action "Two" "Button" "two"} after={.setLocal "Button" "two"} startIcon={<Icon symbol="check"/>}>Two</Button>
    <Button disabled send={cmd .action "Off" "Button" "off"}>Off</Button>
  </ButtonGroup>,
  <IconButton aria-label="Refresh" send={cmd .action "Refresh" "IconButton" "pressed"} after={.setLocal "IconButton" "pressed"}><Icon symbol="refresh"/></IconButton>,
  <Fab variant="extended" size="small" send={cmd .action "Float" "Fab" "pressed"} after={.setLocal "Fab" "pressed"}>Float</Fab>,
  <Stack direction="row" spacing={1}>
    <Chip label="Chip" send={cmd .action "Chip" "Chip" "pressed"} after={.setLocal "Chip" "pressed"}/>
    <Chip label="Only there" color="success" variant="outlined" avatar={<Avatar>O</Avatar>}/>
    <Img cas="9ae5654337977df57722f6bafc820dc1afaaf824e7c4ccc3d63fc2971f025dc2" alt="A red square" width={12} height={12}/><Img cas="2cd520f1792cf36d3ccc4c7e428faafa1cd028cfab6f22775fd7797334565ea9" alt="Nobody has this picture"/>
  </Stack>,
  <Card><CardActionArea send={cmd .action "A card to press" "CardActionArea" "pressed"} after={.setLocal "CardActionArea" "pressed"}><CardContent>A card to press</CardContent></CardActionArea></Card>,
  <Link href="https://example.com/a" underline="hover">A place elsewhere</Link>]

def typed (m : Model) : V := part "Typed" <| .all [
  <TextField label="Name" value={m.get "TextField"} helperText="As others know you" sendChange={fun s => ctl "Name" "TextField" s} afterChange={Happens.setLocal "TextField"}/>,
  <TextField label="Long" multiline minRows={2} value={m.get "Long"} sendChange={fun s => ctl "Long" "Long" s} afterChange={Happens.setLocal "Long"}/>,
  <TextField label="Day" type="date" value={m.get "Day" "2026-12-25"} sendChange={fun s => ctl "Day" "Day" s} afterChange={Happens.setLocal "Day"}/>,
  <TextField label="Secret" type="password" value={m.get "Secret"} sendChange={fun s => ctl "Secret" "Secret" s} afterChange={Happens.setLocal "Secret"}/>,
  <TextField label="Not now" disabled value="Fixed"/>,
  <Editor label="Notes" language="markdown" value={m.get "Editor" "# Start"} sendChange={fun s => ctl "Notes" "Editor" s} afterChange={Happens.setLocal "Editor"}/>]

def chosen (m : Model) : V := part "Chosen" <| .all [
  <Tabs aria-label="Kind" value={m.get "Tabs" "a"} sendChange={fun k => ctl "Kind" "Tabs" k (fruitName k)} afterChange={Happens.setLocal "Tabs"}>{.each fruits (·.1) fun f => <Tab value={f.1} label={f.2}/>}</Tabs>,
  <Select size="small" label="Fruit" value={m.get "Select" "a"} sendChange={fun k => ctl "Fruit" "Select" k (fruitName k)} afterChange={Happens.setLocal "Select"} sx={{minWidth: 160}}>{.each fruits (·.1) fun f => <MenuItem value={f.1}>{f.2}</MenuItem>}</Select>,
  <Search size="small" label="Find" value={m.get "Search"} sendChange={fun k => ctl "Find" "Search" k (fruitName k)} afterChange={Happens.setLocal "Search"} sx={{width: 220}}>{.each fruits (·.1) fun f => <MenuItem value={f.1}>{f.2}</MenuItem>}</Search>,
  <FormControl><FormLabel>One of them</FormLabel><RadioGroup aria-label="One of them" row value={m.get "RadioGroup" "a"} sendChange={fun k => ctl "One of them" "RadioGroup" k ("Take " ++ fruitName k)} afterChange={Happens.setLocal "RadioGroup"}>{.each fruits (·.1) fun f => <FormControlLabel value={f.1} label={"Take " ++ f.2} control={<Radio/>}/>}</RadioGroup></FormControl>,
  <ToggleButtonGroup aria-label="Only" exclusive size="small" value={m.get "ToggleButtonGroup" "a"} sendChange={fun k => ctl "Only" "ToggleButtonGroup" k ("Only " ++ fruitName k)} afterChange={Happens.setLocal "ToggleButtonGroup"}>{.each fruits (·.1) fun f => <ToggleButton value={f.1}>{"Only " ++ f.2}</ToggleButton>}</ToggleButtonGroup>,
  <FormGroup>
    <FormControlLabel label="Agreed" checked={m.get "Checkbox" == "yes"} sendChange={fun b => ctl "Agreed" "Checkbox" (yes b) (on b)} afterChange={fun b => Happens.setLocal "Checkbox" (yes b)} control={<Checkbox/>}/>
    <FormControlLabel label="Awake" checked={m.get "Switch" == "yes"} sendChange={fun b => ctl "Awake" "Switch" (yes b) (on b)} afterChange={fun b => Happens.setLocal "Switch" (yes b)} control={<Switch/>}/>
  </FormGroup>,
  <Rating aria-label="Stars" value={m.nat "Rating" 2} sendChange={fun n => ctl "Stars" "Rating" (toString n)} afterChange={fun n => Happens.setLocal "Rating" (toString n)}/>,
  <Slider aria-label="Volume" value={m.nat "Slider" 30} sendChange={fun n => ctl "Volume" "Slider" (toString n)} afterChange={fun n => Happens.setLocal "Slider" (toString n)} sx={{width: 220}}/>]

def moved (m : Model) : V := part "Moved"
  <DragArea sendMove={fun a b => some ⟨.action, "Move", "DragArea: " ++ a ++ " onto " ++ b, [⟨"What", "Take me"⟩, ⟨"To", if b = "left" then "Left" else "Right"⟩]⟩} afterMove={fun a b => .setLocal "DragArea" (a ++ " onto " ++ b)}>
    <Stack direction="row" spacing={2}>{.each [("left", "Left"), ("right", "Right")] (·.1) fun l =>
      <Droppable value={l.1} label={l.2}><Box sx={{width: 160, minHeight: 60}}>{.when ((m.get "DragArea" "it onto left") == "it onto " ++ l.1) <Draggable value="it"><Paper sx={{p: 1}}>Take me</Paper></Draggable>}</Box></Droppable>}</Stack>
  </DragArea>

def form (m : Model) : V := part "Where you live" <| .all [
  <TextField label="Street" value={m.get "Street"} onChange={Happens.setLocal "Street"}/>,
  <FormControlLabel label="By post" checked={m.get "Post" == "yes"} onChange={fun b => .setLocal "Post" (yes b)} control={<Checkbox/>}/>,
  <Button sendForm={⟨.form, "Where you live", "Form: " ++ m.get "Street", [⟨"Street", m.get "Street"⟩, ⟨"By post", on (m.get "Post" == "yes")⟩]⟩} after={.setLocal "Form" "kept"}>Keep it</Button>]

def sheet_ : V := part "Sheet"
  <Button variant="contained" sendSheet={⟨.sheet, "Confirm sheet", "Sheet: confirmed", [⟨"What", "All of it"⟩]⟩} after={.setLocal "Sheet" "confirmed"}>Confirm sheet</Button>

def view (k : Known rules) (m : Model) : V :=
  <Container maxWidth="md" sx={{py: 2}}>
    <Typography>Heard {toString k.state.heard.length}</Typography><Typography>{(k.state.heard.getLast?).getD "Nothing yet"}</Typography>
    <Stack spacing={2}>{pressed}{typed m}{chosen m}{moved m}{form m}{sheet_}</Stack>
  </Container>

def app : App rules where
  Model := Model
  Happens := Happens
  start := []
  next := next
  view := view

theorem keeps : app.KeepsHistory promise := fun _ _ _ _ _ => trivial

end Gallery
