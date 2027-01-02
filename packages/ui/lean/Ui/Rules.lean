import Ui.Core
import Ui.Read

/-!
# Worlds, truthful `means`, the Guard, composable worlds, and whole-history laws

1. Every `World` fixes `means : State → (me : Reader) → Command → Option Sentence`. `me` is who reads it and in which language, so whatever is proved of a world or an app is proved in each of them.
2. The owner proves `SameEffect`, which `ui spec` asks for: the same words have the same effect (`Rules`) or are the same bytes for the key (`Signed`).
3. The Guard enforces `means` and one-gesture-one-command for **every** app, with zero proof required from its author (`Guard.always_means`, `Guard.on_the_log`).
4. Authors' proofs are freed for whole-history laws (`HistoryLaw`), liveness (`Liveness`), and 2-run leak-freedom (`NoLeak`) covering commands, links, and CAS image fetches.
5. An owner may also say `why` a command can't be sent. It is shown only where `means` refuses (`World.refusal_refused`), and sends nothing: `Guard.Run` doesn't ask for it.
6. `Together` lets one app span a ledger, a topic and the owner's acts, and `App.together` makes it of three apps, with what is proved of each.
-/

namespace Ui

/-- What the log says of an entry: the device that signed it and whose that is, a name that no other entry has, and its date. -/
structure Tx where
  device : String
  /-- The same on all devices of one person. -/
  who : String
  id : String
  time : Nat

/-- Who reads the words: whose device it is (`Tx.who`), and in which language they have them. -/
structure Reader where
  who : String
  lang : String
/-- The same person, where there are words in these languages alone: in theirs, or else in the first. -/
def Reader.of (me : Reader) (langs : List String) : Reader := if langs.elem me.lang then me else { me with lang := langs.headD me.lang }

/-- What an app is about: state, commands, and the owner's structured meaning for each command. -/
structure World where
  State : Type
  Command : Type
  /-- What a command says in this state for `me`. `none`: cannot be sent in this state. -/
  means : State → (me : Reader) → Command → Option Sentence
  /-- Why a command can't be sent in this state, for whoever would send it: "You have 50.00". It may say something of any command. Only what `means` refuses is shown with it (`World.refusal`). -/
  why : State → (me : Reader) → Command → Option String := fun _ _ _ => none
  /-- The languages that there are words in. The Guard asks in no others. Whoever reads none of them gets the first. -/
  langs : List String := ["en"]
  /-- The language of what is said of a command. It is the one that was asked for, but where a part of a page has no words in that one (`Together`). -/
  lang : (me : Reader) → Command → String := fun me _ => me.lang

/-- What stands beside the place of a command that can't be sent: the owner's reason. Nothing if it can be sent, or if something is in the reason that nobody would see. The Guard runs this very function. -/
def World.refusal (w : World) (s : w.State) (me : Reader) (c : w.Command) : Option String :=
  match w.means s me c with
  | some _ => none
  | none => match w.why s me c with
    | some t => if safeText t && decide (t ≠ "") then some t else none
    | none => none

/-- **Whatever has a reason beside it is refused**, in every world and with nothing to prove for its owner, and the reason is the owner's own, all of it safe to read. -/
theorem World.refusal_refused {w : World} {s : w.State} {me : Reader} {c : w.Command} {t : String} (h : w.refusal s me c = some t) :
    w.means s me c = none ∧ w.why s me c = some t ∧ safeText t = true := by
  unfold World.refusal at h
  split at h
  · cases h
  · rename_i refused
    split at h
    · rename_i u is
      split at h
      · rename_i ok
        cases h
        simp only [Bool.and_eq_true] at ok
        exact ⟨refused, is, ok.1⟩
      · cases h
    · cases h

/-- A topic of the log that follows these rules. -/
structure Rules extends World where
  start : State
  /-- The state that comes of it, or why it is refused (including failed preconditions). -/
  apply : State → Tx → Command → Except String State

instance : CoeOut Rules World := ⟨Rules.toWorld⟩

/-- **Same words, same effect:** two commands with the same structured `means` produce the exact same result under `apply`. It is asked of each language by itself. -/
def Rules.SameEffect (r : Rules) : Prop :=
  ∀ s tx lang c₁ c₂ w, r.means s ⟨tx.who, lang⟩ c₁ = some w → r.means s ⟨tx.who, lang⟩ c₂ = some w → r.apply s tx c₁ = r.apply s tx c₂

/-- A program whose rules live elsewhere, such as a ledger. A command goes there as bytes, and the Guard's key signs just those. -/
structure Signed extends World where
  /-- `once`: 32 bytes that no other command has. Nothing is signed if this is nothing. -/
  bytes : State → Command → (once : ByteArray) → Option ByteArray

instance : CoeOut Signed World := ⟨Signed.toWorld⟩

/-- **Same words, same bytes:** the same for a program whose rules live elsewhere. What two commands with the same words have the key sign is the same, but for `once`. -/
def Signed.SameEffect (r : Signed) : Prop :=
  ∀ s me c₁ c₂ w, r.means s me c₁ = some w → r.means s me c₂ = some w → ∀ once, r.bytes s c₁ once = r.bytes s c₂ once

structure Entry (r : Rules) where
  tx : Tx
  command : r.Command

def Rules.step (r : Rules) (s : r.State) (e : Entry r) : r.State := match r.apply s e.tx e.command with
  | .ok t => t
  | .error _ => s

/-- What every device has after these entries. -/
def Rules.after (r : Rules) (log : List (Entry r)) : r.State := log.foldl r.step r.start

/-- **What each accepted entry keeps holds always**, whoever wrote what. -/
theorem Rules.always {r : Rules} (Good : r.State → Prop) (start : Good r.start)
    (keeps : ∀ s tx c t, Good s → r.apply s tx c = .ok t → Good t) (log : List (Entry r)) : Good (r.after log) := by
  suffices ∀ s, Good s → Good (log.foldl r.step s) from this _ start
  induction log with
  | nil => exact fun _ h => h
  | cons e log ih =>
    refine fun s h => ih _ ?_
    unfold step
    split
    · exact keeps _ _ _ _ h (by assumption)
    · exact h

/-- What an owner does to the log itself, such as giving it a ledger. No topic's rules carry it out, and no bytes are signed for it but the log's own: the device does it, all of it as the command has it. -/
structure Acts extends World

instance : CoeOut Acts World := ⟨Acts.toWorld⟩

/-- **Same words, same act:** nothing in the command that the words don't say. -/
def Acts.SameEffect (r : Acts) : Prop :=
  ∀ s me c₁ c₂ w, r.means s me c₁ = some w → r.means s me c₂ = some w → c₁ = c₂

/-- One of each. -/
structure Each (A B C : Type) where
  ledger : A
  topic : B
  log : C
/-- One of them. -/
inductive One (A B C : Type)
  | ledger (it : A)
  | topic (it : B)
  | log (it : C)

/-- What one app is about that pays from a ledger, writes to a topic beside it, and has owner's acts. Each command is one of them, with the words of its own owner.
    A part that has none in somebody's language says what it says in its own first one, and that it does (`lang`). -/
structure Together where
  ledger : Signed
  topic : Rules
  log : Acts
def Together.toWorld (t : Together) : World where
  State := Each t.ledger.State t.topic.State t.log.State
  Command := One t.ledger.Command t.topic.Command t.log.Command
  means s me
    | .ledger c => t.ledger.means s.ledger (me.of t.ledger.langs) c
    | .topic c => t.topic.means s.topic (me.of t.topic.langs) c
    | .log c => t.log.means s.log (me.of t.log.langs) c
  why s me
    | .ledger c => t.ledger.why s.ledger (me.of t.ledger.langs) c
    | .topic c => t.topic.why s.topic (me.of t.topic.langs) c
    | .log c => t.log.why s.log (me.of t.log.langs) c
  langs := t.ledger.langs ++ t.topic.langs ++ t.log.langs
  lang me
    | .ledger c => t.ledger.lang (me.of t.ledger.langs) c
    | .topic c => t.topic.lang (me.of t.topic.langs) c
    | .log c => t.log.lang (me.of t.log.langs) c

instance : CoeOut Together World := ⟨Together.toWorld⟩

def Together.SameEffect (t : Together) : Prop := t.ledger.SameEffect ∧ t.topic.SameEffect ∧ t.log.SameEffect

/-- What the device knows: the state (authenticated by Chronolog), and who reads it. An app has the language from here too, for labels of its own. -/
structure Known (w : World) where
  state : w.State
  me : Reader

/-- An app: `next` handles purely local UI events `Happens` and can NEVER emit commands; commands live in `view` and pass through the Guard. -/
structure App (w : World) where
  Model : Type
  Happens : Type
  start : Model
  next : Known w → Model → Happens → Model
  /-- What became of a command: `none` if it was accepted, or why it was refused. -/
  answered : Model → w.Command → Option String → Model := fun m _ _ => m
  view : Known w → Model → View Happens w.Command

variable {w : World} {r : Rules}

/-- A command that the Guard let out: what the owner says of it, and what stood where somebody acted. -/
structure Sent (w : World) where
  known : Known w
  sentence : Sentence
  command : w.Command
  read : Read

/-- Observable trace of one step, for whole-history and 2-run non-interference laws. -/
structure TraceEvent (w : World) where
  sent : Option (Sent w)
  links : List String
  fetches : List String

/-- Any course of an app under the Guard. One gesture emits at most one command, and only if the owner's `means` has a sentence for it in this state and
    all of that was read (`Sentence.unread`). If the owner wants a sheet, the Guard shows one, whatever place the app has for the command: then `read` is what stood on the sheet. -/
inductive Guard.Run (p : App w) : List (TraceEvent w) → List (Sent w) → Known w → p.Model → Prop
  | start (k) : Guard.Run p [⟨none, (p.view k p.start).links, (p.view k p.start).fetches⟩] [] k p.start
  | told {tr sent k m} (l : Known w) : Guard.Run p tr sent k m →
      Guard.Run p (tr ++ [⟨none, (p.view l m).links, (p.view l m).fetches⟩]) sent l m
  | answered {tr sent k m} (c : w.Command) (why : Option String) : Guard.Run p tr sent k m →
      Guard.Run p (tr ++ [⟨none, (p.view k (p.answered m c why)).links, (p.view k (p.answered m c why)).fetches⟩]) sent k (p.answered m c why)
  | didLocal {tr sent k m words e} : Guard.Run p tr sent k m →
      (p.view k m).Did words (.local_ e) →
      Guard.Run p (tr ++ [⟨none, (p.view k (p.next k m e)).links, (p.view k (p.next k m e)).fetches⟩]) sent k (p.next k m e)
  | didSend {tr sent k m words kind c after sentence read} : Guard.Run p tr sent k m →
      (p.view k m).Did words (.send kind c after) →
      w.means k.state k.me c = some sentence →
      sentence.unread read = [] →
      Guard.Run p
        (tr ++ [⟨some ⟨k, sentence, c, read⟩, (p.view k (match after with | some e => p.next k m e | none => m)).links, (p.view k (match after with | some e => p.next k m e | none => m)).fetches⟩])
        (sent ++ [⟨k, sentence, c, read⟩]) k (match after with | some e => p.next k m e | none => m)

/-- **Every app is safe on command meaning, with zero proof from its author.**
    Whatever the app, every command that passed the Guard was allowed in that state and matched the owner's exact structured `means`. -/
theorem Guard.always_means {p : App w} {tr sent k m} (run : Guard.Run p tr sent k m) :
    ∀ x ∈ sent, w.means x.known.state x.known.me x.command = some x.sentence := by
  induction run with
  | start => intro x h; cases h
  | told _ _ ih => exact ih
  | answered _ _ _ ih => exact ih
  | didLocal _ _ ih => exact ih
  | didSend _ _ ok _ ih =>
    intro x h
    rcases List.mem_append.mp h with h | h
    · exact ih x h
    · cases List.mem_singleton.mp h; exact ok

/-- **Every command that went out was read**, whatever the app: all that the owner says of it stood there, and `Sentence.read_place`, `read_form` and
    the others say what that comes to for each kind of place. -/
theorem Guard.always_read {p : App w} {tr sent k m} (run : Guard.Run p tr sent k m) : ∀ x ∈ sent, x.sentence.unread x.read = [] := by
  induction run with
  | start => intro x h; cases h
  | told _ _ ih => exact ih
  | answered _ _ _ ih => exact ih
  | didLocal _ _ ih => exact ih
  | didSend _ _ _ all ih =>
    intro x h
    rcases List.mem_append.mp h with h | h
    · exact ih x h
    · cases List.mem_singleton.mp h; exact all

/-- **One gesture, one command:** every step in a Guard run emits at most one command. -/
theorem Guard.at_most_one_per_step {p : App w} {tr sent k m} (run : Guard.Run p tr sent k m) :
    sent.length ≤ tr.length := by
  induction run with
  | start => simp
  | told _ _ ih => simp; omega
  | answered _ _ _ ih => simp; omega
  | didLocal _ _ ih => simp; omega
  | didSend _ _ _ _ ih => simp; omega

/-- **What is asked of the Guard Worker**: its key signs the commands that passed the Guard, and no others. -/
def OnlySent (device : String) (sent : List (Sent (r : World))) (log : List (Entry r)) : Prop :=
  ∀ e ∈ log, e.tx.device = device → ∃ x ∈ sent, x.command = e.command

/-- **From gesture to log, for ANY app (no per-app proof required).** -/
theorem Guard.on_the_log {p : App (r : World)} {tr sent k m} (run : Guard.Run p tr sent k m)
    {device : String} {log : List (Entry r)} (only : OnlySent device sent log) :
    ∀ e ∈ log, e.tx.device = device → ∃ x ∈ sent, x.command = e.command ∧ r.means x.known.state x.known.me x.command = some x.sentence := fun e h mine => by
  obtain ⟨x, hx, is⟩ := only e h mine
  exact ⟨x, hx, is, Guard.always_means run x hx⟩

/-- **Same words, same effect, end to end:** under a `Rules.SameEffect` owner proof, any alternative command with the same Guard sentence would have had the exact same effect on the log. -/
theorem Guard.same_words_same_effect {p : App (r : World)} (same : r.SameEffect) {tr sent k m} (run : Guard.Run p tr sent k m)
    {x : Sent r} (hx : x ∈ sent) (tx : Tx) (who : tx.who = x.known.me.who) (c' : r.Command) (h' : r.means x.known.state x.known.me c' = some x.sentence) :
    r.apply x.known.state tx x.command = r.apply x.known.state tx c' := by
  have hx' := Guard.always_means run x hx
  have same := same x.known.state tx x.known.me.lang x.command c' x.sentence
  rw [who] at same
  exact same hx' h'

/-- **The key signs what the words say:** any other command with these words would have been the same bytes. -/
theorem Guard.same_words_same_bytes {r : Signed} {p : App (r : World)} (same : r.SameEffect) {tr sent k m} (run : Guard.Run p tr sent k m)
    {x : Sent r} (hx : x ∈ sent) (c' : r.Command) (h' : r.means x.known.state x.known.me c' = some x.sentence) (once : ByteArray) :
    r.bytes x.known.state x.command once = r.bytes x.known.state c' once :=
  same _ _ _ _ _ (Guard.always_means run x hx) h' once

/-- **From gesture to log, for an app over more than one:** what this device has in the topic, the topic's owner has words for, and those were read. -/
theorem Guard.on_the_topic {t : Together} {p : App (t : World)} {tr sent k m} (run : Guard.Run p tr sent k m) {device : String} {log : List (Entry t.topic)}
    (only : ∀ e ∈ log, e.tx.device = device → ∃ x ∈ sent, x.command = .topic e.command) :
    ∀ e ∈ log, e.tx.device = device → ∃ x ∈ sent, t.topic.means x.known.state.topic (x.known.me.of t.topic.langs) e.command = some x.sentence ∧ x.sentence.unread x.read = [] := fun e h mine => by
  obtain ⟨x, hx, is⟩ := only e h mine
  have ok := Guard.always_means run x hx
  rw [is] at ok
  exact ⟨x, hx, ok, Guard.always_read run x hx⟩

/-- **The key signs what the words say, there too.** -/
theorem Guard.same_bytes_together {t : Together} {p : App (t : World)} (same : t.SameEffect) {tr sent k m} (run : Guard.Run p tr sent k m)
    {x : Sent t} (hx : x ∈ sent) {c c' : t.ledger.Command} (is : x.command = .ledger c) (h' : t.ledger.means x.known.state.ledger (x.known.me.of t.ledger.langs) c' = some x.sentence) (once : ByteArray) :
    t.ledger.bytes x.known.state.ledger c once = t.ledger.bytes x.known.state.ledger c' once := by
  have ok := Guard.always_means run x hx
  rw [is] at ok
  exact same.1 _ _ _ _ _ ok h' once

-- ---- Whole-history laws, liveness, and 2-run non-interference

/-- A law over an app's full trace (commands, links, and CAS image fetches). -/
abbrev HistoryLaw (w : World) := List (TraceEvent w) → Prop

/-- An app keeps a whole-history law if every Guard run satisfies it. -/
def App.KeepsHistory (p : App w) (law : HistoryLaw w) : Prop :=
  ∀ tr sent k m, Guard.Run p tr sent k m → law tr

/-- Public projection of a trace event: strips private state from `Sent`, keeping only the command, links, and CAS image fetches. -/
structure PublicEvent (w : World) where
  command : Option w.Command
  links : List String
  fetches : List String

def TraceEvent.public (e : TraceEvent w) : PublicEvent w := ⟨e.sent.map (·.command), e.links, e.fetches⟩

/-- **2-run non-interference (no leaks):** if two runs view states that agree on all public data (`LowEq`), their public commands, outbound links, and CAS image fetches agree. -/
def App.NoViewLeak (p : App w) (LowEq : Known w → Known w → Prop) : Prop :=
  ∀ k₁ k₂ m, LowEq k₁ k₂ →
    (p.view k₁ m).links = (p.view k₂ m).links ∧ (p.view k₁ m).fetches = (p.view k₂ m).fetches

/-- **Liveness:** wherever `Ready` holds, somebody can do something that the Guard sends once it is read, and that is a `Target`. -/
def App.CanSend (p : App w) (Ready : Known w → p.Model → Prop) (Target : w.Command → Prop) : Prop :=
  ∀ tr sent k m, Guard.Run p tr sent k m → Ready k m →
    ∃ words kind c after sentence read, (p.view k m).Did words (.send kind c after) ∧ w.means k.state k.me c = some sentence ∧ sentence.unread read = [] ∧ Target c

-- ---- Apps made of apps

/-- Nothing on its screen goes out by itself: no links, and no images that it fetches. -/
def App.Quiet (p : App w) : Prop := ∀ k m, (p.view k m).links = [] ∧ (p.view k m).fetches = []
def quiet (w : World) : HistoryLaw w := fun tr => ∀ e ∈ tr, e.links = [] ∧ e.fetches = []
/-- Then nothing ever did. -/
theorem App.Quiet.keeps {p : App w} (is : p.Quiet) : p.KeepsHistory (quiet w) := by
  intro tr sent k m run
  induction run with
  | start => intro e he; cases List.mem_singleton.mp he; exact is _ _
  | told _ _ ih | answered _ _ _ ih | didLocal _ _ ih | didSend _ _ _ _ ih =>
    intro e he
    rcases List.mem_append.mp he with h | h
    · exact ih e h
    · cases List.mem_singleton.mp h; exact is _ _

variable {E' C' : Type}
def On.map (f : E → E') (g : C → C') : On E C → On E' C'
  | .here n e => .here n (f e)
  | .tells n h => .tells n fun v => (h v).map f
  | .picks n h => .picks n fun k => (h k).map f
  | .moves n h => .moves n fun a b => (h a b).map f
  | .sendHere n k c after => .sendHere n k (g c) (after.map f)
  | .sendTells n k h after => .sendTells n k (fun v => (h v).map g) fun v => (after v).map f
  | .sendPicks n k h after => .sendPicks n k (fun x => (h x).map g) fun x => (after x).map f
  | .sendMoves n k h after => .sendMoves n k (fun a b => (h a b).map g) fun a b => (after a b).map f
/-- The same screen, with other names for what happens on it and for its commands. -/
def View.map (f : E → E') (g : C → C') : View E C → View E' C'
  | .nothing => .nothing
  | .text s => .text s
  | .both a b => .both (a.map f g) (b.map f g)
  | .named k a => .named k (a.map f g)
  | .slot n a => .slot n (a.map f g)
  | .el n is on i => .el n is (on.map (On.map f g)) (i.map f g)

@[ui] theorem View.map_links {f : E → E'} {g : C → C'} : ∀ v : View E C, (v.map f g).links = v.links
  | .nothing | .text _ => rfl
  | .both a b => by simp only [View.map, View.links, map_links a, map_links b]
  | .named _ a | .slot _ a => by simp only [View.map, View.links, map_links a]
  | .el _ _ _ i => by simp only [View.map, View.links, map_links i]
@[ui] theorem View.map_fetches {f : E → E'} {g : C → C'} : ∀ v : View E C, (v.map f g).fetches = v.fetches
  | .nothing | .text _ => rfl
  | .both a b => by simp only [View.map, View.fetches, map_fetches a, map_fetches b]
  | .named _ a | .slot _ a => by simp only [View.map, View.fetches, map_fetches a]
  | .el _ _ _ i => by simp only [View.map, View.fetches, map_fetches i]

def Outcome.map (f : E → E') (g : C → C') : Outcome E C → Outcome E' C'
  | .local_ e => .local_ (f e)
  | .send k c after => .send k (g c) (after.map f)

section
variable {f : E → E'} {g : C → C'}
theorem View.map_hasModal : ∀ v : View E C, (v.map f g).hasModal = v.hasModal
  | .nothing | .text _ => rfl
  | .both a b => by simp only [View.map, View.hasModal, map_hasModal a, map_hasModal b]
  | .named _ a | .slot _ a => by simp only [View.map, View.hasModal, map_hasModal a]
  | .el _ _ _ i => by simp only [View.map, View.hasModal, map_hasModal i]
theorem View.map_words : ∀ v : View E C, (v.map f g).words = v.words
  | .nothing | .text _ => rfl
  | .both a b => by simp only [View.map, View.words, map_words a, map_words b]
  | .named _ a | .slot _ a => by simp only [View.map, View.words, map_words a]
  | .el _ _ _ i => by simp only [View.map, View.words, map_words i]
theorem Is.map_reads {is : Is} {v : View E C} : is.reads (v.map f g) = is.reads v := by simp only [Is.reads, View.map_words]
theorem View.map_picks {k w} : ∀ v : View E C, (v.map f g).Picks k w ↔ v.Picks k w
  | .nothing | .text _ => .rfl
  | .both a b => by simp only [View.map, View.Picks, map_picks a, map_picks b]
  | .named _ a | .slot _ a => by simp only [View.map, View.Picks, map_picks a]
  | .el _ _ _ i => by simp only [View.map, View.Picks, map_picks i, Is.map_reads]
theorem View.map_calls {k w} : ∀ v : View E C, (v.map f g).Calls k w ↔ v.Calls k w
  | .nothing | .text _ => .rfl
  | .both a b => by simp only [View.map, View.Calls, map_calls a, map_calls b]
  | .named _ a | .slot _ a => by simp only [View.map, View.Calls, map_calls a]
  | .el _ _ _ i => by simp only [View.map, View.Calls, map_calls i, Is.called, Is.map_reads]

theorem On.map_comes {is : Is} {i : View E C} {words} {out : Outcome E' C'} {o : On E C} (h : (o.map f g).Comes is (i.map f g) words out) :
    ∃ was, o.Comes is i words was ∧ out = was.map f g := by
  cases o <;> simp only [On.map, On.Comes, Is.map_reads, View.map_picks, View.map_calls, Option.map_eq_some_iff] at h ⊢
  · obtain ⟨r, rfl⟩ := h; exact ⟨_, ⟨r, rfl⟩, rfl⟩
  · obtain ⟨r, v, _, ⟨e, he, rfl⟩, rfl⟩ := h; exact ⟨_, ⟨r, v, e, he, rfl⟩, rfl⟩
  · obtain ⟨k, w, _, p, r, ⟨e, he, rfl⟩, rfl⟩ := h; exact ⟨_, ⟨k, w, e, p, r, he, rfl⟩, rfl⟩
  · obtain ⟨a, b, w, x, _, p, q, r, ⟨e, he, rfl⟩, rfl⟩ := h; exact ⟨_, ⟨a, b, w, x, e, p, q, r, he, rfl⟩, rfl⟩
  · obtain ⟨r, rfl⟩ := h; exact ⟨_, ⟨r, rfl⟩, rfl⟩
  · obtain ⟨r, v, _, ⟨c, hc, rfl⟩, rfl⟩ := h; exact ⟨_, ⟨r, v, c, hc, rfl⟩, rfl⟩
  · obtain ⟨k, w, _, p, r, ⟨c, hc, rfl⟩, rfl⟩ := h; exact ⟨_, ⟨k, w, c, p, r, hc, rfl⟩, rfl⟩
  · obtain ⟨a, b, w, x, _, p, q, r, ⟨c, hc, rfl⟩, rfl⟩ := h; exact ⟨_, ⟨a, b, w, x, c, p, q, r, hc, rfl⟩, rfl⟩
/-- **What somebody did on a part of a screen, they did on that part:** with the same words, and all that comes of it is the part's own. -/
theorem View.map_did {words} {out : Outcome E' C'} : ∀ {v : View E C}, (v.map f g).Did words out → ∃ was, v.Did words was ∧ out = was.map f g
  | .both a b, h => by
    simp only [View.map, View.Did, map_hasModal] at h
    rcases h with ⟨h, m⟩ | ⟨h, m⟩
    · obtain ⟨was, d, e⟩ := map_did h; exact ⟨was, .inl ⟨d, m⟩, e⟩
    · obtain ⟨was, d, e⟩ := map_did h; exact ⟨was, .inr ⟨d, m⟩, e⟩
  | .named _ a, h => map_did (v := a) h
  | .slot _ a, h => map_did (v := a) h
  | .el _ is on i, h => by
    simp only [View.map, View.Did, List.mem_map] at h
    rcases h with ⟨off, _, ⟨o, ho, rfl⟩, c⟩ | ⟨shut, h⟩
    · obtain ⟨was, c, e⟩ := On.map_comes c; exact ⟨was, .inl ⟨off, o, ho, c⟩, e⟩
    · obtain ⟨was, d, e⟩ := map_did h; exact ⟨was, .inr ⟨shut, d⟩, e⟩
end

inductive Part | ledger | topic | log
/-- Three apps as one. Each has its own model and hears only of its own. `shows`: which of them can be seen now, from the top. -/
def App.together {t : Together} (l : App (t.ledger : World)) (p : App (t.topic : World)) (a : App (t.log : World))
    (shows : Known (t : World) → Each l.Model p.Model a.Model → List Part) : App (t : World) where
  Model := Each l.Model p.Model a.Model
  Happens := One l.Happens p.Happens a.Happens
  start := ⟨l.start, p.start, a.start⟩
  next k m
    | .ledger e => { m with ledger := l.next ⟨k.state.ledger, k.me.of t.ledger.langs⟩ m.ledger e }
    | .topic e => { m with topic := p.next ⟨k.state.topic, k.me.of t.topic.langs⟩ m.topic e }
    | .log e => { m with log := a.next ⟨k.state.log, k.me.of t.log.langs⟩ m.log e }
  answered m c why := match c with
    | .ledger c => { m with ledger := l.answered m.ledger c why }
    | .topic c => { m with topic := p.answered m.topic c why }
    | .log c => { m with log := a.answered m.log c why }
  view k m := .all ((shows k m).map fun
    | .ledger => .named "ledger" ((l.view ⟨k.state.ledger, k.me.of t.ledger.langs⟩ m.ledger).map .ledger .ledger)
    | .topic => .named "topic" ((p.view ⟨k.state.topic, k.me.of t.topic.langs⟩ m.topic).map .topic .topic)
    | .log => .named "log" ((a.view ⟨k.state.log, k.me.of t.log.langs⟩ m.log).map .log .log))

/-- Whatever somebody does on several of them, they do on one. -/
theorem View.did_all {words : List String} {out : Outcome E C} : ∀ {vs : List (View E C)}, (View.all vs).Did words out → ∃ v ∈ vs, v.Did words out
  | v :: vs, h => by
    rcases h with ⟨h, _⟩ | ⟨h, _⟩
    · exact ⟨v, List.mem_cons_self, h⟩
    · obtain ⟨u, hu, d⟩ := View.did_all (vs := vs) h; exact ⟨u, List.mem_cons_of_mem _ hu, d⟩
/-- **Each command comes of its own part, and only while that can be seen.** So what is proved of the screen of a part holds for the whole. -/
theorem App.together_did {t : Together} {l : App (t.ledger : World)} {p : App (t.topic : World)} {a : App (t.log : World)} {shows}
    {k : Known (t : World)} {m : (App.together l p a shows).Model} {words : List String} {kind : PlaceKind} {c : (t : World).Command} {after}
    (did : ((App.together l p a shows).view k m).Did words (.send kind c after)) : match c with
      | .ledger c => .ledger ∈ shows k m ∧ ∃ after, (l.view ⟨k.state.ledger, k.me.of t.ledger.langs⟩ m.ledger).Did words (.send kind c after)
      | .topic c => .topic ∈ shows k m ∧ ∃ after, (p.view ⟨k.state.topic, k.me.of t.topic.langs⟩ m.topic).Did words (.send kind c after)
      | .log c => .log ∈ shows k m ∧ ∃ after, (a.view ⟨k.state.log, k.me.of t.log.langs⟩ m.log).Did words (.send kind c after) := by
  obtain ⟨_, hv, did⟩ := View.did_all did
  obtain ⟨x, hx, rfl⟩ := List.mem_map.mp hv
  cases x
  · obtain ⟨was, d, e⟩ := View.map_did (v := l.view ⟨k.state.ledger, k.me.of t.ledger.langs⟩ m.ledger) did
    cases was <;> cases e
    exact ⟨hx, _, d⟩
  · obtain ⟨was, d, e⟩ := View.map_did (v := p.view ⟨k.state.topic, k.me.of t.topic.langs⟩ m.topic) did
    cases was <;> cases e
    exact ⟨hx, _, d⟩
  · obtain ⟨was, d, e⟩ := View.map_did (v := a.view ⟨k.state.log, k.me.of t.log.langs⟩ m.log) did
    cases was <;> cases e
    exact ⟨hx, _, d⟩

/-- **Of quiet apps comes a quiet one.** -/
theorem App.Quiet.together {t : Together} {l : App (t.ledger : World)} {p : App (t.topic : World)} {a : App (t.log : World)} {shows}
    (hl : l.Quiet) (hp : p.Quiet) (ha : a.Quiet) : (App.together l p a shows).Quiet := by
  intro k m
  simp only [App.together, View.links_all, View.fetches_all, List.flatMap_eq_nil_iff, List.mem_map]
  constructor <;> (rintro _ ⟨x, _, rfl⟩; cases x)
  · exact (View.map_links _).trans (hl _ _).1
  · exact (View.map_links _).trans (hp _ _).1
  · exact (View.map_links _).trans (ha _ _).1
  · exact (View.map_fetches _).trans (hl _ _).2
  · exact (View.map_fetches _).trans (hp _ _).2
  · exact (View.map_fetches _).trans (ha _ _).2

end Ui
