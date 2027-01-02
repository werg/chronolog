import Ui.Rules

/-!
# One app over several of a kind

An app over one ledger gives the same app over any number of them (`Signed.many`, `App.many`), without anything to prove anew:

- each command is shown under the name of the one that it goes to, and its bytes are made from that one's state alone (`Signed.many_sound`);
- the same words are the same bytes there too (`Signed.many_same_effect`);
- **what one of them is sent is what the app over that one alone sends** (`App.many_part`). So each theorem about what the app sends holds for every one of them.

The page gives the names, and never one name twice. `App.Part` is the general form: an app that has another one in it, so also the ledger's on a page with more on it (`App.together_ledger`).
-/

namespace Ui

-- ---- An app that is in another one

/-- What an app is after a command went out. -/
def App.then_ {w : World} (p : App w) (k : Known w) (m : p.Model) : Option p.Happens → p.Model
  | some e => p.next k m e
  | none => m

private theorem Guard.Run.sends {w : World} {p : App w} {tr sent m} {x : Sent w} {words kind after} (run : Guard.Run p tr sent x.known m)
    (did : (p.view x.known m).Did words (.send kind x.command after)) (ok : w.means x.known.state x.known.me x.command = some x.sentence) (all : x.sentence.unread x.read = [])
    (l : Known w) : ∃ tr', Guard.Run p tr' (sent ++ [x]) l (p.then_ x.known m after) := by
  cases after <;> exact ⟨_, .told l (.didSend run did ok all)⟩

/-- `p` is a part of `q`: `model` is what `q` has of it, and `sent` what a command of `q` is there, or nothing if it isn't one of this part's. -/
structure App.Part {w v : World} (q : App w) (p : App v) where
  model : q.Model → p.Model
  sent : Sent w → Option (Sent v)
  start : model q.start = p.start
  answered : ∀ m c why, model (q.answered m c why) = model m ∨ ∃ c', model (q.answered m c why) = p.answered (model m) c' why
  local_ : ∀ {k m words e}, (q.view k m).Did words (.local_ e) →
    model (q.next k m e) = model m ∨ ∃ l words' e', (p.view l (model m)).Did words' (.local_ e') ∧ model (q.next k m e) = p.next l (model m) e'
  send : ∀ {k m words kind c after sentence read}, (q.view k m).Did words (.send kind c after) → w.means k.state k.me c = some sentence → sentence.unread read = [] →
    (sent ⟨k, sentence, c, read⟩ = none ∧ model (q.then_ k m after) = model m) ∨
    ∃ x words' kind' after', sent ⟨k, sentence, c, read⟩ = some x ∧ (p.view x.known (model m)).Did words' (.send kind' x.command after') ∧
      v.means x.known.state x.known.me x.command = some x.sentence ∧ x.sentence.unread x.read = [] ∧
      model (q.then_ k m after) = p.then_ x.known (model m) after'

/-- **What goes out for a part is what that app sends when it stands alone**, whatever else is on the screen. `l`: it can have been told anything since. -/
theorem App.Part.run {w v : World} {q : App w} {p : App v} (part : App.Part q p) {tr sent k m} (run : Guard.Run q tr sent k m) :
    ∀ l, ∃ tr', Guard.Run p tr' (sent.filterMap part.sent) l (part.model m) := by
  induction run with
  | start k => exact fun l => ⟨_, by rw [part.start]; exact .start l⟩
  | told _ _ ih => exact ih
  | answered c why _ ih =>
    intro l
    rcases part.answered _ c why with is | ⟨c', is⟩ <;> rw [is]
    · exact ih l
    · exact ⟨_, .answered c' why (ih l).choose_spec⟩
  | didLocal _ did ih =>
    intro l
    rcases part.local_ did with is | ⟨j, _, e', did', is⟩ <;> rw [is]
    · exact ih l
    · exact ⟨_, .told l (.didLocal (ih j).choose_spec did')⟩
  | didSend _ did ok all ih =>
    intro l
    have is := part.send did ok all
    rw [List.filterMap_append]
    rcases is with ⟨none_, is⟩ | ⟨x, _, _, _, some_, did', ok', all', is⟩
    · obtain ⟨tr', run⟩ := ih l
      refine ⟨tr', ?_⟩
      simp only [List.filterMap_cons, none_, List.filterMap_nil, List.append_nil]
      exact is.symm ▸ run
    · obtain ⟨_, run⟩ := ih x.known
      obtain ⟨tr', run⟩ := run.sends did' ok' all' l
      refine ⟨tr', ?_⟩
      simp only [List.filterMap_cons, some_, List.filterMap_nil]
      exact is.symm ▸ run

-- ---- The parts of an app over a ledger, a topic and the owner's acts

section
variable {t : Together} {l : App (t.ledger : World)} {p : App (t.topic : World)} {a : App (t.log : World)} {shows : Known (t : World) → Each l.Model p.Model a.Model → List Ui.Part}

private theorem App.together_acts {k : Known (t : World)} {m : (App.together l p a shows).Model} {words : List String} {out : Outcome (App.together l p a shows).Happens (t : World).Command}
    (did : ((App.together l p a shows).view k m).Did words out) :
    (∃ was, (l.view ⟨k.state.ledger, k.me.of t.ledger.langs⟩ m.ledger).Did words was ∧ out = was.map .ledger .ledger) ∨ (∃ was, (p.view ⟨k.state.topic, k.me.of t.topic.langs⟩ m.topic).Did words was ∧ out = was.map .topic .topic) ∨
    ∃ was, (a.view ⟨k.state.log, k.me.of t.log.langs⟩ m.log).Did words was ∧ out = was.map .log .log := by
  obtain ⟨_, hv, did⟩ := View.did_all did
  obtain ⟨x, _, rfl⟩ := List.mem_map.mp hv
  cases x
  · exact .inl (View.map_did (v := l.view ⟨k.state.ledger, k.me.of t.ledger.langs⟩ m.ledger) did)
  · exact .inr (.inl (View.map_did (v := p.view ⟨k.state.topic, k.me.of t.topic.langs⟩ m.topic) did))
  · exact .inr (.inr (View.map_did (v := a.view ⟨k.state.log, k.me.of t.log.langs⟩ m.log) did))

/-- **What goes to the ledger is what that app sends there by itself**, so what is proved of it from the press to the ledger holds on a page with more on it. -/
def App.together_ledger : App.Part (App.together l p a shows) l where
  model m := m.ledger
  sent x := match x.command with
    | .ledger c => some ⟨⟨x.known.state.ledger, x.known.me.of t.ledger.langs⟩, x.sentence, c, x.read⟩
    | _ => none
  start := rfl
  answered m c why := by cases c <;> first | exact .inl rfl | exact .inr ⟨_, rfl⟩
  local_ {k m words e} did := by
    rcases App.together_acts did with ⟨was, act, is⟩ | ⟨was, _, is⟩ | ⟨was, _, is⟩ <;> cases was <;> cases is
    · exact .inr ⟨_, _, _, act, rfl⟩
    all_goals exact .inl rfl
  send {k m words kind c after sentence read} did ok all := by
    rcases App.together_acts did with ⟨was, act, is⟩ | ⟨was, _, is⟩ | ⟨was, _, is⟩ <;> cases was <;> cases is
    · rename_i after; exact .inr ⟨_, _, _, after, rfl, act, ok, all, by cases after <;> rfl⟩
    all_goals rename_i after _; exact .inl ⟨rfl, by cases after <;> rfl⟩

end

-- ---- Several of a kind

/-- One of them: what it is called here, who somebody is there, and what it has. -/
structure At (S : Type) where
  name : String
  me : String
  state : S
/-- What is for the one of this name. -/
structure To (C : Type) where
  name : String
  it : C

/-- The one of this name. If two have it, that is none. -/
def At.find {S : Type} (all : List (At S)) (name : String) : Option (At S) := match all.filter (·.name = name) with
  | [x] => some x
  | _ => none
theorem At.found {S : Type} {all : List (At S)} {name : String} {x : At S} (h : At.find all name = some x) :
    x ∈ all ∧ x.name = name ∧ ∀ y ∈ all, y.name = name → y = x := by
  unfold find at h; split at h
  · rename_i y is; cases h
    have mem (y : At S) : y ∈ all.filter (·.name = name) ↔ y = x := by rw [is]; simp
    simp only [List.mem_filter, decide_eq_true_eq] at mem
    exact ⟨((mem x).mpr rfl).1, ((mem x).mpr rfl).2, fun y hy e => (mem y).mp ⟨hy, e⟩⟩
  · cases h

/-- It stands on a button or on a sheet, and so do all that a ledger's owner says. -/
def Sentence.Plain (s : Sentence) : Prop := s.kind = .sheet ∨ (s.kind = .action ∧ s.fields = [])
/-- A name that can stand before what is said, so that everybody can tell the two apart. -/
def plainName (name : String) : Bool := !name.toList.elem ':'
/-- What is said, under the name of the one that it is for. What is more than the words on a button goes on the Guard's own sheet, where the name is always read. -/
def Sentence.on (name : String) (s : Sentence) : Sentence :=
  { s with kind := if s.kind = .action ∧ s.fields = [] then .action else .sheet, title := name ++ ":" ++ (" " ++ s.title) }

private theorem cut : ∀ {xs ys r t : List Char}, ':' ∉ xs → ':' ∉ ys → xs ++ ':' :: r = ys ++ ':' :: t → xs = ys ∧ r = t
  | [], [], _, _, _, _, h => by simpa using h
  | [], y :: _, _, _, _, hy, h => by simp only [List.nil_append, List.cons_append, List.cons.injEq] at h; exact absurd (h.1 ▸ List.mem_cons_self) hy
  | x :: _, [], _, _, hx, _, h => by simp only [List.nil_append, List.cons_append, List.cons.injEq] at h; exact absurd (h.1 ▸ List.mem_cons_self) hx
  | x :: xs, y :: ys, _, _, hx, hy, h => by
    simp only [List.cons_append, List.cons.injEq] at h
    have ⟨e, r⟩ := cut (fun i => hx (List.mem_cons_of_mem _ i)) (fun i => hy (List.mem_cons_of_mem _ i)) h.2
    exact ⟨by rw [h.1, e], r⟩
/-- **The words say which one it is, and what for.** -/
theorem Sentence.on_inj {a b : String} {s t : Sentence} (ha : plainName a) (hb : plainName b) (hs : s.Plain) (ht : t.Plain) (h : s.on a = t.on b) : a = b ∧ s = t := by
  simp only [on, Sentence.mk.injEq] at h
  obtain ⟨kind, title, fields, rest⟩ := h
  have title := congrArg String.toList title
  simp only [plainName, Bool.not_eq_true', ← Bool.not_eq_true, List.elem_iff] at ha hb
  simp only [String.toList_append, List.append_assoc] at title
  have ⟨name, title⟩ : a.toList = b.toList ∧ (' ' :: s.title.toList) = (' ' :: t.title.toList) := cut ha hb (by simpa using title)
  have kind : s.kind = t.kind := by rcases hs with hs | hs <;> rcases ht with ht | ht <;> simp_all
  have title := String.toList_injective (List.cons.inj title).2
  cases s; cases t; simp_all [String.toList_injective name]

/-- A program whose rules live elsewhere, several times: a person's ledgers. Each command is one's alone. -/
def Signed.many (r : Signed) : Signed where
  State := List (At r.State)
  Command := To r.Command
  means s me c := if plainName c.name then (At.find s c.name).bind fun x => (r.means x.state ⟨x.me, me.lang⟩ c.it).map (·.on c.name) else none
  -- It stands under the name already. Where nothing can go out because of the name itself, no reason of that one's is the true one
  why s me c := if plainName c.name then (At.find s c.name).bind fun x => r.why x.state ⟨x.me, me.lang⟩ c.it else none
  langs := r.langs
  lang me c := r.lang me c.it
  bytes s c once := (At.find s c.name).bind fun x => r.bytes x.state c.it once

/-- **What is said is said of the one that it goes to**, in the words of its own owner, and just that one's state makes the bytes. -/
theorem Signed.many_sound {r : Signed} {s : r.many.State} {me : Reader} {c : r.many.Command} {w : Sentence} (h : r.many.means s me c = some w) :
    plainName c.name ∧ ∃ x, At.find s c.name = some x ∧ ∃ v, r.means x.state ⟨x.me, me.lang⟩ c.it = some v ∧ w = v.on c.name ∧ ∀ once, r.many.bytes s c once = r.bytes x.state c.it once := by
  simp only [many] at h; split at h
  · obtain ⟨x, hx, h⟩ := Option.bind_eq_some_iff.mp h
    obtain ⟨v, hv, rfl⟩ := Option.map_eq_some_iff.mp h
    exact ⟨by assumption, x, hx, v, hv, rfl, fun once => by simp [many, hx]⟩
  · cases h

/-- Its owner speaks only on buttons and on sheets. -/
def Signed.Plain (r : Signed) : Prop := ∀ s me c w, r.means s me c = some w → w.Plain
/-- **Same words, same bytes**, over all of them. -/
theorem Signed.many_same_effect {r : Signed} (plain : r.Plain) (same : r.SameEffect) : r.many.SameEffect := by
  intro s me c₁ c₂ w h₁ h₂ once
  obtain ⟨n₁, x, hx, v, hv, rfl, b₁⟩ := many_sound h₁
  obtain ⟨n₂, y, hy, u, hu, e, b₂⟩ := many_sound h₂
  obtain ⟨name, said⟩ := Sentence.on_inj n₁ n₂ (plain _ _ _ _ hv) (plain _ _ _ _ hu) e
  rw [name] at hx; cases hx.symm.trans hy
  rw [b₁, b₂]; exact same _ _ _ _ _ hv (said ▸ hu) once

/-- What was kept of one of them. -/
def To.of {A : Type} (start : A) (all : List (To A)) (name : String) : A := ((all.find? (·.name = name)).map (·.it)).getD start
def To.put {A : Type} (all : List (To A)) (name : String) (it : A) : List (To A) := ⟨name, it⟩ :: all.filter (·.name ≠ name)
theorem To.of_put {A : Type} {start it : A} {all : List (To A)} {a b : String} : To.of start (To.put all a it) b = if a = b then it else To.of start all b := by
  unfold To.of To.put
  by_cases h : a = b
  · simp [h]
  · have : ∀ l : List (To A), (l.filter (·.name ≠ a)).find? (·.name = b) = l.find? (·.name = b) := by
      intro l; induction l with
      | nil => rfl
      | cons x l ih =>
        by_cases hx : x.name = a
        · rw [List.filter_cons_of_neg (by simpa using hx), ih, List.find?_cons_of_neg (by simpa [hx] using h)]
        · rw [List.filter_cons_of_pos (by simpa using hx)]
          by_cases hb : x.name = b
          · rw [List.find?_cons_of_pos (by simpa using hb), List.find?_cons_of_pos (by simpa using hb)]
          · rw [List.find?_cons_of_neg (by simpa using hb), List.find?_cons_of_neg (by simpa using hb), ih]
    rw [List.find?_cons_of_neg (by simpa using h), this, ite_eq_right h]

/-- The app over all of them: under the name of each, the app as it is for that one. -/
def App.many {r : Signed} (p : App (r : World)) : App (r.many : World) where
  Model := List (To p.Model)
  Happens := To p.Happens
  start := []
  next k m e := match At.find k.state e.name with
    | some x => To.put m e.name (p.next ⟨x.state, ⟨x.me, k.me.lang⟩⟩ (To.of p.start m e.name) e.it)
    | none => m
  answered m c why := To.put m c.name (p.answered (To.of p.start m c.name) c.it why)
  view k m := .all (k.state.map fun x => .named x.name (.both (.el "Typography" { looks := [("variant", "h6")] } [] (.text x.name))
    ((p.view ⟨x.state, ⟨x.me, k.me.lang⟩⟩ (To.of p.start m x.name)).map (To.mk x.name) (To.mk x.name))))

private theorem App.many_next {r : Signed} {p : App (r : World)} {k : Known (r.many : World)} {m : p.many.Model} {n name : String} {e : p.Happens} {x : At r.State} (found : At.find (S := r.State) k.state n = some x) :
    To.of p.start (p.many.next k m ⟨n, e⟩) name = if n = name then p.next ⟨x.state, ⟨x.me, k.me.lang⟩⟩ (To.of p.start m n) e else To.of p.start m name := by
  have is : p.many.next k m ⟨n, e⟩ = To.put m n (p.next ⟨x.state, ⟨x.me, k.me.lang⟩⟩ (To.of p.start m n) e) := by simp only [App.many, found]
  rw [is]; exact To.of_put

/-- **Each command comes of what is under its own name.** -/
theorem App.many_did {r : Signed} {p : App (r : World)} {k : Known (r.many : World)} {m : p.many.Model} {words : List String} {out : Outcome p.many.Happens (r.many : World).Command}
    (did : (p.many.view k m).Did words out) : let all : List (At r.State) := k.state
    ∃ x ∈ all, ∃ was, (p.view ⟨x.state, ⟨x.me, k.me.lang⟩⟩ (To.of p.start m x.name)).Did words was ∧ out = was.map (To.mk x.name) (To.mk x.name) := by
  obtain ⟨_, hv, did⟩ := View.did_all did
  obtain ⟨x, hx, rfl⟩ := List.mem_map.mp hv
  simp only [View.Did, and_false, or_false] at did
  rcases did with ⟨⟨_, _, no, _⟩, _⟩ | ⟨did, _⟩
  · cases no
  · exact ⟨x, hx, View.map_did did⟩

/-- **Of a quiet app come quiet ones.** -/
theorem App.Quiet.many {r : Signed} {p : App (r : World)} (quiet : p.Quiet) : p.many.Quiet := by
  intro k m
  simp only [App.many, View.links_all, View.fetches_all, List.flatMap_eq_nil_iff]
  constructor <;> (intro v hv; obtain ⟨x, _, rfl⟩ := List.mem_map.mp hv)
  · exact (View.map_links _).trans (quiet _ _).1
  · exact (View.map_fetches _).trans (quiet _ _).2

/-- What somebody has read who has read all of it. -/
def Sentence.all (s : Sentence) : Read := match s.kind with
  | .action => .place [s.title]
  | _ => .sheet s.sheet
/-- What a command is for the one of this name. -/
def App.manySent {r : Signed} (name : String) (x : Sent (r.many : World)) : Option (Sent (r : World)) :=
  if x.command.name = name then (At.find x.known.state name).bind fun a => (r.means a.state ⟨a.me, x.known.me.lang⟩ x.command.it).map fun v => ⟨⟨a.state, ⟨a.me, x.known.me.lang⟩⟩, v, x.command.it, v.all⟩ else none

/-- **The app over one of them is a part of the app over all.** -/
def App.many_part {r : Signed} (plain : r.Plain) (p : App (r : World)) (name : String) : App.Part p.many p where
  model m := To.of p.start m name
  sent := App.manySent name
  start := rfl
  answered m c why := by
    have is : To.of p.start (p.many.answered m c why) name = if c.name = name then p.answered (To.of p.start m c.name) c.it why else To.of p.start m name := To.of_put
    rw [is]
    by_cases h : c.name = name
    · subst h; exact .inr ⟨c.it, by simp⟩
    · exact .inl (by simp [h])
  local_ {k m words e} did := by
    obtain ⟨x, hx, was, act, is⟩ := App.many_did did
    cases was with
    | send => cases is
    | local_ e =>
    cases is
    by_cases h : x.name = name
    · subst h
      cases found : At.find (S := r.State) k.state x.name with
      | none => exact .inl (by simp only [App.many, found])
      | some y =>
        cases (At.found found).2.2 x hx rfl
        exact .inr ⟨_, _, e, act, by rw [App.many_next found]; simp⟩
    · refine .inl ?_
      cases found : At.find (S := r.State) k.state x.name with
      | none => simp only [App.many, found]
      | some y => rw [App.many_next found]; simp [h]
  send {k m words kind c after sentence read} did ok all := by
    obtain ⟨x, hx, was, act, is⟩ := App.many_did did
    cases was with
    | local_ _ => cases is
    | send kind it after =>
      cases is
      obtain ⟨_, y, found, v, means, rfl, _⟩ := Signed.many_sound ok
      cases (At.found found).2.2 x hx rfl
      by_cases h : x.name = name
      · subst h
        refine .inr ⟨⟨⟨x.state, ⟨x.me, k.me.lang⟩⟩, v, it, v.all⟩, words, kind, after, ?_, act, means, ?_, ?_⟩
        · simp [manySent, found, means]
        · rcases plain _ _ _ _ means with is | ⟨is, none_⟩ <;> simp [Sentence.all, Sentence.unread, *]
        · cases after with
          | none => rfl
          | some e => simp only [App.then_, Option.map_some]; rw [App.many_next found]; simp
      · refine .inl ⟨by simp [manySent, h], ?_⟩
        cases after with
        | none => rfl
        | some e => simp only [App.then_, Option.map_some]; rw [App.many_next found]; simp [h]

end Ui
