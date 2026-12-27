import Ui.Rules

/-!
# Reusable UI Axiom Kit ("Constitutions")

Composable, machine-checked combinators over `Ui`'s `HistoryLaw`, `Guard.Run`, `World.means`,
and `View` types so logs, users, and autonomous agents can specify and verify reusable behavioral
constitutions:

1. **Conjunction (`conjoin`, `conjoinAll`):** intersect a log's release laws with a user's personal
   laws (`LogLaw ∧ UserLaw`), with `conjoin_keeps` and `conjoinAll_keeps`.
2. **Exit & Kill-Switch Liveness (`alwaysReachable`, `exitLiveness`, `unconditionalExit`):**
   guarantee that from every reachable state satisfying a precondition (or unconditionally across
   all states), a valid unmasked sending control for an exit/kill-switch command exists and passes
   the Guard.
3. **Anti-Dark-Pattern Parity (`antiDarkPatternParity`):** whenever a reachable view exposes a
   valid risky/outbound sending control, the same view also exposes a valid unmasked protective
   control.
4. **Mandatory Term Disclosure (`noHiddenTerms`, `noHiddenTermsTrace`):** guarantee that every
   sensitive command permitted by `means` explicitly discloses every required fee, cap, or
   recipient field in its `Sentence`, satisfies `Sentence.safe`, and is read before sending.
5. **Leak-Freedom & 2-Run Non-Interference (`quietLinksAndMedia`, `boundedLinksAndMedia`,
   `twoRunNonInterference`, `twoRunFullNonInterference`):** bound outbound links and CAS image
   fetches and prove relational non-interference across pairs of `Guard.Run` traces.
-/

namespace Ui.Axioms

variable {w : World}

-- ---- 1. Conjunction & Trace Lifting

/-- Conjunction (intersection) of two whole-history laws, e.g. a log's release law ∧ a user's personal law. -/
def conjoin (l₁ l₂ : HistoryLaw w) : HistoryLaw w := fun tr => l₁ tr ∧ l₂ tr

/-- An app satisfies the conjunction of two history laws iff it satisfies each individually. -/
theorem conjoin_keeps {p : App w} {l₁ l₂ : HistoryLaw w}
    (h₁ : p.KeepsHistory l₁) (h₂ : p.KeepsHistory l₂) :
    p.KeepsHistory (conjoin l₁ l₂) :=
  fun tr sent k m run => ⟨h₁ tr sent k m run, h₂ tr sent k m run⟩

theorem conjoin_left {p : App w} {l₁ l₂ : HistoryLaw w}
    (h : p.KeepsHistory (conjoin l₁ l₂)) : p.KeepsHistory l₁ :=
  fun tr sent k m run => (h tr sent k m run).1

theorem conjoin_right {p : App w} {l₁ l₂ : HistoryLaw w}
    (h : p.KeepsHistory (conjoin l₁ l₂)) : p.KeepsHistory l₂ :=
  fun tr sent k m run => (h tr sent k m run).2

/-- Conjunction of a finite list of whole-history laws. -/
def conjoinAll (laws : List (HistoryLaw w)) : HistoryLaw w := fun tr => ∀ l ∈ laws, l tr

/-- An app satisfies `conjoinAll laws` whenever it satisfies every law in `laws`. -/
theorem conjoinAll_keeps {p : App w} {laws : List (HistoryLaw w)}
    (h : ∀ l ∈ laws, p.KeepsHistory l) : p.KeepsHistory (conjoinAll laws) :=
  fun tr sent k m run l hl => h l hl tr sent k m run

/-- Lift a per-view property of `(links, fetches)` to a whole-history law over every trace event. -/
def liftView (P : List String → List String → Prop) : HistoryLaw w :=
  fun tr => ∀ e ∈ tr, P e.links e.fetches

/-- Any `(links, fetches)` predicate holding on every view `(p.view k m)` holds across every `Guard.Run`. -/
theorem liftView_keeps {p : App w} {P : List String → List String → Prop}
    (hv : ∀ k m, P (p.view k m).links (p.view k m).fetches) :
    p.KeepsHistory (liftView P) := by
  intro tr sent k m run
  induction run with
  | start k =>
    intro e he
    cases List.mem_singleton.mp he
    exact hv k p.start
  | told l _ ih =>
    intro e he
    rcases List.mem_append.mp he with h | h
    · exact ih e h
    · cases List.mem_singleton.mp h; exact hv l _
  | answered _ _ _ ih | didLocal _ _ ih | didSend _ _ _ _ ih =>
    intro e he
    rcases List.mem_append.mp he with h | h
    · exact ih e h
    · cases List.mem_singleton.mp h; exact hv _ _

/-- Lift a predicate on sent commands to a whole-history law over every `TraceEvent` that sent a command. -/
def everySent (P : Sent w → Prop) : HistoryLaw w :=
  fun tr => ∀ e ∈ tr, ∀ x, e.sent = some x → P x

/-- Every command appearing inside a `TraceEvent` of `Guard.Run` is also in `sent`, satisfies `means`, and was read. -/
theorem trace_sent_valid {p : App w} {tr sent k m} (run : Guard.Run p tr sent k m) :
    ∀ e ∈ tr, ∀ x, e.sent = some x →
      w.means x.known.state x.known.me x.command = some x.sentence ∧ x.sentence.unread x.read = [] := by
  induction run with
  | start =>
    intro e he x hx
    cases List.mem_singleton.mp he
    cases hx
  | told _ _ ih | answered _ _ _ ih | didLocal _ _ ih =>
    intro e he x hx
    rcases List.mem_append.mp he with h | h
    · exact ih e h x hx
    · cases List.mem_singleton.mp h; cases hx
  | didSend _ _ ok unread ih =>
    intro e he x hx
    rcases List.mem_append.mp he with h | h
    · exact ih e h x hx
    · cases List.mem_singleton.mp h
      cases hx
      exact ⟨ok, unread⟩

/-- Any property implied by `w.means ... = some sentence ∧ sentence.unread read = []` holds on every trace of EVERY app. -/
theorem everySent_of_means {p : App w} {P : Sent w → Prop}
    (hP : ∀ x : Sent w, w.means x.known.state x.known.me x.command = some x.sentence →
      x.sentence.unread x.read = [] → P x) :
    p.KeepsHistory (everySent P) := by
  intro tr sent k m run e he x hx
  obtain ⟨hmeans, hunread⟩ := trace_sent_valid run e he x hx
  exact hP x hmeans hunread

-- ---- 2. Exit / Kill-Switch Liveness & Anti-Dark-Pattern Parity

/-- General liveness law: from every reachable `(k, m)` satisfying `Ready k m`, an unmasked sending
    control for a `Target` command is present in `(p.view k m)`, accepted by `means`, and readable. -/
def alwaysReachable (p : App w) (Ready : Known w → p.Model → Prop) (Target : w.Command → Prop) : Prop :=
  p.CanSend Ready Target

/-- State-predicated exit/kill-switch liveness: whenever the authenticated state `k` satisfies `CanExit k`,
    regardless of local UI model `m`, an unmasked sending control for an exit command is present in the view. -/
def exitLiveness (p : App w) (CanExit : Known w → Prop) (IsExit : w.Command → Prop) : Prop :=
  alwaysReachable p (fun k _ => CanExit k) IsExit

/-- Unconditional exit / kill-switch liveness: from ANY reachable state `k` and ANY UI model `m`,
    the view exposes an unmasked, valid sending control for an exit / kill-switch command. -/
def unconditionalExit (p : App w) (IsExit : w.Command → Prop) : Prop :=
  exitLiveness p (fun _ => True) IsExit

/-- Pointwise sufficient condition for `alwaysReachable`: proving availability for all `(k, m)` satisfying `Ready k m`. -/
theorem alwaysReachable_of_view {p : App w} {Ready : Known w → p.Model → Prop} {Target : w.Command → Prop}
    (hv : ∀ k m, Ready k m →
      ∃ words kind c after sentence read,
        (p.view k m).Did words (.send kind c after) ∧
        w.means k.state k.me c = some sentence ∧
        sentence.unread read = [] ∧
        Target c) :
    alwaysReachable p Ready Target :=
  fun _ _ k m _ hready => hv k m hready

/-- Pointwise sufficient condition for `exitLiveness`. -/
theorem exitLiveness_of_view {p : App w} {CanExit : Known w → Prop} {IsExit : w.Command → Prop}
    (hv : ∀ k m, CanExit k →
      ∃ words kind c after sentence read,
        (p.view k m).Did words (.send kind c after) ∧
        w.means k.state k.me c = some sentence ∧
        sentence.unread read = [] ∧
        IsExit c) :
    exitLiveness p CanExit IsExit :=
  alwaysReachable_of_view hv

/-- Pointwise sufficient condition for `unconditionalExit`. -/
theorem unconditionalExit_of_view {p : App w} {IsExit : w.Command → Prop}
    (hv : ∀ k m,
      ∃ words kind c after sentence read,
        (p.view k m).Did words (.send kind c after) ∧
        w.means k.state k.me c = some sentence ∧
        sentence.unread read = [] ∧
        IsExit c) :
    unconditionalExit p IsExit :=
  exitLiveness_of_view fun k m _ => hv k m

/-- Helper: an `.action` sentence with no fields is completely read by `.place [s.title]`. -/
theorem action_read_ok {s : Sentence} (hk : s.kind = .action) (hf : s.fields = []) :
    s.unread (.place [s.title]) = [] := by
  simp [Sentence.unread, hk, hf]

/-- Helper: any `.sheet` sentence is completely read by `.sheet s.sheet`. -/
theorem sheet_read_ok {s : Sentence} (hk : s.kind = .sheet) :
    s.unread (.sheet s.sheet) = [] := by
  simp [Sentence.unread, hk]

/-- **Anti-dark-pattern parity:** whenever a reachable screen exposes a valid sending control for
    a risky/outbound command (`IsRisky`), the VERY SAME screen also exposes a valid unmasked sending
    control for a protective/exit command (`IsProtective`). -/
def antiDarkPatternParity (p : App w) (IsRisky IsProtective : w.Command → Prop) : Prop :=
  ∀ tr sent k m, Guard.Run p tr sent k m →
    (∃ words kind c after sentence read,
      (p.view k m).Did words (.send kind c after) ∧
      w.means k.state k.me c = some sentence ∧
      sentence.unread read = [] ∧
      IsRisky c) →
    ∃ words kind c after sentence read,
      (p.view k m).Did words (.send kind c after) ∧
      w.means k.state k.me c = some sentence ∧
      sentence.unread read = [] ∧
      IsProtective c

/-- Any app with an unconditional exit/kill-switch automatically satisfies `antiDarkPatternParity`
    against every risky command class. -/
theorem antiDarkPatternParity_of_unconditionalExit {p : App w} {IsRisky IsProtective : w.Command → Prop}
    (h : unconditionalExit p IsProtective) :
    antiDarkPatternParity p IsRisky IsProtective :=
  fun tr sent k m run _ => h tr sent k m run trivial

-- ---- 3. Mandatory Fee / Cap / Term Disclosure (`noHiddenTerms`)

/-- A law over `World.means` guaranteeing that every sensitive command permitted by `means`
    produces a safe sentence (`Sentence.safe = true`) containing every required disclosure field
    (fees, caps, amounts, recipients, etc.). -/
def noHiddenTerms (w : World) (IsSensitive : w.Command → Prop)
    (requiredFields : w.State → String → w.Command → List Field) : Prop :=
  ∀ s me c sentence,
    IsSensitive c →
    w.means s me c = some sentence →
    sentence.safe = true ∧ ∀ req ∈ requiredFields s me c, req ∈ sentence.fields

/-- Trace-level law asserting that every sensitive command sent during a trace satisfied `Sentence.safe`,
    contained every required disclosure field in its `Sentence`, and had zero unread items. -/
def noHiddenTermsTrace (w : World) (IsSensitive : w.Command → Prop)
    (requiredFields : w.State → String → w.Command → List Field) : HistoryLaw w :=
  everySent fun x =>
    IsSensitive x.command →
      x.sentence.safe = true ∧
      (∀ req ∈ requiredFields x.known.state x.known.me x.command, req ∈ x.sentence.fields) ∧
      x.sentence.unread x.read = []

/-- If a `World` satisfies `noHiddenTerms`, then EVERY app over that world (proved or unproved)
    satisfies `noHiddenTermsTrace` across every `Guard.Run`. -/
theorem noHiddenTermsTrace_keeps {p : App w} {IsSensitive : w.Command → Prop}
    {requiredFields : w.State → String → w.Command → List Field}
    (h : noHiddenTerms w IsSensitive requiredFields) :
    p.KeepsHistory (noHiddenTermsTrace w IsSensitive requiredFields) := by
  refine everySent_of_means fun x hmeans hunread hsens => ?_
  obtain ⟨hsafe, hfields⟩ := h x.known.state x.known.me x.command x.sentence hsens hmeans
  exact ⟨hsafe, hfields, hunread⟩

/-- Trace-level dispute halt law: while `disputeOf s` is `some _`, no outbound command was ever sent. -/
def noDisputedOutbound (w : World) (disputeOf : w.State → Option String) (isOutbound : w.Command → Bool) : HistoryLaw w :=
  everySent fun x => (disputeOf x.known.state).isSome = true → isOutbound x.command = false

/-- If `means` refuses outbound commands during any dispute, then EVERY app over `w` keeps `noDisputedOutbound`. -/
theorem noDisputedOutbound_keeps {p : App w} {disputeOf : w.State → Option String} {isOutbound : w.Command → Bool}
    (h : ∀ s me c, (disputeOf s).isSome = true → isOutbound c = true → w.means s me c = none) :
    p.KeepsHistory (noDisputedOutbound w disputeOf isOutbound) := by
  refine everySent_of_means fun x hmeans _ hdisp => ?_
  cases hout : isOutbound x.command with
  | false => rfl
  | true =>
    have hnone := h x.known.state x.known.me x.command hdisp hout
    rw [hnone] at hmeans
    cases hmeans

-- ---- 4. Leak-Freedom: Links, CAS Fetches, and 2-Run Non-Interference

/-- Reusable leak-freedom law bounding every outbound link and CAS image fetch across a trace. -/
def boundedLinksAndMedia (w : World) (AllowLink AllowCas : String → Prop) : HistoryLaw w :=
  liftView fun links fetches => (∀ l ∈ links, AllowLink l) ∧ (∀ c ∈ fetches, AllowCas c)

/-- Strict leak-freedom law: zero outbound links and zero CAS image fetches at every step. -/
def quietLinksAndMedia (w : World) : HistoryLaw w := quiet w

/-- Any `App.Quiet` app satisfies `quietLinksAndMedia`. -/
theorem quietLinksAndMedia_keeps {p : App w} (hq : p.Quiet) :
    p.KeepsHistory (quietLinksAndMedia w) :=
  hq.keeps

/-- Any app whose views only emit allowed links and allowed CAS fetches satisfies `boundedLinksAndMedia`. -/
theorem boundedLinksAndMedia_keeps {p : App w} {AllowLink AllowCas : String → Prop}
    (hb : ∀ k m, (∀ l ∈ (p.view k m).links, AllowLink l) ∧ (∀ c ∈ (p.view k m).fetches, AllowCas c)) :
    p.KeepsHistory (boundedLinksAndMedia w AllowLink AllowCas) :=
  liftView_keeps hb

/-- Strict quietness implies `boundedLinksAndMedia` for any allowlist predicates. -/
theorem quiet_implies_bounded {AllowLink AllowCas : String → Prop} {tr : List (TraceEvent w)}
    (hq : quietLinksAndMedia w tr) : boundedLinksAndMedia w AllowLink AllowCas tr := by
  intro e he
  obtain ⟨hl, hf⟩ := hq e he
  constructor
  · intro l h; rw [hl] at h; cases h
  · intro c h; rw [hf] at h; cases h

/-- Side-channel projection of a trace event: its outbound links and CAS image fetches. -/
def TraceEvent.sideChannels (e : TraceEvent w) : List String × List String :=
  (e.links, e.fetches)

/-- Two traces agree step-by-step on all side-channel observations (links and CAS fetches). -/
def SameSideChannels (tr₁ tr₂ : List (TraceEvent w)) : Prop :=
  tr₁.map TraceEvent.sideChannels = tr₂.map TraceEvent.sideChannels

/-- Two traces agree step-by-step on all public observations (sent commands, links, and CAS fetches). -/
def SamePublicTrace (tr₁ tr₂ : List (TraceEvent w)) : Prop :=
  tr₁.map TraceEvent.public = tr₂.map TraceEvent.public

/-- **2-run non-interference over `Guard.Run` traces:** for any two runs of `p` satisfying a relational
    alignment predicate `Aligned tr₁ tr₂`, their observable side-channels (outbound links and CAS fetches)
    are identical at every step. -/
def twoRunNonInterference (p : App w) (Aligned : List (TraceEvent w) → List (TraceEvent w) → Prop) : Prop :=
  ∀ tr₁ sent₁ k₁ m₁ tr₂ sent₂ k₂ m₂,
    Guard.Run p tr₁ sent₁ k₁ m₁ →
    Guard.Run p tr₂ sent₂ k₂ m₂ →
    Aligned tr₁ tr₂ →
    SameSideChannels tr₁ tr₂

/-- **Full 2-run public-trace non-interference:** for any two runs whose sent-command sequences agree,
    their entire public traces (`TraceEvent.public`: commands, links, and CAS fetches) are identical. -/
def twoRunFullNonInterference (p : App w) : Prop :=
  ∀ tr₁ sent₁ k₁ m₁ tr₂ sent₂ k₂ m₂,
    Guard.Run p tr₁ sent₁ k₁ m₁ →
    Guard.Run p tr₂ sent₂ k₂ m₂ →
    tr₁.map (fun e => e.sent.map (·.command)) = tr₂.map (fun e => e.sent.map (·.command)) →
    SamePublicTrace tr₁ tr₂

private theorem map_sideChannels_of_quiet {tr : List (TraceEvent w)}
    (hq : quietLinksAndMedia w tr) :
    tr.map TraceEvent.sideChannels = List.replicate tr.length ([], []) := by
  induction tr with
  | nil => rfl
  | cons e es ih =>
    have he : e.links = [] ∧ e.fetches = [] := hq e List.mem_cons_self
    have hes : quietLinksAndMedia w es := fun x hx => hq x (List.mem_cons_of_mem e hx)
    simp [TraceEvent.sideChannels, he.1, he.2, ih hes, List.replicate_succ]

/-- Any `App.Quiet` app satisfies 2-run side-channel non-interference for all equal-length traces. -/
theorem twoRunNonInterference_of_quiet {p : App w} (hq : p.Quiet) :
    twoRunNonInterference p (fun tr₁ tr₂ => tr₁.length = tr₂.length) := by
  intro tr₁ sent₁ k₁ m₁ tr₂ sent₂ k₂ m₂ run₁ run₂ hlen
  unfold SameSideChannels
  rw [map_sideChannels_of_quiet (hq.keeps tr₁ sent₁ k₁ m₁ run₁),
      map_sideChannels_of_quiet (hq.keeps tr₂ sent₂ k₂ m₂ run₂), hlen]

private theorem map_public_eq_of_quiet {tr₁ tr₂ : List (TraceEvent w)}
    (hq₁ : quietLinksAndMedia w tr₁) (hq₂ : quietLinksAndMedia w tr₂)
    (hcmd : tr₁.map (fun e => e.sent.map (·.command)) = tr₂.map (fun e => e.sent.map (·.command))) :
    SamePublicTrace tr₁ tr₂ := by
  induction tr₁ generalizing tr₂ with
  | nil =>
    cases tr₂ with
    | nil => rfl
    | cons _ _ => cases hcmd
  | cons e₁ es₁ ih =>
    cases tr₂ with
    | nil => cases hcmd
    | cons e₂ es₂ =>
      simp only [List.map_cons, List.cons.injEq] at hcmd
      have h1 : e₁.links = [] ∧ e₁.fetches = [] := hq₁ e₁ List.mem_cons_self
      have h2 : e₂.links = [] ∧ e₂.fetches = [] := hq₂ e₂ List.mem_cons_self
      have hes₁ : quietLinksAndMedia w es₁ := fun x hx => hq₁ x (List.mem_cons_of_mem e₁ hx)
      have hes₂ : quietLinksAndMedia w es₂ := fun x hx => hq₂ x (List.mem_cons_of_mem e₂ hx)
      have htail := ih hes₁ hes₂ hcmd.2
      simp only [SamePublicTrace, List.map_cons, List.cons.injEq] at htail ⊢
      refine ⟨?_, htail⟩
      simp [TraceEvent.public, hcmd.1, h1.1, h1.2, h2.1, h2.2]

/-- Any `App.Quiet` app satisfies full 2-run public-trace non-interference. -/
theorem twoRunFullNonInterference_of_quiet {p : App w} (hq : p.Quiet) :
    twoRunFullNonInterference p := by
  intro tr₁ sent₁ k₁ m₁ tr₂ sent₂ k₂ m₂ run₁ run₂ hcmd
  exact map_public_eq_of_quiet (hq.keeps tr₁ sent₁ k₁ m₁ run₁) (hq.keeps tr₂ sent₂ k₂ m₂ run₂) hcmd

/-- Any `App.Quiet` app satisfies `App.NoViewLeak` for every public-equivalence relation `LowEq`. -/
theorem noViewLeak_of_quiet {p : App w} (hq : p.Quiet) (LowEq : Known w → Known w → Prop) :
    p.NoViewLeak LowEq :=
  fun k₁ k₂ m _ => ⟨(hq k₁ m).1.trans (hq k₂ m).1.symm, (hq k₁ m).2.trans (hq k₂ m).2.symm⟩

end Ui.Axioms

/-- info: 'Ui.Axioms.conjoin_keeps' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms Ui.Axioms.conjoin_keeps
/-- info: 'Ui.Axioms.conjoinAll_keeps' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms Ui.Axioms.conjoinAll_keeps
/-- info: 'Ui.Axioms.exitLiveness_of_view' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms Ui.Axioms.exitLiveness_of_view
/-- info: 'Ui.Axioms.antiDarkPatternParity_of_unconditionalExit' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms Ui.Axioms.antiDarkPatternParity_of_unconditionalExit
/-- info: 'Ui.Axioms.noHiddenTermsTrace_keeps' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms Ui.Axioms.noHiddenTermsTrace_keeps
/-- info: 'Ui.Axioms.noDisputedOutbound_keeps' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms Ui.Axioms.noDisputedOutbound_keeps
/-- info: 'Ui.Axioms.quietLinksAndMedia_keeps' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms Ui.Axioms.quietLinksAndMedia_keeps
/-- info: 'Ui.Axioms.boundedLinksAndMedia_keeps' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms Ui.Axioms.boundedLinksAndMedia_keeps
/-- info: 'Ui.Axioms.twoRunNonInterference_of_quiet' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms Ui.Axioms.twoRunNonInterference_of_quiet
/-- info: 'Ui.Axioms.twoRunFullNonInterference_of_quiet' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms Ui.Axioms.twoRunFullNonInterference_of_quiet
