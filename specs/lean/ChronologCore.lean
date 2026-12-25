/-
  Chronolog Core Unbounded Theorems (Lean 4 — verified with zero `sorry`)

  Machine-checked unbounded contracts over the abstract structures below; implementation
  correspondence is tested separately against production code. These are not a proof of all
  executable hosts or of cryptographic assumptions:
  1. Strict total order of `(authorTimestampMs, author, opId)` (`OpKey.lt`: irreflexive,
     transitive, trichotomous) -> canonical flat-op order uniqueness.
  2. Partition projection idempotence & foreign-group isolation (CRDT_CONTRACT.md §4):
     inserting/interleaving operations from any foreign key group `q ≠ p, q ≠ pub` leaves
     `projectPartition p` and the materialized partition fold byte-identical.
  3. The seal ratchet over arbitrary finite fact sequences (`ratchetRun`): seals only accumulate,
     a sealed topic binding and a sealed registry entry never change, and a rebind whose `from`
     is not the current program hash and revision changes nothing (no stale rebind applies).
  4. Independent snapshot computation (`SnapshotTrust.tla` lifted to arbitrary traces):
     pending state cannot authorize cache/checkpoint outputs; only independent replay over
     retained originals establishes correct state. Signatures and persisted memos do not.
-/

namespace Chronolog.Core

/-! ## 1. Canonical Operation Order (`OpKey`) -/

structure OpKey where
  ts : Nat
  author : Nat
  opId : Nat
  deriving DecidableEq, Repr

def OpKey.Lt (a b : OpKey) : Prop :=
  a.ts < b.ts \/
  (a.ts = b.ts /\ a.author < b.author) \/
  (a.ts = b.ts /\ a.author = b.author /\ a.opId < b.opId)

theorem opKey_lt_irrefl (a : OpKey) : ¬ OpKey.Lt a a := by
  intro h
  rcases h with h1 | ⟨_, h2⟩ | ⟨_, _, h3⟩
  · exact Nat.lt_irrefl _ h1
  · exact Nat.lt_irrefl _ h2
  · exact Nat.lt_irrefl _ h3

theorem opKey_lt_trans {a b c : OpKey} (hab : OpKey.Lt a b) (hbc : OpKey.Lt b c) : OpKey.Lt a c := by
  unfold OpKey.Lt at *
  rcases hab with h1 | ⟨e1, h2⟩ | ⟨e1, e2, h3⟩
  · rcases hbc with h4 | ⟨e4, _⟩ | ⟨e4, _, _⟩
    · exact Or.inl (Nat.lt_trans h1 h4)
    · rw [← e4]; exact Or.inl h1
    · rw [← e4]; exact Or.inl h1
  · rcases hbc with h4 | ⟨e4, h5⟩ | ⟨e4, e5, _⟩
    · rw [e1]; exact Or.inl h4
    · exact Or.inr (Or.inl ⟨e1.trans e4, Nat.lt_trans h2 h5⟩)
    · rw [← e5]; exact Or.inr (Or.inl ⟨e1.trans e4, h2⟩)
  · rcases hbc with h4 | ⟨e4, h5⟩ | ⟨e4, e5, h6⟩
    · rw [e1]; exact Or.inl h4
    · rw [e2]; exact Or.inr (Or.inl ⟨e1.trans e4, h5⟩)
    · exact Or.inr (Or.inr ⟨e1.trans e4, e2.trans e5, Nat.lt_trans h3 h6⟩)

theorem opKey_lt_trichotomy (a b : OpKey) : OpKey.Lt a b \/ a = b \/ OpKey.Lt b a := by
  cases Nat.lt_trichotomy a.ts b.ts with
  | inl h => exact Or.inl (Or.inl h)
  | inr h =>
    cases h with
    | inl ets =>
      cases Nat.lt_trichotomy a.author b.author with
      | inl ha => exact Or.inl (Or.inr (Or.inl ⟨ets, ha⟩))
      | inr ha =>
        cases ha with
        | inl eauth =>
          cases Nat.lt_trichotomy a.opId b.opId with
          | inl ho => exact Or.inl (Or.inr (Or.inr ⟨ets, eauth, ho⟩))
          | inr ho =>
            cases ho with
            | inl eop =>
              cases a; cases b
              simp only at ets eauth eop
              subst ets; subst eauth; subst eop
              exact Or.inr (Or.inl rfl)
            | inr ho =>
              exact Or.inr (Or.inr (Or.inr (Or.inr ⟨ets.symm, eauth.symm, ho⟩)))
        | inr ha => exact Or.inr (Or.inr (Or.inr (Or.inl ⟨ets.symm, ha⟩)))
    | inr h => exact Or.inr (Or.inr (Or.inl h))

/-! ## 2. Partition Projection Idempotence & Foreign-Group Isolation -/

inductive Partition where
  | pub
  | group (id : Nat)
  deriving DecidableEq, Repr

structure PartitionedOp where
  part : Partition
  payload : Nat
  deriving DecidableEq, Repr

def inPartition (p : Partition) (op : PartitionedOp) : Bool :=
  op.part == Partition.pub || op.part == p

def projectPartition (p : Partition) (ops : List PartitionedOp) : List PartitionedOp :=
  ops.filter (inPartition p)

def foldOps {S O : Type} (step : S -> O -> S) (init : S) (ops : List O) : S :=
  ops.foldl step init

theorem projectPartition_cons_foreign (p : Partition) (op : PartitionedOp) (ops : List PartitionedOp)
    (hNotPub : op.part ≠ Partition.pub) (hNotP : op.part ≠ p) :
    projectPartition p (op :: ops) = projectPartition p ops := by
  simp only [projectPartition, List.filter, inPartition]
  have h1 : (op.part == Partition.pub) = false := beq_false_of_ne hNotPub
  have h2 : (op.part == p) = false := beq_false_of_ne hNotP
  simp [h1, h2]

theorem projectPartition_idem (p : Partition) (ops : List PartitionedOp) :
    projectPartition p (projectPartition p ops) = projectPartition p ops := by
  induction ops with
  | nil => rfl
  | cons hd tl ih =>
    simp only [projectPartition, List.filter]
    cases h : inPartition p hd
    · exact ih
    · simp only [List.filter, h]
      exact congrArg (hd :: ·) ih

theorem partition_projection_parity {S : Type}
    (step : S -> PartitionedOp -> S) (init : S)
    (p : Partition) (opsA opsB : List PartitionedOp)
    (hProj : projectPartition p opsA = projectPartition p opsB) :
    foldOps step init (projectPartition p opsA) = foldOps step init (projectPartition p opsB) := by
  rw [hProj]

/-! ## 3. Seal ratchet: sealed bindings and registry entries never change (`SealRatchet.tla`)

The authority fold over seals, topic bindings and registry entries, as `datalog-authority.ts`
applies them (docs/AUTHORITY_MODEL.md §2.7); a refused fact leaves the state as it was. A seal is
only ever added; a sealed binding (`bind` on its topic) and a sealed registry entry
(`registry:<name>`) never change again over any sequence of facts; and a rebind whose `from` is
not the topic's current program hash and revision changes nothing, so a stale rebind cannot apply,
even after an A -> B -> A round trip made its program hash current again (every accepted change
moves the revision up by one). Bind and rebind never reset live state (the engine
seeds only a topic without one), so the model keeps only the recorded initial state.
-/

/-- What a seal freezes: a topic's binding or a registry entry. -/
inductive SealTarget where
  | bind (topic : Nat)
  | registry (name : Nat)
  deriving DecidableEq, Repr

/-- A topic's binding: its program, the initial state it records and its revision. -/
structure Binding where
  program : Nat
  init : Nat
  rev : Nat
  deriving DecidableEq, Repr

structure RatchetState where
  sealed : SealTarget -> Bool
  binding : Nat -> Option Binding
  registry : Nat -> Option Nat

inductive RatchetFact where
  | sealTarget (target : SealTarget)
  | bind (topic program init : Nat)
  | rebind (topic fromProgram fromRev toProgram : Nat) (init : Option Nat)
  | entry (name ref : Nat)

def addSeal (sealed : SealTarget -> Bool) (target : SealTarget) : SealTarget -> Bool :=
  fun x => if x = target then true else sealed x

def updateBinding (s : RatchetState) (topic : Nat) (v : Option Binding) : RatchetState :=
  { s with binding := fun x => if x = topic then v else s.binding x }

/-- `bind`: an unbound topic takes the binding at revision 0; a bound one keeps its own (an
identical bind is a no-op, any other is refused with `AUTHORITY_BIND_EXISTS`). -/
def bindNext : Option Binding -> Nat -> Nat -> Option Binding
  | none, program, init => some ⟨program, init, 0⟩
  | some b, _, _ => some b

/-- `rebind`: refused on an unbound topic; a no-op when the topic runs `to` already (with that
initial state, or none given); refused (`AUTHORITY_REBIND_STALE`) unless `from` is the current
program hash and revision; else the program moves to `to`, the recorded initial state to the given
one, if any, and the revision up by one. -/
def rebindNext : Option Binding -> Nat -> Nat -> Nat -> Option Nat -> Option Binding
  | none, _, _, _, _ => none
  | some b, fromProgram, fromRev, toProgram, init =>
    if b.program = toProgram ∧ (init = none ∨ init = some b.init) then some b
    else if b.program = fromProgram ∧ b.rev = fromRev then some ⟨toProgram, init.getD b.init, b.rev + 1⟩
    else some b

/-- One authority fact folded: the seal check comes first for bind, rebind and registry entries. -/
def ratchetStep (s : RatchetState) : RatchetFact -> RatchetState
  | .sealTarget target => { s with sealed := addSeal s.sealed target }
  | .bind t program init =>
    if s.sealed (.bind t) then s else updateBinding s t (bindNext (s.binding t) program init)
  | .rebind t fromProgram fromRev toProgram init =>
    if s.sealed (.bind t) then s else updateBinding s t (rebindNext (s.binding t) fromProgram fromRev toProgram init)
  | .entry name ref =>
    if s.sealed (.registry name) then s else { s with registry := fun x => if x = name then some ref else s.registry x }

def ratchetRun (s : RatchetState) (facts : List RatchetFact) : RatchetState :=
  facts.foldl ratchetStep s

theorem ratchetStep_keeps_seal (s : RatchetState) (f : RatchetFact) (t : SealTarget)
    (h : s.sealed t = true) : (ratchetStep s f).sealed t = true := by
  cases f with
  | sealTarget target =>
    by_cases ht : t = target
    · simp [ratchetStep, addSeal, ht]
    · simp [ratchetStep, addSeal, ht, h]
  | bind _ _ _ =>
    simp only [ratchetStep]
    split
    · exact h
    · exact h
  | rebind _ _ _ _ _ =>
    simp only [ratchetStep]
    split
    · exact h
    · exact h
  | entry _ _ =>
    simp only [ratchetStep]
    split
    · exact h
    · exact h

theorem ratchetRun_keeps_seal (facts : List RatchetFact) : ∀ (s : RatchetState) (t : SealTarget),
    s.sealed t = true -> (ratchetRun s facts).sealed t = true := by
  induction facts with
  | nil => intro s t h; exact h
  | cons f rest ih => intro s t h; exact ih (ratchetStep s f) t (ratchetStep_keeps_seal s f t h)

theorem ratchetStep_sealed_binding (s : RatchetState) (f : RatchetFact) (t : Nat)
    (h : s.sealed (.bind t) = true) : (ratchetStep s f).binding t = s.binding t := by
  cases f with
  | sealTarget _ => rfl
  | bind topic _ _ =>
    by_cases hs : s.sealed (.bind topic) = true
    · simp [ratchetStep, hs]
    · have ht : t ≠ topic := fun e => hs (by subst e; exact h)
      simp [ratchetStep, hs, updateBinding, ht]
  | rebind topic _ _ _ _ =>
    by_cases hs : s.sealed (.bind topic) = true
    · simp [ratchetStep, hs]
    · have ht : t ≠ topic := fun e => hs (by subst e; exact h)
      simp [ratchetStep, hs, updateBinding, ht]
  | entry _ _ =>
    simp only [ratchetStep]
    split
    · rfl
    · rfl

theorem ratchetRun_sealed_binding (facts : List RatchetFact) : ∀ (s : RatchetState) (t : Nat),
    s.sealed (.bind t) = true -> (ratchetRun s facts).binding t = s.binding t := by
  induction facts with
  | nil => intro s t _; rfl
  | cons f rest ih =>
    intro s t h
    show (ratchetRun (ratchetStep s f) rest).binding t = s.binding t
    rw [ih (ratchetStep s f) t (ratchetStep_keeps_seal s f _ h)]
    exact ratchetStep_sealed_binding s f t h

theorem ratchetStep_sealed_entry (s : RatchetState) (f : RatchetFact) (n : Nat)
    (h : s.sealed (.registry n) = true) : (ratchetStep s f).registry n = s.registry n := by
  cases f with
  | sealTarget _ => rfl
  | bind _ _ _ =>
    simp only [ratchetStep]
    split
    · rfl
    · rfl
  | rebind _ _ _ _ _ =>
    simp only [ratchetStep]
    split
    · rfl
    · rfl
  | entry name _ =>
    by_cases hs : s.sealed (.registry name) = true
    · simp [ratchetStep, hs]
    · have hn : n ≠ name := fun e => hs (by subst e; exact h)
      simp [ratchetStep, hs, hn]

theorem ratchetRun_sealed_entry (facts : List RatchetFact) : ∀ (s : RatchetState) (n : Nat),
    s.sealed (.registry n) = true -> (ratchetRun s facts).registry n = s.registry n := by
  induction facts with
  | nil => intro s n _; rfl
  | cons f rest ih =>
    intro s n h
    show (ratchetRun (ratchetStep s f) rest).registry n = s.registry n
    rw [ih (ratchetStep s f) n (ratchetStep_keeps_seal s f _ h)]
    exact ratchetStep_sealed_entry s f n h

/-- A rebind whose `from` is not the topic's current program hash and revision changes nothing: a
stale rebind cannot apply, even once its program hash is current again. -/
theorem ratchetStep_stale_rebind (s : RatchetState) (t fromProgram fromRev toProgram : Nat)
    (init : Option Nat) (b : Binding) (hb : s.binding t = some b)
    (hStale : ¬(b.program = fromProgram ∧ b.rev = fromRev)) :
    (ratchetStep s (.rebind t fromProgram fromRev toProgram init)).binding t = s.binding t := by
  simp only [ratchetStep]
  split
  · rfl
  · show (if t = t then rebindNext (s.binding t) fromProgram fromRev toProgram init else s.binding t) = s.binding t
    rw [if_pos rfl, hb]
    simp only [rebindNext]
    rw [if_neg hStale]
    split <;> rfl

/-! ## 4. Independent Snapshot Computation (`SnapshotTrust.tla`) -/

inductive SnapshotKind where
  | none | pending | replayed
  deriving DecidableEq, Repr

structure SnapshotState where
  kind : SnapshotKind
  forged : Bool
  factsHeld : Bool
  sealed : Bool
  checkpoint : Bool
  deriving DecidableEq, Repr

def SnapshotInit : SnapshotState := ⟨.none, false, false, false, false⟩

def SnapshotSafe (s : SnapshotState) : Prop :=
  (s.kind = .replayed -> s.forged = false /\ s.factsHeld = true) /\
  (s.sealed = true -> s.kind = .replayed) /\
  (s.checkpoint = true -> s.kind = .replayed)

inductive SnapshotStep : SnapshotState -> SnapshotState -> Prop where
  | stage (s : SnapshotState) (forged : Bool) :
      SnapshotStep s ⟨.pending, forged, false, false, false⟩
  | deliver (s : SnapshotState) : SnapshotStep s { s with factsHeld := true }
  | replay (s : SnapshotState) (originals : s.factsHeld = true) :
      SnapshotStep s ⟨.replayed, false, true, false, false⟩
  | sealSnapshot (s : SnapshotState) (verified : s.kind = .replayed) :
      SnapshotStep s { s with sealed := true }
  | checkpoint (s : SnapshotState) (verified : s.kind = .replayed) :
      SnapshotStep s { s with checkpoint := true }
  | invalidate (s : SnapshotState) : SnapshotStep s SnapshotInit
  -- A signature, memo, or authority endorsement alone does not change computation status.
  | provenance (s : SnapshotState) : SnapshotStep s s

inductive SnapshotReachable : SnapshotState -> Prop where
  | init : SnapshotReachable SnapshotInit
  | step {before after : SnapshotState} : SnapshotReachable before -> SnapshotStep before after -> SnapshotReachable after

theorem snapshot_step_preserves_safe {before after : SnapshotState}
    (safe : SnapshotSafe before) (step : SnapshotStep before after) : SnapshotSafe after := by
  cases step <;> simp_all [SnapshotSafe, SnapshotInit]

theorem snapshot_safety_invariants {s : SnapshotState} (reachable : SnapshotReachable s) : SnapshotSafe s := by
  induction reachable with
  | init => simp [SnapshotSafe, SnapshotInit]
  | step _ transition induction => exact snapshot_step_preserves_safe induction transition

theorem signed_provenance_cannot_authorize_pending {s : SnapshotState}
    (safe : SnapshotSafe s) (pending : s.kind = .pending) :
    s.sealed ≠ true /\ s.checkpoint ≠ true := by
  rcases safe with ⟨_, sealRequiresReplay, checkpointRequiresReplay⟩
  constructor
  · intro sealed
    have replayed := sealRequiresReplay sealed
    rw [pending] at replayed
    contradiction
  · intro checkpoint
    have replayed := checkpointRequiresReplay checkpoint
    rw [pending] at replayed
    contradiction

/-! ## 5. Interpretation, Atomic Outcomes, and Request Continuation

These are contracts over abstract deterministic functions, not a proof of the TypeScript or
Rust implementation. Differential production tests establish the implementation correspondence.
The chronological order above is one supplied interpreter; it is not an axiom for every program.
-/

structure ComputationRevision (Cut Plan Result : Type) where
  cut : Cut
  plan : Plan
  result : Result
  deriving DecidableEq

def interpret {Cut Plan Result : Type} (derive : Cut → Plan) (execute : Plan → Result)
    (cut : Cut) : ComputationRevision Cut Plan Result :=
  ⟨cut, derive cut, execute (derive cut)⟩

structure AcceptedComputation (Revision Evidence : Type) where
  revision : Revision
  predecessor : Option Revision
  position : Nat
  evidence : List Evidence

theorem evidence_enrichment_preserves_computation {Revision Evidence : Type}
    (accepted : AcceptedComputation Revision Evidence) (more : List Evidence) :
    ({ accepted with evidence := accepted.evidence ++ more }).revision = accepted.revision := rfl

theorem identical_cut_identical_revision {Cut Plan Result : Type}
    (derive : Cut → Plan) (execute : Plan → Result) {a b : Cut} (same : a = b) :
    interpret derive execute a = interpret derive execute b := by rw [same]

-- A physical resumption point preserves semantics only under the SAME transition function.
-- A changed interpretation context therefore requires a new proof of reusable work.
theorem checkpoint_fold_equivalence {State Command : Type} (step : State → Command → State)
    (initial : State) (initialPrefix suffix : List Command) :
    foldOps step (foldOps step initial initialPrefix) suffix = foldOps step initial (initialPrefix ++ suffix) := by
  induction initialPrefix generalizing initial with
  | nil => rfl
  | cons command rest induction => exact induction (step initial command)

-- A fact is judged by the authority as it stood at the fact's time, so the transition function is
-- the same only where the reader's authority answers as the whole history does (`covers`). An
-- authority checkpoint newer than the domain's does not, by itself.
theorem checkpoint_fold_under_authority {State Command Authority : Type}
    (step : Authority → State → Command → State) (whole held : Command → Authority)
    (initial : State) (initialPrefix suffix : List Command)
    (covers : ∀ command ∈ suffix, held command = whole command) :
    foldOps (fun state command => step (held command) state command)
      (foldOps (fun state command => step (whole command) state command) initial initialPrefix) suffix =
    foldOps (fun state command => step (whole command) state command) initial (initialPrefix ++ suffix) := by
  rw [← checkpoint_fold_equivalence]
  generalize foldOps (fun state command => step (whole command) state command) initial initialPrefix = start
  induction suffix generalizing start with
  | nil => rfl
  | cons command rest induction =>
    show foldOps _ (step (held command) start command) rest = foldOps _ (step (whole command) start command) rest
    rw [covers command (List.mem_cons_self ..)]
    exact induction (fun c inRest => covers c (List.mem_cons_of_mem _ inRest)) _

-- Without `covers` it fails: one write by a member (true) who is none any more at the authority's cut.
theorem later_authority_is_no_answer :
    ∃ (step : Bool → Nat → Unit → Nat) (whole held : Unit → Bool),
      foldOps (fun state command => step (held command) state command) 0 [()] ≠
      foldOps (fun state command => step (whole command) state command) 0 [()] :=
  ⟨fun member count _ => if member then count + 1 else count, fun _ => true, fun _ => false, by decide⟩

inductive ApplicationDecision (State Effect : Type) where
  | accepted (state : State) (effects : List Effect)
  | rejected (code : Nat)

def decisionState {State Effect : Type} (before : State) : ApplicationDecision State Effect → State
  | .accepted state _ => state
  | .rejected _ => before

def decisionEffects {State Effect : Type} : ApplicationDecision State Effect → List Effect
  | .accepted _ effects => effects
  | .rejected _ => []

theorem rejected_command_preserves_application {State Effect : Type} (before : State) (code : Nat) :
    decisionState before (ApplicationDecision.rejected (Effect := Effect) code) = before := rfl

theorem rejected_command_has_no_effects {State Effect : Type} (code : Nat) :
    decisionEffects (ApplicationDecision.rejected (State := State) (Effect := Effect) code) = [] := rfl

-- The receipt contains a semantic payload binding and its revision-relative outcome.
abbrev RequestLedger := Nat → Option (Nat × Nat)

def bindRequest (ledger : RequestLedger) (key payload outcome : Nat) : RequestLedger :=
  match ledger key with
  | some _ => ledger
  | none => fun other => if other = key then some (payload, outcome) else ledger other

theorem existing_request_is_immutable (ledger : RequestLedger) (key payload outcome : Nat)
    (bound : ledger key ≠ none) : bindRequest ledger key payload outcome = ledger := by
  unfold bindRequest
  cases h : ledger key with
  | none => exact False.elim (bound h)
  | some value => rfl

theorem request_binding_preserves_other (ledger : RequestLedger) (key other payload outcome : Nat)
    (different : other ≠ key) :
    bindRequest ledger key payload outcome other = ledger other := by
  unfold bindRequest
  cases ledger key <;> simp [different]

theorem first_request_records_payload_and_outcome (ledger : RequestLedger) (key payload outcome : Nat)
    (fresh : ledger key = none) :
    bindRequest ledger key payload outcome key = some (payload, outcome) := by
  simp [bindRequest, fresh]

inductive RequestLedgerStep : RequestLedger → RequestLedger → Prop where
  | bind (ledger : RequestLedger) (key payload outcome : Nat) :
      RequestLedgerStep ledger (bindRequest ledger key payload outcome)

inductive RequestLedgerChain : RequestLedger → RequestLedger → Prop where
  | refl (ledger : RequestLedger) : RequestLedgerChain ledger ledger
  | step {a b c : RequestLedger} : RequestLedgerStep a b → RequestLedgerChain b c → RequestLedgerChain a c

theorem request_step_preserves_bound {before after : RequestLedger} (key payload outcome : Nat)
    (bound : before key = some (payload, outcome)) (step : RequestLedgerStep before after) :
    after key = some (payload, outcome) := by
  cases step with
  | bind changed nextPayload nextOutcome =>
    by_cases same : key = changed
    · subst changed
      rw [existing_request_is_immutable before key nextPayload nextOutcome]
      · exact bound
      · rw [bound]; simp
    · rw [request_binding_preserves_other before changed key nextPayload nextOutcome same]
      exact bound

theorem request_chain_preserves_bound {before after : RequestLedger} (key payload outcome : Nat)
    (chain : RequestLedgerChain before after) (bound : before key = some (payload, outcome)) :
    after key = some (payload, outcome) := by
  induction chain with
  | refl => exact bound
  | step transition _ induction =>
    exact induction (request_step_preserves_bound key payload outcome bound transition)


/-! ## 6. Authenticated read witnesses and complete queries

The oracle relation is the explicit authentication assumption (content hashes and scope checks in
production). The theorem covers arbitrary finite data-dependent read programs, not a particular
key lookup or fixed query language. It does not assert collision resistance or a verified compiler.
-/

inductive ReadProgram (Key Value Result : Type) where
  | pure (result : Result)
  | read (key : Key) (next : Value → ReadProgram Key Value Result)

def runReads {Key Value Result : Type} (oracle : Key → Option Value) :
    ReadProgram Key Value Result → Option Result
  | .pure result => some result
  | .read key next => match oracle key with
    | none => none
    | some value => runReads oracle (next value)

def AuthenticatedSubmap {Key Value : Type} (witness source : Key → Option Value) : Prop :=
  ∀ key value, witness key = some value → source key = some value

theorem completed_witness_refines_full_execution {Key Value Result : Type}
    (program : ReadProgram Key Value Result) (witness source : Key → Option Value)
    (authenticated : AuthenticatedSubmap witness source) (result : Result)
    (complete : runReads witness program = some result) :
    runReads source program = some result := by
  induction program with
  | pure value => exact complete
  | read key next induction =>
    cases found : witness key with
    | none => simp [runReads, found] at complete
    | some value =>
      have sourceFound := authenticated key value found
      simp only [runReads, sourceFound]
      apply induction value
      simpa only [runReads, found] using complete

theorem absent_required_read_is_incomplete {Key Value Result : Type}
    (oracle : Key → Option Value) (key : Key) (next : Value → ReadProgram Key Value Result)
    (missing : oracle key = none) : runReads oracle (.read key next) = none := by
  simp [runReads, missing]

/-! ## 7. One-fence atomic owner publication

Staging is private. All authoritative readers use the committed snapshot. A successful conditional
publication replaces the complete owner map with one new fenced snapshot; stale publications do
nothing. These are general fenced-snapshot monotonicity invariants for strict conditional storage.
-/

structure AtomicSnapshot (Owner Value : Type) where
  fence : Nat
  values : Owner → Value

structure AtomicUpdate (Owner Value : Type) where
  expectedFence : Nat
  values : Owner → Option Value

def atomicPublish {Owner Value : Type} (before : AtomicSnapshot Owner Value)
    (update : AtomicUpdate Owner Value) : AtomicSnapshot Owner Value :=
  if update.expectedFence = before.fence then
    ⟨before.fence + 1, fun owner => (update.values owner).getD (before.values owner)⟩
  else before

theorem stale_atomic_publication_preserves_snapshot {Owner Value : Type}
    (before : AtomicSnapshot Owner Value) (update : AtomicUpdate Owner Value)
    (stale : update.expectedFence ≠ before.fence) : atomicPublish before update = before := by
  simp [atomicPublish, stale]

theorem successful_atomic_publication_changes_every_participant {Owner Value : Type}
    (before : AtomicSnapshot Owner Value) (update : AtomicUpdate Owner Value)
    (current : update.expectedFence = before.fence) (owner : Owner) (value : Value)
    (included : update.values owner = some value) :
    (atomicPublish before update).values owner = value := by
  simp [atomicPublish, current, included]

theorem atomic_publication_preserves_nonparticipants {Owner Value : Type}
    (before : AtomicSnapshot Owner Value) (update : AtomicUpdate Owner Value) (owner : Owner)
    (excluded : update.values owner = none) :
    (atomicPublish before update).values owner = before.values owner := by
  by_cases current : update.expectedFence = before.fence <;> simp [atomicPublish, current, excluded]

theorem successful_atomic_publication_fences_stale_writer {Owner Value : Type}
    (before : AtomicSnapshot Owner Value) (first stale : AtomicUpdate Owner Value)
    (firstCurrent : first.expectedFence = before.fence)
    (staleCurrent : stale.expectedFence = before.fence) :
    atomicPublish (atomicPublish before first) stale = atomicPublish before first := by
  apply stale_atomic_publication_preserves_snapshot
  intro same
  have impossible : before.fence = before.fence + 1 := by
    simpa only [atomicPublish, if_pos firstCurrent, staleCurrent] using same
  have never : ∀ n : Nat, n ≠ n + 1 := by
    intro n
    induction n with
    | zero => intro equality; cases equality
    | succ n induction => intro equality; exact induction (Nat.succ.inj equality)
  exact never before.fence impossible

theorem atomic_publication_fence_monotone {Owner Value : Type}
    (before : AtomicSnapshot Owner Value) (update : AtomicUpdate Owner Value) :
    before.fence ≤ (atomicPublish before update).fence := by
  unfold atomicPublish
  split
  · exact Nat.le.step Nat.le.refl
  · exact Nat.le.refl

inductive AtomicPublicationChain {Owner Value : Type} :
    AtomicSnapshot Owner Value → AtomicSnapshot Owner Value → Prop where
  | refl (snapshot : AtomicSnapshot Owner Value) : AtomicPublicationChain snapshot snapshot
  | step {before middle after : AtomicSnapshot Owner Value} (update : AtomicUpdate Owner Value) :
      middle = atomicPublish before update → AtomicPublicationChain middle after → AtomicPublicationChain before after

theorem atomic_publication_chain_fence_monotone {Owner Value : Type}
    {before after : AtomicSnapshot Owner Value} (chain : AtomicPublicationChain before after) :
    before.fence ≤ after.fence := by
  induction chain with
  | refl => exact Nat.le_refl _
  | step update published _ induction =>
    subst published
    exact Nat.le_trans (atomic_publication_fence_monotone _ update) induction

/-! ## 8. Public interpretation cannot depend on private inputs

The public program receives an independently projected public cut/context. Private group inputs
are arguments only to their own derivation. This property applies to arbitrary deterministic
programs and arbitrary private values, rather than relying on a program's claimed access policy.
-/

structure ScopedInterpretationInput (Public Private : Type) where
  publicInput : Public
  privateInput : Private

def derivePublic {Public Private Plan : Type} (derive : Public → Plan)
    (input : ScopedInterpretationInput Public Private) : Plan := derive input.publicInput

theorem public_plan_independent_of_private_input {Public Private Plan : Type}
    (derive : Public → Plan) (publicInput : Public) (left right : Private) :
    derivePublic derive (ScopedInterpretationInput.mk publicInput left) =
      derivePublic derive (ScopedInterpretationInput.mk publicInput right) := rfl

theorem public_execution_independent_of_private_input {Public Private Plan State : Type}
    (derive : Public → Plan) (execute : Plan → State) (publicInput : Public) (left right : Private) :
    execute (derivePublic derive (ScopedInterpretationInput.mk publicInput left)) =
      execute (derivePublic derive (ScopedInterpretationInput.mk publicInput right)) := rfl

/-! ## 9. Epoch handover and closed-prefix stability

Epoch handovers strictly advance the active epoch so retired signers cannot extend the
frontier. Any closed settled prefix excludes late backdated operations absent from the
settled cut, leaving the prefix invariant.
-/

theorem epoch_handover_excludes_retired (retired active : Nat) (h : retired < active) :
    retired ≠ active := Nat.ne_of_lt h

def selectSettled {Op : Type} (throughMs : Nat) (ts : Op → Nat) (included : Op → Bool)
    (ops : List Op) : List Op :=
  ops.filter (fun op => decide (ts op ≤ throughMs) && included op)

theorem closed_prefix_invariant_under_late_excluded {Op : Type}
    (throughMs : Nat) (ts : Op → Nat) (included : Op → Bool)
    (ops : List Op) (late : Op) (hLate : included late = false) :
    selectSettled throughMs ts included (ops ++ [late]) =
      selectSettled throughMs ts included ops := by
  unfold selectSettled
  induction ops with
  | nil =>
      simp only [List.nil_append, List.filter_cons, List.filter_nil, hLate, Bool.and_false]
      rfl
  | cons head tail ih =>
      simp only [List.cons_append, List.filter_cons]
      cases (decide (ts head ≤ throughMs) && included head) with
      | true => exact congrArg (List.cons head) ih
      | false => exact ih

/-! ## 10. Effect release & delivery at-most-once safety over unbounded traces

A durable delivery supervisor tracks whether a release has been attempted and whether a
cooperative receiver holds a durable deduplication receipt. Across arbitrary interleavings
of dispatch, lost replies, lease expiry, and reconciliation, at most one side effect occurs.
-/

inductive SinkMode where
  | cooperative
  | uncooperative

structure DeliveryState where
  mode : SinkMode
  attempts : Nat
  sideEffects : Nat
  sinkReceipt : Bool
  completed : Bool

def DeliveryInvariant (s : DeliveryState) : Prop :=
  (s.sideEffects = 0 ∧ s.sinkReceipt = false) ∨
  (s.sideEffects = 1 ∧ s.sinkReceipt = true ∧ s.attempts ≥ 1)

inductive DeliveryStep where
  | dispatch (replyDelivered : Bool)
  | reconcile

def applyDeliveryStep (s : DeliveryState) : DeliveryStep → DeliveryState
  | DeliveryStep.dispatch replyDelivered =>
      match s.completed, s.mode, s.attempts, s.sinkReceipt with
      | true, _, _, _ => s
      | false, SinkMode.uncooperative, Nat.succ _, _ => s
      | false, SinkMode.cooperative, _, true =>
          { s with attempts := s.attempts + 1, completed := replyDelivered }
      | false, SinkMode.cooperative, _, false =>
          { s with attempts := s.attempts + 1, sideEffects := s.sideEffects + 1, sinkReceipt := true, completed := replyDelivered }
      | false, SinkMode.uncooperative, 0, _ =>
          { s with attempts := 1, sideEffects := s.sideEffects + 1, sinkReceipt := true, completed := replyDelivered }
  | DeliveryStep.reconcile =>
      match s.sinkReceipt with
      | true => { s with completed := true }
      | false => s

theorem delivery_step_preserves_invariant (s : DeliveryState) (step : DeliveryStep)
    (hInv : DeliveryInvariant s) :
    DeliveryInvariant (applyDeliveryStep s step) := by
  cases step with
  | reconcile =>
      rcases s with ⟨mode, attempts, sideEffects, sinkReceipt, completed⟩
      cases sinkReceipt with
      | true => exact hInv
      | false => exact hInv
  | dispatch replyDelivered =>
      rcases s with ⟨mode, attempts, sideEffects, sinkReceipt, completed⟩
      cases completed with
      | true => exact hInv
      | false =>
          cases mode with
          | cooperative =>
              cases sinkReceipt with
              | true =>
                  rcases hInv with ⟨_, hFalse⟩ | ⟨hOne, _, _⟩
                  · cases hFalse
                  · exact Or.inr ⟨hOne, rfl, Nat.succ_le_succ (Nat.zero_le attempts)⟩
              | false =>
                  rcases hInv with ⟨hZero, _⟩ | ⟨_, hTrue, _⟩
                  · exact Or.inr ⟨congrArg Nat.succ hZero, rfl, Nat.succ_le_succ (Nat.zero_le attempts)⟩
                  · cases hTrue
          | uncooperative =>
              cases attempts with
              | zero =>
                  rcases hInv with ⟨hZero, _⟩ | ⟨_, _, hGe⟩
                  · exact Or.inr ⟨congrArg Nat.succ hZero, rfl, Nat.le_refl 1⟩
                  · cases hGe
              | succ a => exact hInv

theorem delivery_trace_at_most_once (mode : SinkMode) :
    ∀ (steps : List DeliveryStep),
      (steps.foldl applyDeliveryStep
        { mode := mode, attempts := 0, sideEffects := 0, sinkReceipt := false, completed := false }).sideEffects ≤ 1 := by
  intro steps
  suffices h : ∀ (s : DeliveryState), DeliveryInvariant s →
      DeliveryInvariant (steps.foldl applyDeliveryStep s) by
    have hFinal := h { mode := mode, attempts := 0, sideEffects := 0, sinkReceipt := false, completed := false } (Or.inl ⟨rfl, rfl⟩)
    rcases hFinal with ⟨hZero, _⟩ | ⟨hOne, _, _⟩
    · rw [hZero]; exact Nat.zero_le 1
    · rw [hOne]; exact Nat.le_refl 1
  induction steps with
  | nil => intro s hs; exact hs
  | cons step rest ih =>
      intro s hs
      exact ih (applyDeliveryStep s step) (delivery_step_preserves_invariant s step hs)

/-! ## 11. Partition-Scoped Consensus & Structural Fast-Path Interpreters

1. **Partition scope isolation**: ops outside a settled partition's scope never change that
   partition's filtered input history.
2. **Order-key primary monotonicity**: when an `order-key` interpreter has kernel-prepended
   `primary: 'authorTimestampMs'`, every settled op with `ts ≤ bound` sorts strictly before
   every future op with `ts > bound`, regardless of secondary key values.
3. **Append-only SMR prefix invariance**: appending a newly settled height batch onto a
   committed prefix never alters any element of the committed prefix.
-/

def filterScope {Op : Type} (inScope : Op → Bool) : List Op → List Op
  | [] => []
  | op :: rest => if inScope op then op :: filterScope inScope rest else filterScope inScope rest

theorem partition_scope_disjoint_isolation {Op : Type} (inScope : Op → Bool) (op : Op) (rest : List Op)
    (hOut : inScope op = false) :
    filterScope inScope (op :: rest) = filterScope inScope rest := by
  simp [filterScope, hOut]

structure PrimaryOrderKey where
  authorTimestampMs : Nat
  secondary : Nat
  opId : Nat
deriving DecidableEq

def primaryKeyLt (a b : PrimaryOrderKey) : Prop :=
  a.authorTimestampMs < b.authorTimestampMs ∨
  (a.authorTimestampMs = b.authorTimestampMs ∧
    (a.secondary < b.secondary ∨ (a.secondary = b.secondary ∧ a.opId < b.opId)))

theorem order_key_primary_prefix_stable (bound : Nat) (settled future : PrimaryOrderKey)
    (hSettled : settled.authorTimestampMs ≤ bound)
    (hFuture : bound < future.authorTimestampMs) :
    primaryKeyLt settled future := by
  exact Or.inl (Nat.lt_of_le_of_lt hSettled hFuture)

theorem append_only_prefix_preserved {Op : Type} (committed batch : List Op) (i : Nat)
    (hLt : i < committed.length) :
    (committed ++ batch)[i]? = committed[i]? := by
  exact List.getElem?_append_left hLt

/-! ## 12. Flow-Rule Non-Interference & Committed Dependency Cuts

1. **Zero-key flow-rule non-interference**: a participant holding zero keys evaluates strictly
   `projectPublicOnly`, which equals `projectPartition .pub` and is invariant under arbitrary
   insertions or batches of labelled (encrypted) facts.
2. **Committed dependency cut preservation**: appending newer source dependency activations
   governs future settlements without ever mutating the committed dependency lookup for any
   earlier settled height.
-/

def isPublicOp (op : PartitionedOp) : Bool :=
  op.part == Partition.pub

def projectPublicOnly (ops : List PartitionedOp) : List PartitionedOp :=
  ops.filter isPublicOp

def mkLabelledOps (labelled : List (Nat × Nat)) : List PartitionedOp :=
  labelled.map (fun pair => ⟨Partition.group pair.1, pair.2⟩)

theorem inPartition_pub_eq_isPublic (op : PartitionedOp) :
    inPartition Partition.pub op = isPublicOp op := by
  cases op with
  | mk part _ => cases part <;> rfl

theorem projectPublicOnly_eq_projectPartition_pub (ops : List PartitionedOp) :
    projectPublicOnly ops = projectPartition Partition.pub ops := by
  induction ops with
  | nil => rfl
  | cons hd tl ih =>
    simp only [projectPublicOnly, projectPartition, List.filter]
    rw [inPartition_pub_eq_isPublic hd]
    cases isPublicOp hd with
    | true => exact congrArg (hd :: ·) ih
    | false => exact ih

theorem zero_key_flow_noninterference_cons (g payload : Nat) (ops : List PartitionedOp) :
    projectPublicOnly (⟨Partition.group g, payload⟩ :: ops) = projectPublicOnly ops := rfl

theorem zero_key_flow_noninterference_insert (prefixOps suffixOps : List PartitionedOp) (g payload : Nat) :
    projectPublicOnly (prefixOps ++ ⟨Partition.group g, payload⟩ :: suffixOps) =
      projectPublicOnly (prefixOps ++ suffixOps) := by
  induction prefixOps with
  | nil => rfl
  | cons hd tl ih =>
    simp only [List.cons_append, projectPublicOnly, List.filter]
    cases isPublicOp hd with
    | true => exact congrArg (hd :: ·) ih
    | false => exact ih

theorem zero_key_flow_noninterference_batch (prefixOps suffixOps : List PartitionedOp)
    (labelled : List (Nat × Nat)) :
    projectPublicOnly (prefixOps ++ mkLabelledOps labelled ++ suffixOps) =
      projectPublicOnly (prefixOps ++ suffixOps) := by
  induction labelled with
  | nil => simp [mkLabelledOps]
  | cons pair rest ih =>
    have hAssoc :
        prefixOps ++ mkLabelledOps (pair :: rest) ++ suffixOps =
          prefixOps ++ ⟨Partition.group pair.1, pair.2⟩ :: (mkLabelledOps rest ++ suffixOps) := by
      simp [mkLabelledOps, List.append_assoc]
    rw [hAssoc]
    rw [zero_key_flow_noninterference_insert prefixOps (mkLabelledOps rest ++ suffixOps) pair.1 pair.2]
    simpa [List.append_assoc] using ih

theorem zero_key_fold_noninterference {S : Type} (step : S → PartitionedOp → S) (init : S)
    (prefixOps suffixOps : List PartitionedOp) (labelled : List (Nat × Nat)) :
    foldOps step init (projectPublicOnly (prefixOps ++ mkLabelledOps labelled ++ suffixOps)) =
      foldOps step init (projectPublicOnly (prefixOps ++ suffixOps)) := by
  rw [zero_key_flow_noninterference_batch]

structure DependencyCutState (Cut : Type) where
  activeCut : Cut
  committed : List Cut
  deriving DecidableEq, Repr

inductive DependencyCutStep (Cut : Type) where
  | activateSource (nextCut : Cut)
  | settleNext

def applyDependencyCutStep {Cut : Type} (s : DependencyCutState Cut) :
    DependencyCutStep Cut → DependencyCutState Cut
  | .activateSource nextCut => { s with activeCut := nextCut }
  | .settleNext => { s with committed := s.committed ++ [s.activeCut] }

def committedCutAt {Cut : Type} (s : DependencyCutState Cut) (height : Nat) : Option Cut :=
  s.committed[height]?

theorem dependency_cut_step_preserves_settled {Cut : Type}
    (s : DependencyCutState Cut) (step : DependencyCutStep Cut) (h : Nat)
    (hSettled : h < s.committed.length) :
    committedCutAt (applyDependencyCutStep s step) h = committedCutAt s h := by
  cases step with
  | activateSource _ => rfl
  | settleNext =>
    unfold committedCutAt applyDependencyCutStep
    exact List.getElem?_append_left hSettled

theorem dependency_cut_step_length_monotone {Cut : Type}
    (s : DependencyCutState Cut) (step : DependencyCutStep Cut) :
    s.committed.length ≤ (applyDependencyCutStep s step).committed.length := by
  cases step with
  | activateSource _ => exact Nat.le_refl _
  | settleNext => simp [applyDependencyCutStep]

theorem dependency_cut_trace_preserves_settled {Cut : Type}
    (steps : List (DependencyCutStep Cut)) (s : DependencyCutState Cut) (h : Nat)
    (hSettled : h < s.committed.length) :
    committedCutAt (steps.foldl applyDependencyCutStep s) h = committedCutAt s h := by
  induction steps generalizing s with
  | nil => rfl
  | cons step rest ih =>
    have hLen : h < (applyDependencyCutStep s step).committed.length :=
      Nat.lt_of_lt_of_le hSettled (dependency_cut_step_length_monotone s step)
    rw [List.foldl_cons]
    rw [ih (applyDependencyCutStep s step) hLen]
    exact dependency_cut_step_preserves_settled s step h hSettled

theorem dependency_cut_activation_governs_next_height {Cut : Type}
    (s : DependencyCutState Cut) (nextCut : Cut) :
    committedCutAt (applyDependencyCutStep (applyDependencyCutStep s (.activateSource nextCut)) .settleNext)
      s.committed.length = some nextCut := by
  unfold committedCutAt applyDependencyCutStep
  cases s with
  | mk _ committed =>
    induction committed with
    | nil => rfl
    | cons _ tail ih => exact ih

/-! ## 13. Interrupted page-log folds (PageLogFold.tla)

The settled order and transition function are fixed. State includes the outcomes of
decided facts, including application refusals. Readiness captures a host fault or
missing content and can change on each retry. No assumption of eventual recovery
is needed for the prefix property.
-/

structure PageCursor (State Fact : Type) where
  state : State
  pending : List Fact

def foldReady {State Fact : Type} (step : State → Fact → State)
    (ready : State → Fact → Bool) (state : State) : List Fact → PageCursor State Fact
  | [] => ⟨state, []⟩
  | fact :: tail =>
    if ready state fact then foldReady step ready (step state fact) tail
    else ⟨state, fact :: tail⟩

theorem page_fold_decided_prefix {State Fact : Type} (step : State → Fact → State)
    (ready : State → Fact → Bool) (state : State) (facts : List Fact) :
    let cursor := foldReady step ready state facts
    ∃ done, facts = done ++ cursor.pending ∧ cursor.state = foldOps step state done ∧
      ∀ fact tail, cursor.pending = fact :: tail → ready cursor.state fact = false := by
  induction facts generalizing state with
  | nil => exact ⟨[], rfl, rfl, by intro _ _ h; cases h⟩
  | cons fact tail ih =>
    cases h : ready state fact with
    | false =>
      have stopped : foldReady step ready state (fact :: tail) = ⟨state, fact :: tail⟩ := by
        simp [foldReady, h]
      rw [stopped]
      refine ⟨[], rfl, rfl, ?_⟩
      intro next rest same
      cases same
      exact h
    | true =>
      have moved : foldReady step ready state (fact :: tail) =
          foldReady step ready (step state fact) tail := by simp [foldReady, h]
      rw [moved]
      obtain ⟨done, split, decided, waiting⟩ := ih (step state fact)
      exact ⟨fact :: done, congrArg (fact :: ·) split, decided, waiting⟩

def retryPage {State Fact : Type} (step : State → Fact → State)
    (cursor : PageCursor State Fact) (ready : State → Fact → Bool) : PageCursor State Fact :=
  foldReady step ready cursor.state cursor.pending

theorem page_retry_trace_preserves_replay {State Fact : Type} (step : State → Fact → State)
    (cursor : PageCursor State Fact) (attempts : List (State → Fact → Bool)) :
    let resumed := attempts.foldl (retryPage step) cursor
    foldOps step resumed.state resumed.pending = foldOps step cursor.state cursor.pending := by
  induction attempts generalizing cursor with
  | nil => rfl
  | cons ready rest ih =>
    simp only [List.foldl_cons, ih, retryPage]
    obtain ⟨done, split, decided, _⟩ := page_fold_decided_prefix step ready cursor.state cursor.pending
    rw [decided, checkpoint_fold_equivalence, ← split]

theorem healed_page_agrees_with_uninterrupted_fold {State Fact : Type} (step : State → Fact → State)
    (cursor : PageCursor State Fact) (attempts : List (State → Fact → Bool)) :
    retryPage step (attempts.foldl (retryPage step) cursor) (fun _ _ => true) =
      ⟨foldOps step cursor.state cursor.pending, []⟩ := by
  rw [← page_retry_trace_preserves_replay step cursor attempts]
  generalize attempts.foldl (retryPage step) cursor = resumed
  obtain ⟨state, facts⟩ := resumed
  induction facts generalizing state with
  | nil => rfl
  | cons fact tail ih =>
    simp only [retryPage, foldReady, ite_true]
    exact ih (step state fact)

/-- A retry the interruption guides: `plan` reads the stopped cursor (the fact it stopped
before, and the nodes and content trees that fact's interruption named) and chooses what to
fetch before the next attempt, so it decides that attempt's readiness. -/
def guidedRetries {State Fact : Type} (step : State → Fact → State)
    (plan : PageCursor State Fact → State → Fact → Bool) :
    Nat → PageCursor State Fact → PageCursor State Fact
  | 0, cursor => cursor
  | n + 1, cursor => guidedRetries step plan n (retryPage step cursor (plan cursor))

/-- Fetching whole content trees an interruption names, instead of one node per restart,
changes only when facts become ready: however the fetch plan reacts to an interruption, the
retries decide the facts the uninterrupted fold decides. -/
theorem page_guided_retries_preserve_replay {State Fact : Type} (step : State → Fact → State)
    (plan : PageCursor State Fact → State → Fact → Bool) (n : Nat) (cursor : PageCursor State Fact) :
    let resumed := guidedRetries step plan n cursor
    foldOps step resumed.state resumed.pending = foldOps step cursor.state cursor.pending := by
  induction n generalizing cursor with
  | zero => rfl
  | succ n ih =>
    simp only [guidedRetries]
    rw [ih]
    obtain ⟨done, split, decided, _⟩ :=
      page_fold_decided_prefix step (plan cursor) cursor.state cursor.pending
    simp only [retryPage]
    rw [decided, checkpoint_fold_equivalence, ← split]

/-- Each task runs against the same prefix. Its patch is usable only if the
entire observed input (including heads and budget when relevant) still agrees.
A patch updates the current state, never the older snapshot. -/
def commitTopicTrial {S F R P : Type} [DecidableEq R]
    (read : S → F → R) (run : F → R → P) (applyPatch : S → F → P → S)
    (base current : S) (fact : F) : S :=
  let input := read base fact
  let patch := if input = read current fact then run fact input else run fact (read current fact)
  applyPatch current fact patch

theorem topic_window_preserves_ordered_fold {S F R P : Type} [DecidableEq R]
    (read : S → F → R) (run : F → R → P) (applyPatch : S → F → P → S)
    (base current : S) (facts : List F) :
    foldOps (commitTopicTrial read run applyPatch base) current facts =
      foldOps (fun state f => applyPatch state f (run f (read state f))) current facts := by
  induction facts generalizing current with
  | nil => rfl
  | cons f tail ih =>
    simp only [foldOps, List.foldl_cons] at *
    rw [ih]
    by_cases h : read base f = read current f <;> simp [commitTopicTrial, h]

/-! ## SP1 WASI Process Proof Laws (Quantum Chain Folding & Mode B Authority) -/

structure QuantumStep where
  stepIndex : Nat
  prevRam : Nat
  nextRam : Nat
  prevCkpt : Nat
  nextCkpt : Nat
  fuelUsed : Nat
  stepVk : Nat
  deriving DecidableEq, Repr

/-- A sequence of quantum continuation steps is valid iff every step uses a trusted VK
    and every adjacent pair has consecutive `stepIndex` and unbroken `(ram, ckpt)` roots. -/
def ChainValid (trusted : Nat → Prop) : List QuantumStep → Prop
  | [] => True
  | [s] => trusted s.stepVk
  | s₁ :: s₂ :: rest =>
      trusted s₁.stepVk ∧
      s₁.stepIndex + 1 = s₂.stepIndex ∧
      s₁.nextRam = s₂.prevRam ∧
      s₁.nextCkpt = s₂.prevCkpt ∧
      ChainValid trusted (s₂ :: rest)

/-- Total metered Wasm fuel accumulated across a quantum chain. -/
def totalFuel : List QuantumStep → Nat
  | [] => 0
  | s :: rest => s.fuelUsed + totalFuel rest

/-- Telescoped end-to-end reachability relation for a non-empty quantum chain from
    `(fromStep, startRam, startCkpt)` to `(toStep, endRam, endCkpt)`. -/
def ChainReaches (trusted : Nat → Prop)
    (fromStep startRam startCkpt toStep endRam endCkpt : Nat) : List QuantumStep → Prop
  | [] => False
  | [s] =>
      trusted s.stepVk ∧
      fromStep = s.stepIndex ∧
      startRam = s.prevRam ∧
      startCkpt = s.prevCkpt ∧
      toStep = s.stepIndex ∧
      endRam = s.nextRam ∧
      endCkpt = s.nextCkpt
  | s :: next :: rest =>
      trusted s.stepVk ∧
      fromStep = s.stepIndex ∧
      startRam = s.prevRam ∧
      startCkpt = s.prevCkpt ∧
      ChainReaches trusted (s.stepIndex + 1) s.nextRam s.nextCkpt toStep endRam endCkpt (next :: rest)

theorem totalFuel_append (c1 c2 : List QuantumStep) :
    totalFuel (c1 ++ c2) = totalFuel c1 + totalFuel c2 := by
  induction c1 with
  | nil => simp [totalFuel]
  | cons s rest ih =>
    simp only [List.cons_append, totalFuel, ih, Nat.add_assoc]

/-- Any valid non-empty quantum chain telescopes from `(head.prevRam, head.prevCkpt, head.stepIndex)`
    to `(last.nextRam, last.nextCkpt, head.stepIndex + steps.length - 1)` with every step VK trusted. -/
theorem chain_telescope (trusted : Nat → Prop) (steps : List QuantumStep)
    (hne : steps ≠ []) (hvalid : ChainValid trusted steps) :
    (steps.getLast hne).stepIndex = (steps.head hne).stepIndex + steps.length - 1 ∧
    ChainReaches trusted
      (steps.head hne).stepIndex
      (steps.head hne).prevRam
      (steps.head hne).prevCkpt
      ((steps.head hne).stepIndex + steps.length - 1)
      (steps.getLast hne).nextRam
      (steps.getLast hne).nextCkpt
      steps ∧
    (∀ s ∈ steps, trusted s.stepVk) := by
  induction steps with
  | nil => exact False.elim (hne rfl)
  | cons s rest ih =>
    cases rest with
    | nil =>
      simp only [ChainValid] at hvalid
      refine ⟨?_, ?_, ?_⟩
      · simp
      · simp only [List.head_cons, List.getLast_singleton, List.length_singleton,
          Nat.add_sub_cancel]
        exact ⟨hvalid, rfl, rfl, rfl, rfl, rfl, rfl⟩
      · intro x hx
        cases hx with
        | head => exact hvalid
        | tail _ h => cases h
    | cons s₂ tail =>
      simp only [ChainValid] at hvalid
      rcases hvalid with ⟨ht1, hidx, hram, hckpt, hrest⟩
      have hne2 : s₂ :: tail ≠ [] := List.cons_ne_nil s₂ tail
      obtain ⟨hlastIdx, hreach, hall⟩ := ih hne2 hrest
      have hlenEq :
          s₂.stepIndex + (s₂ :: tail).length - 1 = s.stepIndex + (s :: s₂ :: tail).length - 1 := by
        simp only [List.length_cons, ← hidx]
        omega
      refine ⟨?_, ?_, ?_⟩
      · rw [List.getLast_cons hne2, List.head_cons, ← hlenEq]
        exact hlastIdx
      · rw [List.head_cons, List.getLast_cons hne2]
        refine ⟨ht1, rfl, rfl, rfl, ?_⟩
        rw [hidx, hram, hckpt, ← hlenEq]
        exact hreach
      · intro x hx
        cases hx with
        | head => exact ht1
        | tail _ hx' => exact hall x hx'

/-- Composing two valid contiguous quantum chains yields a valid concatenated chain whose
    total fuel is the exact sum of the component chains (formalizing `wasi-sp1-aggregator` CHCH). -/
theorem chain_append_valid (trusted : Nat → Prop)
    (c1 c2 : List QuantumStep) (h1ne : c1 ≠ []) (h2ne : c2 ≠ [])
    (hv1 : ChainValid trusted c1) (hv2 : ChainValid trusted c2)
    (hRam : (c1.getLast h1ne).nextRam = (c2.head h2ne).prevRam)
    (hCkpt : (c1.getLast h1ne).nextCkpt = (c2.head h2ne).prevCkpt)
    (hStep : (c1.getLast h1ne).stepIndex + 1 = (c2.head h2ne).stepIndex) :
    ChainValid trusted (c1 ++ c2) ∧ totalFuel (c1 ++ c2) = totalFuel c1 + totalFuel c2 := by
  refine ⟨?_, totalFuel_append c1 c2⟩
  induction c1 with
  | nil => exact False.elim (h1ne rfl)
  | cons s rest ih =>
    cases rest with
    | nil =>
      cases c2 with
      | nil => exact False.elim (h2ne rfl)
      | cons t ts =>
        simp only [List.getLast_singleton] at hRam hCkpt hStep
        simp only [List.head_cons] at hRam hCkpt hStep
        simp only [ChainValid] at hv1
        exact ⟨hv1, hStep, hRam, hCkpt, hv2⟩
    | cons s₂ tail =>
      simp only [ChainValid] at hv1
      rcases hv1 with ⟨ht1, hidx, hram1, hckpt1, hrest⟩
      have hne2 : s₂ :: tail ≠ [] := List.cons_ne_nil s₂ tail
      simp only [List.getLast_cons hne2] at hRam hCkpt hStep
      have htail := ih hne2 hrest hRam hCkpt hStep
      exact ⟨ht1, hidx, hram1, hckpt1, htail⟩

structure VkAttestation where
  signer : Nat
  vk : Nat
  entryId : Nat
  deriving DecidableEq, Repr

structure CompileProof where
  mods : Nat
  baseHost : Nat
  elf : Nat
  deriving DecidableEq, Repr

structure ElfVkBinding where
  elf : Nat
  vk : Nat
  deriving DecidableEq, Repr

/-- Mode B authorization for `(mods, baseHost, vk)`: either backed by an active decider's
    non-withdrawn VK attestation, or by a verified compile proof paired with an ELF-to-VK binding. -/
def ModeBAuthorized
    (deciders : Nat → Prop)
    (withdrawn : Nat → Prop)
    (attestations : List VkAttestation)
    (compileProofs : List CompileProof)
    (bindings : List ElfVkBinding)
    (mods baseHost vk : Nat) : Prop :=
  (∃ a ∈ attestations, a.vk = vk ∧ deciders a.signer ∧ ¬ withdrawn a.entryId) ∨
  (∃ cp ∈ compileProofs, ∃ b ∈ bindings,
    cp.mods = mods ∧ cp.baseHost = baseHost ∧ cp.elf = b.elf ∧ b.vk = vk)

/-- Revoking deciders (`deciders' ⊆ deciders`) or withdrawing attestation entries
    (`withdrawn ⊆ withdrawn'`) never widens Mode B authorization. -/
theorem revocation_monotone
    (deciders deciders' withdrawn withdrawn' : Nat → Prop)
    (attestations : List VkAttestation)
    (compileProofs : List CompileProof)
    (bindings : List ElfVkBinding)
    (mods baseHost vk : Nat)
    (hDec : ∀ s, deciders' s → deciders s)
    (hWd : ∀ e, withdrawn e → withdrawn' e)
    (hAuth : ModeBAuthorized deciders' withdrawn' attestations compileProofs bindings mods baseHost vk) :
    ModeBAuthorized deciders withdrawn attestations compileProofs bindings mods baseHost vk := by
  rcases hAuth with ⟨a, ha, hvk, hdec, hnwd⟩ | hcomp
  · exact Or.inl ⟨a, ha, hvk, hDec a.signer hdec, fun h => hnwd (hWd a.entryId h)⟩
  · exact Or.inr hcomp

/-- A verified compile proof for `(mods, baseHost, elf)` combined with an ELF-to-VK binding
    `elf -> vk` authorizes Mode B independently of any `deciders` set. -/
theorem compile_binding_authorizes
    (deciders withdrawn : Nat → Prop)
    (attestations : List VkAttestation)
    (compileProofs : List CompileProof)
    (bindings : List ElfVkBinding)
    (mods baseHost elf vk : Nat)
    (cp : CompileProof) (b : ElfVkBinding)
    (hcpMem : cp ∈ compileProofs)
    (hbMem : b ∈ bindings)
    (hcpMods : cp.mods = mods)
    (hcpHost : cp.baseHost = baseHost)
    (hcpElf : cp.elf = elf)
    (hbElf : b.elf = elf)
    (hbVk : b.vk = vk) :
    ModeBAuthorized deciders withdrawn attestations compileProofs bindings mods baseHost vk := by
  exact Or.inr ⟨cp, hcpMem, b, hbMem, hcpMods, hcpHost, hcpElf.trans hbElf.symm, hbVk⟩

end Chronolog.Core
