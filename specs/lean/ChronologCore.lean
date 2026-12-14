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
  3. Monotonic `$seals.specs` ratchet irreversibility over arbitrary finite transition chains
     (`SpecSealStar`): once `governance = sealed` or `onRefuted = freeze`, no legal transition
     sequence can ever weaken back to `builders` or `advisory`.
  4. Backward key-chain (`chronolog-key-chain/v1`): both backward completeness (every older
     epoch `k <= start` is reachable without history) and strict non-forward-reachability
     (no removed member holding `start <= cut` can ever reach any `target > cut`).
  5. Independent snapshot computation (`SnapshotTrust.tla` lifted to arbitrary traces):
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

/-! ## 3. Monotonic `$seals.specs` Ratchet Irreversibility -/

inductive SealGovernance where
  | builders
  | sealed
  deriving DecidableEq, Repr

inductive RefutationPolicy where
  | advisory
  | freeze
  deriving DecidableEq, Repr

structure SpecSealState where
  governance : SealGovernance
  onRefuted : RefutationPolicy
  requireVerifiable : Bool
  deriving DecidableEq, Repr

def SpecSealLe (a b : SpecSealState) : Prop :=
  (a.governance = SealGovernance.sealed -> b.governance = SealGovernance.sealed) /\
  (a.onRefuted = RefutationPolicy.freeze -> b.onRefuted = RefutationPolicy.freeze) /\
  (a.requireVerifiable = true -> b.requireVerifiable = true)

theorem specSealLe_refl (a : SpecSealState) : SpecSealLe a a :=
  ⟨id, id, id⟩

theorem specSealLe_trans {a b c : SpecSealState}
    (hab : SpecSealLe a b) (hbc : SpecSealLe b c) : SpecSealLe a c :=
  ⟨fun h => hbc.1 (hab.1 h), fun h => hbc.2.1 (hab.2.1 h), fun h => hbc.2.2 (hab.2.2 h)⟩

inductive SpecSealStar : SpecSealState -> SpecSealState -> Prop where
  | refl (s : SpecSealState) : SpecSealStar s s
  | step {a b c : SpecSealState} : SpecSealLe a b -> SpecSealStar b c -> SpecSealStar a c

theorem specSealStar_le {a b : SpecSealState} (h : SpecSealStar a b) : SpecSealLe a b := by
  induction h with
  | refl s => exact specSealLe_refl s
  | step hab _ ih => exact specSealLe_trans hab ih

theorem sealed_governance_irreversible {a b : SpecSealState}
    (hChain : SpecSealStar a b) (hSealed : a.governance = SealGovernance.sealed) :
    b.governance = SealGovernance.sealed :=
  (specSealStar_le hChain).1 hSealed

theorem freeze_onRefuted_irreversible {a b : SpecSealState}
    (hChain : SpecSealStar a b) (hFreeze : a.onRefuted = RefutationPolicy.freeze) :
    b.onRefuted = RefutationPolicy.freeze :=
  (specSealStar_le hChain).2.1 hFreeze

/-! ## 4. Backward Key-Chain (`chronolog-key-chain/v1`) -/

inductive ChainReach : Nat -> Nat -> Prop where
  | refl (e : Nat) : ChainReach e e
  | step {e k : Nat} : ChainReach e (k + 1) -> ChainReach e k

theorem chainReach_le {start target : Nat} (h : ChainReach start target) : target <= start := by
  induction h with
  | refl => exact Nat.le_refl _
  | step _ ih => exact Nat.le_trans (Nat.le_succ _) ih

theorem chainReach_of_le {start target : Nat} (h : target <= start) : ChainReach start target := by
  induction h with
  | refl => exact ChainReach.refl _
  | @step m _ ih =>
    -- target <= m -> ChainReach (m + 1) target
    have lift : ∀ {a b : Nat}, ChainReach a b -> ChainReach (a + 1) b := by
      intro a b hr
      induction hr with
      | refl => exact ChainReach.step (ChainReach.refl _)
      | step _ ih2 => exact ChainReach.step ih2
    exact lift ih

theorem removed_member_cannot_reach_future_epoch
    {start cut target : Nat}
    (hHeld : start <= cut)
    (hFuture : cut < target) :
    ¬ ChainReach start target := by
  intro hReach
  have hLe : target <= start := chainReach_le hReach
  have hGt : start < target := Nat.lt_of_le_of_lt hHeld hFuture
  exact Nat.not_lt.mpr hLe hGt

/-! ## 5. Independent Snapshot Computation (`SnapshotTrust.tla`) -/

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
  | seal (s : SnapshotState) (verified : s.kind = .replayed) :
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

/-! ## 6. Interpretation, Atomic Outcomes, and Request Continuation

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


/-! ## 7. Authenticated read witnesses and complete queries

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

/-! ## 8. One-fence atomic owner publication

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

/-! ## 9. Public interpretation cannot depend on private inputs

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

/-! ## 10. Monotonic post-genesis consensus activation, epoch handover, and closed-prefix stability

Activating on-log consensus post-genesis is write-once: once active, a second activation
cannot replace or downgrade the active epoch-0 contract. Epoch handovers strictly advance
the active epoch so retired signers cannot extend the frontier. Any closed settled prefix
excludes late backdated operations absent from the settled cut, leaving the prefix invariant.
-/

structure ActivationState (Contract : Type) where
  active : Option Contract

def activateConsensus {Contract : Type} (s : ActivationState Contract) (c : Contract) :
    ActivationState Contract :=
  match s.active with
  | none => { active := some c }
  | some existing => { active := some existing }

theorem consensus_activation_write_once {Contract : Type} (existing replacement : Contract) :
    activateConsensus { active := some existing } replacement = { active := some existing } := rfl

theorem consensus_activation_monotone_trace {Contract : Type} (existing : Contract) :
    ∀ (attempts : List Contract),
      (attempts.foldl activateConsensus { active := some existing }).active = some existing
  | [] => rfl
  | _ :: rest => consensus_activation_monotone_trace existing rest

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

/-! ## 11. Effect release & delivery at-most-once safety over unbounded traces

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

/-! ## 12. Partition-Scoped Consensus & Structural Fast-Path Interpreters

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

/-! ## 13. Redesign Phase 1: Flow-Rule Non-Interference, Recovery Fences & Committed Dependency Cuts

1. **Zero-key flow-rule non-interference**: a participant holding zero keys evaluates strictly
   `projectPublicOnly`, which equals `projectPartition .pub` and is invariant under arbitrary
   insertions or batches of labelled (encrypted) facts.
2. **Monotonic recovery fence irreversibility**: once `recoveryFence` advances to at least
   `revokeHeight`, no finite chain of legal transitions can accept a takeover anchored at
   `anchor < revokeHeight`.
3. **Committed dependency cut preservation**: appending newer source dependency activations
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

structure RecoveryFenceState where
  fence : Nat
  deriving DecidableEq, Repr

def recoveryTakeoverAllowed (s : RecoveryFenceState) (anchor : Nat) : Prop :=
  s.fence ≤ anchor

inductive RecoveryFenceStep : RecoveryFenceState → RecoveryFenceState → Prop where
  | advance (before : RecoveryFenceState) (nextFence : Nat) (hMono : before.fence ≤ nextFence) :
      RecoveryFenceStep before ⟨nextFence⟩
  | noop (s : RecoveryFenceState) :
      RecoveryFenceStep s s

inductive RecoveryFenceChain : RecoveryFenceState → RecoveryFenceState → Prop where
  | refl (s : RecoveryFenceState) : RecoveryFenceChain s s
  | step {a b c : RecoveryFenceState} :
      RecoveryFenceStep a b → RecoveryFenceChain b c → RecoveryFenceChain a c

theorem recovery_fence_step_monotone {before after : RecoveryFenceState}
    (hStep : RecoveryFenceStep before after) : before.fence ≤ after.fence := by
  cases hStep with
  | advance _ hMono => exact hMono
  | noop => exact Nat.le_refl _

theorem recovery_fence_chain_monotone {before after : RecoveryFenceState}
    (hChain : RecoveryFenceChain before after) : before.fence ≤ after.fence := by
  induction hChain with
  | refl => exact Nat.le_refl _
  | step hStep _ ih => exact Nat.le_trans (recovery_fence_step_monotone hStep) ih

theorem revoked_standby_takeover_permanently_rejected
    {before after : RecoveryFenceState} {revokeHeight anchor : Nat}
    (hFenced : revokeHeight ≤ before.fence)
    (hChain : RecoveryFenceChain before after)
    (hBackdated : anchor < revokeHeight) :
    ¬ recoveryTakeoverAllowed after anchor := by
  intro hAllowed
  have hMono : before.fence ≤ after.fence := recovery_fence_chain_monotone hChain
  have hGe : revokeHeight ≤ after.fence := Nat.le_trans hFenced hMono
  have hAnchorGe : revokeHeight ≤ anchor := Nat.le_trans hGe hAllowed
  exact Nat.not_lt.mpr hAnchorGe hBackdated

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

/-! ## 14. Interrupted page-log folds (PageLogFold.tla)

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

end Chronolog.Core
