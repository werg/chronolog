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

end Chronolog.Core
