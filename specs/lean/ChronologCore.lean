/-
  Chronolog Core Unbounded Theorems (Lean 4 — verified with zero `sorry`)

  Machine-checked unbounded invariants holding for ALL log sizes, epochs, keys, and partitions:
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
  5. Unbounded Snapshot Trust Safety (`SnapshotTrust.tla` lifted to arbitrary traces):
     for every reachable state, paranoid mode never retains `adminTrusted`, and neither
     `ownCacheSealed` nor `checkpointSigned` can ever hold on provisional or forged state.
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

/-! ## 5. Unbounded Snapshot Trust Safety (`SnapshotTrust.tla`) -/

inductive TrustPolicy where
  | verify
  | administrators
  | none
  deriving DecidableEq, Repr

inductive AdmissionMode where
  | normal
  | paranoid
  deriving DecidableEq, Repr

inductive AdoptedKind where
  | none
  | provisional
  | adminTrusted
  | replayed
  deriving DecidableEq, Repr

structure SnapshotState where
  trustPolicy : TrustPolicy
  admissionMode : AdmissionMode
  adoptedKind : AdoptedKind
  adoptedForged : Bool
  ownCacheSealed : Bool
  checkpointSigned : Bool
  deriving DecidableEq, Repr

def SnapshotInit : SnapshotState :=
  { trustPolicy := TrustPolicy.verify
    admissionMode := AdmissionMode.normal
    adoptedKind := AdoptedKind.none
    adoptedForged := false
    ownCacheSealed := false
    checkpointSigned := false }

def SnapshotSafe (s : SnapshotState) : Prop :=
  (s.admissionMode = AdmissionMode.paranoid -> s.adoptedKind ≠ AdoptedKind.adminTrusted) /\
  (s.ownCacheSealed = true -> s.adoptedKind = AdoptedKind.replayed /\ s.adoptedForged = false) /\
  (s.checkpointSigned = true -> s.adoptedKind = AdoptedKind.replayed /\ s.adoptedForged = false) /\
  (s.adoptedKind = AdoptedKind.replayed -> s.adoptedForged = false)

inductive SnapshotStep : SnapshotState -> SnapshotState -> Prop where
  | setParanoid (s : SnapshotState) :
      SnapshotStep s {
        s with
        admissionMode := AdmissionMode.paranoid
        adoptedKind := if s.adoptedKind == AdoptedKind.adminTrusted then AdoptedKind.provisional else s.adoptedKind
      }
  | setNormal (s : SnapshotState) :
      SnapshotStep s { s with admissionMode := AdmissionMode.normal }
  | adoptProvisional (s : SnapshotState) (forged : Bool)
      (hNone : s.adoptedKind = AdoptedKind.none) :
      SnapshotStep s {
        s with
        adoptedKind := AdoptedKind.provisional
        adoptedForged := forged
        ownCacheSealed := false
        checkpointSigned := false
      }
  | adoptAdminTrusted (s : SnapshotState) (forged : Bool)
      (hNone : s.adoptedKind = AdoptedKind.none)
      (hNorm : s.admissionMode = AdmissionMode.normal)
      (hPol : s.trustPolicy = TrustPolicy.administrators) :
      SnapshotStep s {
        s with
        adoptedKind := AdoptedKind.adminTrusted
        adoptedForged := forged
        ownCacheSealed := false
        checkpointSigned := false
      }
  | settleHonest (s : SnapshotState) (hHonest : s.adoptedForged = false) :
      SnapshotStep s { s with adoptedKind := AdoptedKind.replayed }
  | rejectForged (s : SnapshotState) (hForged : s.adoptedForged = true) :
      SnapshotStep s {
        s with
        adoptedKind := AdoptedKind.replayed
        adoptedForged := false
        ownCacheSealed := false
        checkpointSigned := false
      }
  | sealOwnCache (s : SnapshotState) (hRep : s.adoptedKind = AdoptedKind.replayed) :
      SnapshotStep s { s with ownCacheSealed := true }
  | signCheckpoint (s : SnapshotState) (hRep : s.adoptedKind = AdoptedKind.replayed) :
      SnapshotStep s { s with checkpointSigned := true }

inductive SnapshotReachable : SnapshotState -> Prop where
  | init : SnapshotReachable SnapshotInit
  | step {s t : SnapshotState} : SnapshotReachable s -> SnapshotStep s t -> SnapshotReachable t

theorem snapshot_step_preserves_safe {s t : SnapshotState}
    (hSafe : SnapshotSafe s) (hStep : SnapshotStep s t) : SnapshotSafe t := by
  rcases hSafe with ⟨hPar, hOwn, hChk, hRep⟩
  cases hStep with
  | setParanoid =>
    refine ⟨?_, ?_, ?_, ?_⟩
    · intro _
      cases hk : s.adoptedKind <;> simp
    · intro ho
      have ⟨hr, hf⟩ := hOwn ho
      simp [hr, hf]
    · intro hc
      have ⟨hr, hf⟩ := hChk hc
      simp [hr, hf]
    · intro hr
      cases hk : s.adoptedKind <;> simp [hk] at hr
      exact hRep hk
  | setNormal =>
    exact ⟨fun h => (nomatch h), hOwn, hChk, hRep⟩
  | adoptProvisional forged hNone =>
    exact ⟨fun _ h => (nomatch h), fun h => (nomatch h), fun h => (nomatch h), fun h => (nomatch h)⟩
  | adoptAdminTrusted forged hNone hNorm hPol =>
    refine ⟨?_, fun h => (nomatch h), fun h => (nomatch h), fun h => (nomatch h)⟩
    intro h
    rw [hNorm] at h
    exact nomatch h
  | settleHonest hHonest =>
    exact ⟨fun _ h => (nomatch h), fun _ => ⟨rfl, hHonest⟩, fun _ => ⟨rfl, hHonest⟩, fun _ => hHonest⟩
  | rejectForged hForged =>
    exact ⟨fun _ h => (nomatch h), fun h => (nomatch h), fun h => (nomatch h), fun _ => rfl⟩
  | sealOwnCache hRepEq =>
    exact ⟨hPar, fun _ => ⟨hRepEq, hRep hRepEq⟩, hChk, hRep⟩
  | signCheckpoint hRepEq =>
    exact ⟨hPar, hOwn, fun _ => ⟨hRepEq, hRep hRepEq⟩, hRep⟩

theorem snapshot_safety_invariants {s : SnapshotState} (h : SnapshotReachable s) : SnapshotSafe s := by
  induction h with
  | init =>
    exact ⟨fun h => (nomatch h), fun h => (nomatch h), fun h => (nomatch h), fun h => (nomatch h)⟩
  | step _ hStep ih =>
    exact snapshot_step_preserves_safe ih hStep

end Chronolog.Core
