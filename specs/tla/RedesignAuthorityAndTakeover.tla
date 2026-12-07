---- MODULE RedesignAuthorityAndTakeover ----
\* Bounded formal model of Chronolog Redesign Phase 1 authority, settlement,
\* takeover, and committed-dependency invariants (REDESIGN.md §4.1, §4.2, §4.4, §4.7):
\*   1) Height-stratified authority verification: statement h+1 is checked strictly
\*      against the authority state settled at height h before h+1's delta is ingested.
\*   2) Monotonic recovery fence: revoking a standby advances `recoveryFence`; any
\*      takeover by the revoked standby anchored at `< recoveryFence` is rejected.
\*   3) Competing valid takeovers from the same pre-takeover epoch/height halt
\*      advancement (`takeoverConflict = TRUE`).
\*   4) Committee finality protection: once a committee domain certifies a prefix
\*      and releases an irreversible effect, no weaker standby takeover or
\*      prefix-superseding governed takeover may supersede that certified prefix.
\*   5) Exact committed dependency cuts: importing a newer source cut governs future
\*      settlements without mutating any already-committed historical cut.
\*   6) Supersession vs. same-epoch equivocation: takeover supersedes an unreachable
\*      old primary without falsely slashing it; only same-epoch conflict triggers slashing.
EXTENDS Naturals

CONSTANTS MaxHeight

VARIABLES
  contractKind,            \* "sequencer" | "committee"
  height,                  \* Current settled height (0..MaxHeight)
  lastVerifiedHeight,      \* Authority height used to verify the latest accepted statement
  epoch,                   \* Active clock epoch (0..2)
  standbyRevoked,          \* TRUE once standby recovery signer is revoked in authority domain
  revokedAtHeight,         \* Height at which standby was revoked (0 if never revoked)
  recoveryFence,           \* Monotonic recovery fence in authority domain (0..MaxHeight)
  takeoverAccepted,        \* TRUE once a takeover has activated a successor epoch
  takeoverSigner,          \* "none" | "standby" | "governed"
  takeoverAnchor,          \* Pre-takeover anchor height of accepted takeover
  takeoverFenceAtAccept,   \* Value of recoveryFence when takeover was accepted
  takeoverRevokedAtAccept, \* Whether standby was already revoked when takeover was accepted
  takeoverCertifiedAtAccept,\* Value of certifiedHeight when takeover was accepted
  takeoverEffectAtAccept,  \* Value of effectReleased when takeover was accepted
  takeoverConflict,        \* TRUE if two competing valid takeovers were observed; halts advancement
  conflictHeight,          \* Height frozen when takeoverConflict became TRUE
  conflictEpoch,           \* Epoch frozen when takeoverConflict became TRUE
  certifiedHeight,         \* Highest committee-certified prefix height (0..MaxHeight)
  effectReleased,          \* TRUE once an irreversible effect was released for certifiedHeight
  activeSourceCut,         \* Latest activated imported source dependency cut (1..2)
  committedCut,            \* [1..MaxHeight -> 0..2]: committed dependency cut per settled height
  cutAtCommit,             \* [1..MaxHeight -> 0..2]: immutable ground truth of cut at commit time
  primarySuperseded,       \* TRUE if an unreachable old primary was superseded by takeover
  sameEpochEquivocation,   \* TRUE if two conflicting statements were signed in the same epoch
  primarySlashed           \* TRUE if slashing/auto-revocation triggered against the primary

vars == <<
  contractKind, height, lastVerifiedHeight, epoch,
  standbyRevoked, revokedAtHeight, recoveryFence,
  takeoverAccepted, takeoverSigner, takeoverAnchor,
  takeoverFenceAtAccept, takeoverRevokedAtAccept,
  takeoverCertifiedAtAccept, takeoverEffectAtAccept,
  takeoverConflict, conflictHeight, conflictEpoch,
  certifiedHeight, effectReleased,
  activeSourceCut, committedCut, cutAtCommit,
  primarySuperseded, sameEpochEquivocation, primarySlashed
>>

Init ==
  /\ contractKind \in {"sequencer", "committee"}
  /\ height = 0
  /\ lastVerifiedHeight = 0
  /\ epoch = 0
  /\ standbyRevoked = FALSE
  /\ revokedAtHeight = 0
  /\ recoveryFence = 0
  /\ takeoverAccepted = FALSE
  /\ takeoverSigner = "none"
  /\ takeoverAnchor = 0
  /\ takeoverFenceAtAccept = 0
  /\ takeoverRevokedAtAccept = FALSE
  /\ takeoverCertifiedAtAccept = 0
  /\ takeoverEffectAtAccept = FALSE
  /\ takeoverConflict = FALSE
  /\ conflictHeight = 0
  /\ conflictEpoch = 0
  /\ certifiedHeight = 0
  /\ effectReleased = FALSE
  /\ activeSourceCut = 1
  /\ committedCut = [h \in 1..MaxHeight |-> 0]
  /\ cutAtCommit = [h \in 1..MaxHeight |-> 0]
  /\ primarySuperseded = FALSE
  /\ sameEpochEquivocation = FALSE
  /\ primarySlashed = FALSE

\* Commit next settlement statement h+1:
\* Verified strictly against authority state at height h before ingesting h+1's delta,
\* and commits exact `activeSourceCut` into height h+1's links.
CommitStatement ==
  /\ ~takeoverConflict
  /\ ~sameEpochEquivocation
  /\ height < MaxHeight
  /\ lastVerifiedHeight' = height
  /\ height' = height + 1
  /\ committedCut' = [committedCut EXCEPT ![height + 1] = activeSourceCut]
  /\ cutAtCommit' = [cutAtCommit EXCEPT ![height + 1] = activeSourceCut]
  /\ UNCHANGED <<
       contractKind, epoch,
       standbyRevoked, revokedAtHeight, recoveryFence,
       takeoverAccepted, takeoverSigner, takeoverAnchor,
       takeoverFenceAtAccept, takeoverRevokedAtAccept,
       takeoverCertifiedAtAccept, takeoverEffectAtAccept,
       takeoverConflict, conflictHeight, conflictEpoch,
       certifiedHeight, effectReleased,
       activeSourceCut,
       primarySuperseded, sameEpochEquivocation, primarySlashed
     >>

\* Authority statement h+1 revokes the standby recovery signer and monotonically
\* advances recoveryFence to h+1.
RevokeStandby ==
  /\ ~takeoverConflict
  /\ ~sameEpochEquivocation
  /\ ~standbyRevoked
  /\ height < MaxHeight
  /\ lastVerifiedHeight' = height
  /\ height' = height + 1
  /\ standbyRevoked' = TRUE
  /\ revokedAtHeight' = height + 1
  /\ recoveryFence' = height + 1
  /\ committedCut' = [committedCut EXCEPT ![height + 1] = activeSourceCut]
  /\ cutAtCommit' = [cutAtCommit EXCEPT ![height + 1] = activeSourceCut]
  /\ UNCHANGED <<
       contractKind, epoch,
       takeoverAccepted, takeoverSigner, takeoverAnchor,
       takeoverFenceAtAccept, takeoverRevokedAtAccept,
       takeoverCertifiedAtAccept, takeoverEffectAtAccept,
       takeoverConflict, conflictHeight, conflictEpoch,
       certifiedHeight, effectReleased,
       activeSourceCut,
       primarySuperseded, sameEpochEquivocation, primarySlashed
     >>

\* Committee certifies prefix up to current settled height and releases an irreversible effect.
CommitteeCertifyAndRelease ==
  /\ contractKind = "committee"
  /\ ~takeoverConflict
  /\ ~sameEpochEquivocation
  /\ height > 0
  /\ height > certifiedHeight
  /\ certifiedHeight' = height
  /\ effectReleased' = TRUE
  /\ UNCHANGED <<
       contractKind, height, lastVerifiedHeight, epoch,
       standbyRevoked, revokedAtHeight, recoveryFence,
       takeoverAccepted, takeoverSigner, takeoverAnchor,
       takeoverFenceAtAccept, takeoverRevokedAtAccept,
       takeoverCertifiedAtAccept, takeoverEffectAtAccept,
       takeoverConflict, conflictHeight, conflictEpoch,
       activeSourceCut, committedCut, cutAtCommit,
       primarySuperseded, sameEpochEquivocation, primarySlashed
     >>

\* Import and activate a newer source dependency cut (1 -> 2):
\* Governs future settlements without mutating any already-committed historical cut.
ActivateSourceCut ==
  /\ ~takeoverConflict
  /\ activeSourceCut = 1
  /\ activeSourceCut' = 2
  /\ committedCut' = committedCut
  /\ UNCHANGED <<
       contractKind, height, lastVerifiedHeight, epoch,
       standbyRevoked, revokedAtHeight, recoveryFence,
       takeoverAccepted, takeoverSigner, takeoverAnchor,
       takeoverFenceAtAccept, takeoverRevokedAtAccept,
       takeoverCertifiedAtAccept, takeoverEffectAtAccept,
       takeoverConflict, conflictHeight, conflictEpoch,
       certifiedHeight, effectReleased,
       cutAtCommit,
       primarySuperseded, sameEpochEquivocation, primarySlashed
     >>

\* Timed single-signer standby takeover anchored at `anchor <= height`:
\*  - Standby must have been authorized in the authority state at `anchor`
\*    (~standbyRevoked \/ anchor < revokedAtHeight).
\*  - Monotonic recovery fence rejects any anchor < recoveryFence (no self-resurrection).
\*  - Committee finality protection prohibits weaker standby takeover once an
\*    irreversible effect has been released by a committee domain.
TimedStandbyTakeover(anchor) ==
  /\ anchor \in 0..height
  /\ ~takeoverConflict
  /\ epoch < 2
  /\ (~standbyRevoked \/ anchor < revokedAtHeight)
  /\ anchor >= recoveryFence
  /\ ~(contractKind = "committee" /\ effectReleased)
  /\ epoch' = epoch + 1
  /\ height' = anchor
  /\ lastVerifiedHeight' = IF anchor > 0 THEN anchor - 1 ELSE 0
  /\ takeoverAccepted' = TRUE
  /\ takeoverSigner' = "standby"
  /\ takeoverAnchor' = anchor
  /\ takeoverFenceAtAccept' = recoveryFence
  /\ takeoverRevokedAtAccept' = standbyRevoked
  /\ takeoverCertifiedAtAccept' = certifiedHeight
  /\ takeoverEffectAtAccept' = effectReleased
  /\ committedCut' = [h \in 1..MaxHeight |-> IF h <= anchor THEN committedCut[h] ELSE 0]
  /\ cutAtCommit' = [h \in 1..MaxHeight |-> IF h <= anchor THEN cutAtCommit[h] ELSE 0]
  /\ primarySuperseded' = IF anchor < height THEN TRUE ELSE primarySuperseded
  /\ UNCHANGED <<
       contractKind, standbyRevoked, revokedAtHeight, recoveryFence,
       takeoverConflict, conflictHeight, conflictEpoch,
       certifiedHeight, effectReleased,
       activeSourceCut,
       sameEpochEquivocation, primarySlashed
     >>

\* M-of-N governed takeover anchored at `anchor <= height`:
\*  - Respects monotonic recoveryFence.
\*  - On a committee domain with released irreversible effects, may only recover
\*    strictly at or above certifiedHeight (never superseding a certified prefix).
GovernedTakeover(anchor) ==
  /\ anchor \in 0..height
  /\ ~takeoverConflict
  /\ epoch < 2
  /\ anchor >= recoveryFence
  /\ ((contractKind = "committee" /\ effectReleased) => anchor >= certifiedHeight)
  /\ epoch' = epoch + 1
  /\ height' = anchor
  /\ lastVerifiedHeight' = IF anchor > 0 THEN anchor - 1 ELSE 0
  /\ takeoverAccepted' = TRUE
  /\ takeoverSigner' = "governed"
  /\ takeoverAnchor' = anchor
  /\ takeoverFenceAtAccept' = recoveryFence
  /\ takeoverRevokedAtAccept' = FALSE
  /\ takeoverCertifiedAtAccept' = certifiedHeight
  /\ takeoverEffectAtAccept' = effectReleased
  /\ committedCut' = [h \in 1..MaxHeight |-> IF h <= anchor THEN committedCut[h] ELSE 0]
  /\ cutAtCommit' = [h \in 1..MaxHeight |-> IF h <= anchor THEN cutAtCommit[h] ELSE 0]
  /\ primarySuperseded' = IF anchor < height THEN TRUE ELSE primarySuperseded
  /\ UNCHANGED <<
       contractKind, standbyRevoked, revokedAtHeight, recoveryFence,
       takeoverConflict, conflictHeight, conflictEpoch,
       certifiedHeight, effectReleased,
       activeSourceCut,
       sameEpochEquivocation, primarySlashed
     >>

\* Second competing valid takeover anchored at the same pre-takeover height/epoch:
\* Halts advancement immediately (takeoverConflict = TRUE).
CompetingTakeover ==
  /\ takeoverAccepted
  /\ ~takeoverConflict
  /\ takeoverConflict' = TRUE
  /\ conflictHeight' = height
  /\ conflictEpoch' = epoch
  /\ UNCHANGED <<
       contractKind, height, lastVerifiedHeight, epoch,
       standbyRevoked, revokedAtHeight, recoveryFence,
       takeoverAccepted, takeoverSigner, takeoverAnchor,
       takeoverFenceAtAccept, takeoverRevokedAtAccept,
       takeoverCertifiedAtAccept, takeoverEffectAtAccept,
       certifiedHeight, effectReleased,
       activeSourceCut, committedCut, cutAtCommit,
       primarySuperseded, sameEpochEquivocation, primarySlashed
     >>

\* Partitioned old primary emits a late statement under the superseded epoch:
\* Marked superseded only; NEVER triggers false slashing.
OldPrimaryLateStatement ==
  /\ takeoverAccepted
  /\ epoch > 0
  /\ ~primarySuperseded
  /\ primarySuperseded' = TRUE
  /\ primarySlashed' = primarySlashed
  /\ UNCHANGED <<
       contractKind, height, lastVerifiedHeight, epoch,
       standbyRevoked, revokedAtHeight, recoveryFence,
       takeoverAccepted, takeoverSigner, takeoverAnchor,
       takeoverFenceAtAccept, takeoverRevokedAtAccept,
       takeoverCertifiedAtAccept, takeoverEffectAtAccept,
       takeoverConflict, conflictHeight, conflictEpoch,
       certifiedHeight, effectReleased,
       activeSourceCut, committedCut, cutAtCommit,
       sameEpochEquivocation
     >>

\* Same-epoch cryptographic equivocation: two conflicting statements signed in
\* the same epoch for the same height trigger slashing.
SameEpochEquivocation ==
  /\ ~takeoverConflict
  /\ ~sameEpochEquivocation
  /\ height > 0
  /\ sameEpochEquivocation' = TRUE
  /\ primarySlashed' = TRUE
  /\ UNCHANGED <<
       contractKind, height, lastVerifiedHeight, epoch,
       standbyRevoked, revokedAtHeight, recoveryFence,
       takeoverAccepted, takeoverSigner, takeoverAnchor,
       takeoverFenceAtAccept, takeoverRevokedAtAccept,
       takeoverCertifiedAtAccept, takeoverEffectAtAccept,
       takeoverConflict, conflictHeight, conflictEpoch,
       certifiedHeight, effectReleased,
       activeSourceCut, committedCut, cutAtCommit,
       primarySuperseded
     >>

Stutter == UNCHANGED vars

Next ==
  \/ CommitStatement
  \/ RevokeStandby
  \/ CommitteeCertifyAndRelease
  \/ ActivateSourceCut
  \/ \E a \in 0..MaxHeight : TimedStandbyTakeover(a)
  \/ \E a \in 0..MaxHeight : GovernedTakeover(a)
  \/ CompetingTakeover
  \/ OldPrimaryLateStatement
  \/ SameEpochEquivocation
  \/ Stutter

TypeOK ==
  /\ contractKind \in {"sequencer", "committee"}
  /\ height \in 0..MaxHeight
  /\ lastVerifiedHeight \in 0..MaxHeight
  /\ epoch \in 0..2
  /\ standbyRevoked \in BOOLEAN
  /\ revokedAtHeight \in 0..MaxHeight
  /\ recoveryFence \in 0..MaxHeight
  /\ takeoverAccepted \in BOOLEAN
  /\ takeoverSigner \in {"none", "standby", "governed"}
  /\ takeoverAnchor \in 0..MaxHeight
  /\ takeoverFenceAtAccept \in 0..MaxHeight
  /\ takeoverRevokedAtAccept \in BOOLEAN
  /\ takeoverCertifiedAtAccept \in 0..MaxHeight
  /\ takeoverEffectAtAccept \in BOOLEAN
  /\ takeoverConflict \in BOOLEAN
  /\ conflictHeight \in 0..MaxHeight
  /\ conflictEpoch \in 0..2
  /\ certifiedHeight \in 0..MaxHeight
  /\ effectReleased \in BOOLEAN
  /\ activeSourceCut \in 1..2
  /\ committedCut \in [1..MaxHeight -> 0..2]
  /\ cutAtCommit \in [1..MaxHeight -> 0..2]
  /\ primarySuperseded \in BOOLEAN
  /\ sameEpochEquivocation \in BOOLEAN
  /\ primarySlashed \in BOOLEAN

\* ---- Safety Invariants ----

\* 1. Statement h+1 is always verified strictly against authority state at height h.
HeightStratifiedVerification ==
  height > 0 => lastVerifiedHeight = height - 1

\* 2. Monotonic recovery fence: revoking a standby advances recoveryFence, and no
\*    takeover anchored below recoveryFence (or by a revoked standby) is ever accepted.
MonotonicRecoveryFence ==
  /\ (standbyRevoked => recoveryFence >= revokedAtHeight)
  /\ (takeoverAccepted =>
       (takeoverAnchor >= takeoverFenceAtAccept /\ ~(takeoverSigner = "standby" /\ takeoverRevokedAtAccept)))

\* 3. Competing valid takeovers halt all height and epoch advancement.
CompetingTakeoverHaltsAdvancement ==
  takeoverConflict => (height = conflictHeight /\ epoch = conflictEpoch)

\* 4. Once a committee domain certifies a prefix and releases an irreversible effect,
\*    no weaker standby takeover or prefix-superseding governed takeover succeeds.
CommitteeFinalityProtection ==
  (contractKind = "committee" /\ takeoverAccepted /\ takeoverEffectAtAccept) =>
    /\ takeoverSigner = "governed"
    /\ takeoverAnchor >= takeoverCertifiedAtAccept

\* 5. Committed dependency cuts are exact and immutable across later source activations.
CommittedDependencyCutImmutable ==
  /\ (\A h \in 1..MaxHeight : (h <= height) => (committedCut[h] # 0 /\ committedCut[h] = cutAtCommit[h]))
  /\ (\A h1 \in 1..MaxHeight : \A h2 \in 1..MaxHeight : (h1 <= h2 /\ h2 <= height) => committedCut[h1] <= committedCut[h2])

\* 6. Supersession of an unreachable old primary never triggers false slashing;
\*    slashing requires genuine same-epoch equivocation.
NoFalseSlashOnSupersession ==
  primarySlashed => sameEpochEquivocation

====
