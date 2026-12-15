---- MODULE ReleaseChannelTrack ----
\* Bounded model of sovereign release-channel tracking (docs/SOVEREIGN_UPDATES.md §5–§6;
\* packages/peer-session/src/datalog-authority.ts & release-track.ts).

EXTENDS Naturals

CONSTANTS
  MaxCut,
  MaxSeq,
  MaxAuthSeq,
  MaxTime,
  SoakDelay,
  FailedMigrationSeq

Replicas == {"r1", "r2"}

VARIABLES
  srcAuthSeq,
  srcCut,
  srcKeySeq,
  pageAuthSeq,
  pageCut,
  pendingCut,
  pendingChunks,
  activeSeq,
  soakSeq,
  soakReadyAt,
  finalTime,
  localOverride,
  sealed,
  casReady,
  foldedSeq,
  hiCut,
  hiSeq,
  hiAuthSeq,
  badSoak,
  badSealOrOverride,
  badFoldWithoutCas

vars == <<srcAuthSeq, srcCut, srcKeySeq, pageAuthSeq, pageCut,
          pendingCut, pendingChunks, activeSeq, soakSeq, soakReadyAt,
          finalTime, localOverride, sealed, casReady, foldedSeq,
          hiCut, hiSeq, hiAuthSeq, badSoak, badSealOrOverride, badFoldWithoutCas>>

TypeOK ==
  /\ srcAuthSeq \in 0..MaxAuthSeq
  /\ srcCut \in 0..MaxCut
  /\ srcKeySeq \in [1..MaxCut -> 0..MaxSeq]
  /\ pageAuthSeq \in 0..MaxAuthSeq
  /\ pageCut \in 0..MaxCut
  /\ pendingCut \in 0..MaxCut
  /\ pendingChunks \in 0..2
  /\ activeSeq \in 0..MaxSeq
  /\ soakSeq \in 0..MaxSeq
  /\ soakReadyAt \in 0..(MaxCut + SoakDelay)
  /\ finalTime \in 0..MaxTime
  /\ localOverride \in BOOLEAN
  /\ sealed \in BOOLEAN
  /\ casReady \in [Replicas -> BOOLEAN]
  /\ foldedSeq \in [Replicas -> 0..MaxSeq]
  /\ hiCut \in 0..MaxCut
  /\ hiSeq \in 0..MaxSeq
  /\ hiAuthSeq \in 0..MaxAuthSeq
  /\ badSoak \in BOOLEAN
  /\ badSealOrOverride \in BOOLEAN
  /\ badFoldWithoutCas \in BOOLEAN

Init ==
  /\ srcAuthSeq = 0
  /\ srcCut = 0
  /\ srcKeySeq = [c \in 1..MaxCut |-> 0]
  /\ pageAuthSeq = 0
  /\ pageCut = 0
  /\ pendingCut = 0
  /\ pendingChunks = 0
  /\ activeSeq = 0
  /\ soakSeq = 0
  /\ soakReadyAt = 0
  /\ finalTime = 0
  /\ localOverride = FALSE
  /\ sealed = FALSE
  /\ casReady = [r \in Replicas |-> TRUE]
  /\ foldedSeq = [r \in Replicas |-> 0]
  /\ hiCut = 0
  /\ hiSeq = 0
  /\ hiAuthSeq = 0
  /\ badSoak = FALSE
  /\ badSealOrOverride = FALSE
  /\ badFoldWithoutCas = FALSE

CutForward(c) == c >= pageCut
SoakMatured == finalTime >= soakReadyAt
TrackMutable == ~sealed /\ ~localOverride
CasAvailable(r) == casReady[r]

RotateSourceQuorum ==
  /\ srcAuthSeq < MaxAuthSeq
  /\ srcAuthSeq' = srcAuthSeq + 1
  /\ UNCHANGED <<srcCut, srcKeySeq, pageAuthSeq, pageCut,
                 pendingCut, pendingChunks, activeSeq, soakSeq, soakReadyAt,
                 finalTime, localOverride, sealed, casReady, foldedSeq,
                 hiCut, hiSeq, hiAuthSeq, badSoak, badSealOrOverride, badFoldWithoutCas>>

PublishSourceCut(s) ==
  /\ srcCut < MaxCut
  /\ LET prevS == IF srcCut = 0 THEN 0 ELSE srcKeySeq[srcCut] IN
     /\ s \in prevS..MaxSeq
     /\ srcCut' = srcCut + 1
     /\ srcKeySeq' = [srcKeySeq EXCEPT ![srcCut + 1] = s]
  /\ UNCHANGED <<srcAuthSeq, pageAuthSeq, pageCut,
                 pendingCut, pendingChunks, activeSeq, soakSeq, soakReadyAt,
                 finalTime, localOverride, sealed, casReady, foldedSeq,
                 hiCut, hiSeq, hiAuthSeq, badSoak, badSealOrOverride, badFoldWithoutCas>>

StagePartialChunk(c) ==
  /\ c \in 1..srcCut
  /\ CutForward(c)
  /\ pendingCut' = c
  /\ pendingChunks' = 1
  /\ UNCHANGED <<srcAuthSeq, srcCut, srcKeySeq, pageAuthSeq, pageCut,
                 activeSeq, soakSeq, soakReadyAt, finalTime, localOverride, sealed,
                 casReady, foldedSeq, hiCut, hiSeq, hiAuthSeq,
                 badSoak, badSealOrOverride, badFoldWithoutCas>>

CompleteImportCut(c, critical) ==
  /\ c \in 1..srcCut
  /\ CutForward(c)
  /\ (pendingCut = c /\ pendingChunks = 1) \/ (pendingChunks = 0)
  /\ LET s == srcKeySeq[c]
         canAdvance == TrackMutable /\ s > activeSeq
         immediate == SoakDelay = 0 \/ critical \/ finalTime >= c + SoakDelay
     IN
     /\ pageAuthSeq' = srcAuthSeq
     /\ pageCut' = c
     /\ pendingCut' = 0
     /\ pendingChunks' = 0
     /\ hiCut' = IF c > hiCut THEN c ELSE hiCut
     /\ hiAuthSeq' = IF srcAuthSeq > hiAuthSeq THEN srcAuthSeq ELSE hiAuthSeq
     /\ IF canAdvance /\ immediate THEN
          /\ activeSeq' = s
          /\ soakSeq' = 0
          /\ soakReadyAt' = 0
          /\ hiSeq' = IF s > hiSeq THEN s ELSE hiSeq
          /\ casReady' = [r \in Replicas |-> FALSE]
          /\ badSealOrOverride' = (badSealOrOverride \/ sealed \/ localOverride)
        ELSE IF canAdvance /\ ~immediate THEN
          /\ activeSeq' = activeSeq
          /\ soakSeq' = s
          /\ soakReadyAt' = c + SoakDelay
          /\ hiSeq' = hiSeq
          /\ casReady' = casReady
          /\ badSealOrOverride' = badSealOrOverride
        ELSE
          /\ UNCHANGED <<activeSeq, soakSeq, soakReadyAt, hiSeq, casReady, badSealOrOverride>>
  /\ UNCHANGED <<srcAuthSeq, srcCut, srcKeySeq, finalTime, localOverride, sealed,
                 foldedSeq, badSoak, badFoldWithoutCas>>

AdvanceFinalTime ==
  /\ finalTime < MaxTime
  /\ finalTime' = finalTime + 1
  /\ UNCHANGED <<srcAuthSeq, srcCut, srcKeySeq, pageAuthSeq, pageCut,
                 pendingCut, pendingChunks, activeSeq, soakSeq, soakReadyAt,
                 localOverride, sealed, casReady, foldedSeq,
                 hiCut, hiSeq, hiAuthSeq, badSoak, badSealOrOverride, badFoldWithoutCas>>

TrackActivate ==
  /\ TrackMutable
  /\ soakSeq > activeSeq
  /\ SoakMatured
  /\ activeSeq' = soakSeq
  /\ soakSeq' = 0
  /\ soakReadyAt' = 0
  /\ hiSeq' = IF soakSeq > hiSeq THEN soakSeq ELSE hiSeq
  /\ casReady' = [r \in Replicas |-> FALSE]
  /\ badSoak' = (badSoak \/ finalTime < soakReadyAt)
  /\ badSealOrOverride' = (badSealOrOverride \/ sealed \/ localOverride)
  /\ UNCHANGED <<srcAuthSeq, srcCut, srcKeySeq, pageAuthSeq, pageCut,
                 pendingCut, pendingChunks, finalTime, localOverride, sealed,
                 foldedSeq, hiCut, hiAuthSeq, badFoldWithoutCas>>

LocalRebind ==
  /\ ~localOverride
  /\ localOverride' = TRUE
  /\ UNCHANGED <<srcAuthSeq, srcCut, srcKeySeq, pageAuthSeq, pageCut,
                 pendingCut, pendingChunks, activeSeq, soakSeq, soakReadyAt,
                 finalTime, sealed, casReady, foldedSeq,
                 hiCut, hiSeq, hiAuthSeq, badSoak, badSealOrOverride, badFoldWithoutCas>>

SealTrack ==
  /\ ~sealed
  /\ sealed' = TRUE
  /\ UNCHANGED <<srcAuthSeq, srcCut, srcKeySeq, pageAuthSeq, pageCut,
                 pendingCut, pendingChunks, activeSeq, soakSeq, soakReadyAt,
                 finalTime, localOverride, casReady, foldedSeq,
                 hiCut, hiSeq, hiAuthSeq, badSoak, badSealOrOverride, badFoldWithoutCas>>

FetchCas(r) ==
  /\ ~casReady[r]
  /\ casReady' = [casReady EXCEPT ![r] = TRUE]
  /\ UNCHANGED <<srcAuthSeq, srcCut, srcKeySeq, pageAuthSeq, pageCut,
                 pendingCut, pendingChunks, activeSeq, soakSeq, soakReadyAt,
                 finalTime, localOverride, sealed, foldedSeq,
                 hiCut, hiSeq, hiAuthSeq, badSoak, badSealOrOverride, badFoldWithoutCas>>

MigrationPassed == activeSeq # FailedMigrationSeq

FoldPostCutFact(r) ==
  /\ MigrationPassed
  /\ CasAvailable(r)
  /\ foldedSeq' = [foldedSeq EXCEPT ![r] = activeSeq]
  /\ badFoldWithoutCas' = (badFoldWithoutCas \/ ~casReady[r])
  /\ UNCHANGED <<srcAuthSeq, srcCut, srcKeySeq, pageAuthSeq, pageCut,
                 pendingCut, pendingChunks, activeSeq, soakSeq, soakReadyAt,
                 finalTime, localOverride, sealed, casReady,
                 hiCut, hiSeq, hiAuthSeq, badSoak, badSealOrOverride>>

Next ==
  \/ RotateSourceQuorum
  \/ \E s \in 0..MaxSeq: PublishSourceCut(s)
  \/ \E c \in 1..MaxCut: StagePartialChunk(c)
  \/ \E c \in 1..MaxCut, crit \in BOOLEAN: CompleteImportCut(c, crit)
  \/ AdvanceFinalTime
  \/ TrackActivate
  \/ LocalRebind
  \/ SealTrack
  \/ \E r \in Replicas: FetchCas(r)
  \/ \E r \in Replicas: FoldPostCutFact(r)

CutMonotone == pageCut = hiCut
SeqMonotone == activeSeq = hiSeq
QuorumSeqMonotone == pageAuthSeq = hiAuthSeq
NoFailedMigration == \A r \in Replicas: foldedSeq[r] # FailedMigrationSeq
NoPrematureSoak == ~badSoak
SealAndOverrideHold == ~badSealOrOverride
NoFoldWithoutCas == ~badFoldWithoutCas

====
