---- MODULE SnapshotTrust ----
EXTENDS Naturals
CONSTANTS Sealers, Frontiers
VARIABLES adoptedKind, adoptedSealer, adoptedFrontier, adoptedForged,
          ownCacheSealed, checkpointSigned, rejectedMem, factsHeld
vars == <<adoptedKind, adoptedSealer, adoptedFrontier, adoptedForged,
          ownCacheSealed, checkpointSigned, rejectedMem, factsHeld>>
Init ==
  /\ adoptedKind = "none"
  /\ adoptedSealer = "none"
  /\ adoptedFrontier = 0
  /\ adoptedForged = FALSE
  /\ ownCacheSealed = FALSE
  /\ checkpointSigned = FALSE
  /\ rejectedMem = {}
  /\ factsHeld = FALSE
ReceiveBundle(s, f, forged) ==
  /\ s \in Sealers
  /\ f \in Frontiers
  /\ forged \in BOOLEAN
  /\ <<s, f>> \notin rejectedMem
  /\ adoptedKind' = "pending"
  /\ adoptedSealer' = s
  /\ adoptedFrontier' = f
  /\ adoptedForged' = forged
  /\ ownCacheSealed' = FALSE
  /\ checkpointSigned' = FALSE
  /\ factsHeld' = FALSE
  /\ UNCHANGED rejectedMem
DeliverFacts ==
  /\ factsHeld' = TRUE
  /\ UNCHANGED <<adoptedKind, adoptedSealer, adoptedFrontier, adoptedForged,
                  ownCacheSealed, checkpointSigned, rejectedMem>>
Recompute ==
  /\ factsHeld
  /\ adoptedKind = "pending"
  /\ adoptedKind' = "replayed"
  /\ adoptedSealer' = "none"
  /\ adoptedForged' = FALSE
  /\ rejectedMem' = IF adoptedForged THEN rejectedMem \cup {<<adoptedSealer, adoptedFrontier>>} ELSE rejectedMem
  /\ UNCHANGED <<adoptedFrontier, ownCacheSealed, checkpointSigned, factsHeld>>
SealOwnCache ==
  /\ adoptedKind = "replayed"
  /\ ownCacheSealed' = TRUE
  /\ UNCHANGED <<adoptedKind, adoptedSealer, adoptedFrontier, adoptedForged, checkpointSigned, rejectedMem, factsHeld>>
SignCheckpoint ==
  /\ adoptedKind = "replayed"
  /\ checkpointSigned' = TRUE
  /\ UNCHANGED <<adoptedKind, adoptedSealer, adoptedFrontier, adoptedForged, ownCacheSealed, rejectedMem, factsHeld>>
InvalidateEvidence ==
  /\ adoptedKind' = "none"
  /\ adoptedSealer' = "none"
  /\ adoptedFrontier' = 0
  /\ adoptedForged' = FALSE
  /\ ownCacheSealed' = FALSE
  /\ checkpointSigned' = FALSE
  /\ factsHeld' = FALSE
  /\ UNCHANGED rejectedMem
ReceiveSignature == UNCHANGED vars
ReceiveMemo == UNCHANGED vars
Reload == UNCHANGED vars
Next ==
  \/ \E s \in Sealers, f \in Frontiers, forged \in BOOLEAN : ReceiveBundle(s, f, forged)
  \/ DeliverFacts
  \/ Recompute
  \/ SealOwnCache
  \/ SignCheckpoint
  \/ InvalidateEvidence
  \/ ReceiveSignature
  \/ ReceiveMemo
  \/ Reload
TypeOK ==
  /\ adoptedKind \in {"none", "pending", "replayed"}
  /\ adoptedSealer \in Sealers \cup {"none"}
  /\ adoptedFrontier \in Frontiers \cup {0}
  /\ adoptedForged \in BOOLEAN
  /\ ownCacheSealed \in BOOLEAN
  /\ checkpointSigned \in BOOLEAN
  /\ rejectedMem \subseteq (Sealers \X Frontiers)
  /\ factsHeld \in BOOLEAN
InvPendingNeverSealed == ownCacheSealed => adoptedKind = "replayed"
InvCheckpointRequiresReplay == checkpointSigned => adoptedKind = "replayed"
InvReplayRequiresOriginals == adoptedKind = "replayed" => factsHeld
InvReplayedNeverForged == adoptedKind = "replayed" => ~adoptedForged
====
