---- MODULE SnapshotTrust ----
\* A device's state for one domain: none, a provisional bundle ("pending"), its own replay of the
\* original facts ("replayed"), or a page-log checkpoint ("checkpoint", chronolog-checkpoint/v4).
\* A checkpoint is adopted on its claim: only from a sealer the log trusts (an owner or admin), and
\* only when the bundle hashes to the signed root; any other is refused and the device replays.
\* A device signs a checkpoint only from a replayed fold or from a fold continued on a checkpoint.
EXTENDS Naturals
CONSTANTS Sealers, Frontiers, TrustedSealers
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
  /\ adoptedKind \in {"none", "pending"}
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
AdoptCheckpoint(s, f) ==
  /\ s \in TrustedSealers
  /\ f \in Frontiers
  /\ <<s, f>> \notin rejectedMem
  /\ adoptedKind = "none"
  /\ adoptedKind' = "checkpoint"
  /\ adoptedSealer' = s
  /\ adoptedFrontier' = f
  /\ adoptedForged' = FALSE
  /\ UNCHANGED <<ownCacheSealed, checkpointSigned, rejectedMem, factsHeld>>
\* An untrusted sealer's claim, or a bundle that does not hash to the signed root: kept refused
RefuseCheckpoint(s, f) ==
  /\ s \in Sealers
  /\ f \in Frontiers
  /\ rejectedMem' = rejectedMem \cup {<<s, f>>}
  /\ UNCHANGED <<adoptedKind, adoptedSealer, adoptedFrontier, adoptedForged, ownCacheSealed, checkpointSigned, factsHeld>>
SignOnCheckpoint ==
  /\ adoptedKind = "checkpoint"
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
  \/ \E s \in Sealers, f \in Frontiers : AdoptCheckpoint(s, f) \/ RefuseCheckpoint(s, f)
  \/ SignOnCheckpoint
  \/ InvalidateEvidence
  \/ ReceiveSignature
  \/ ReceiveMemo
  \/ Reload
TypeOK ==
  /\ adoptedKind \in {"none", "pending", "replayed", "checkpoint"}
  /\ adoptedSealer \in Sealers \cup {"none"}
  /\ adoptedFrontier \in Frontiers \cup {0}
  /\ adoptedForged \in BOOLEAN
  /\ ownCacheSealed \in BOOLEAN
  /\ checkpointSigned \in BOOLEAN
  /\ rejectedMem \subseteq (Sealers \X Frontiers)
  /\ factsHeld \in BOOLEAN
InvPendingNeverSealed == ownCacheSealed => adoptedKind = "replayed"
InvCheckpointRequiresReplay == checkpointSigned => adoptedKind \in {"replayed", "checkpoint"}
InvReplayRequiresOriginals == adoptedKind = "replayed" => factsHeld
InvReplayedNeverForged == adoptedKind = "replayed" => ~adoptedForged
InvCheckpointOnlyTrusted == adoptedKind = "checkpoint" => (adoptedSealer \in TrustedSealers /\ ~adoptedForged)
====
