---- MODULE SettlementAndFreshReads ----
\* Models monotonic post-genesis consensus activation, certified settlement frontiers,
\* epoch rollover with retired-signer exclusion, fresh-read certificate barriers,
\* and opaque private-envelope completeness.
EXTENDS Naturals

VARIABLES active, epoch, committed, installed, readPending, readBarrier, readDone, readSeen, readOpaque, opaqueReady, acceptedEpoch

vars == <<active, epoch, committed, installed, readPending, readBarrier, readDone, readSeen, readOpaque, opaqueReady, acceptedEpoch>>

Init ==
  /\ active = FALSE
  /\ epoch = 0
  /\ committed = 0
  /\ installed = 0
  /\ readPending = FALSE
  /\ readBarrier = 0
  /\ readDone = FALSE
  /\ readSeen = 0
  /\ readOpaque = TRUE
  /\ opaqueReady = TRUE
  /\ acceptedEpoch = 0

\* Write-once on-log activation in $admission: cannot run once consensus is already active.
ActivateConsensus ==
  /\ ~active
  /\ active' = TRUE
  /\ UNCHANGED <<epoch, committed, installed, readPending, readBarrier, readDone, readSeen, readOpaque, opaqueReady, acceptedEpoch>>

\* Committee commits next height under the active epoch (optionally introducing an unopened private envelope).
CommitHeight ==
  /\ active
  /\ committed < 2
  /\ committed' = committed + 1
  /\ acceptedEpoch' = epoch
  /\ opaqueReady' \in BOOLEAN
  /\ UNCHANGED <<active, epoch, installed, readPending, readBarrier, readDone, readSeen, readOpaque>>

\* Session installs the accepted settlement certificate for a committed height.
InstallCertificate ==
  /\ installed < committed
  /\ installed' = installed + 1
  /\ UNCHANGED <<active, epoch, committed, readPending, readBarrier, readDone, readSeen, readOpaque, opaqueReady, acceptedEpoch>>

\* Reader installs missing decryption key or resolves malformed private envelope as non-op.
ResolveOpaque ==
  /\ ~opaqueReady
  /\ opaqueReady' = TRUE
  /\ UNCHANGED <<active, epoch, committed, installed, readPending, readBarrier, readDone, readSeen, readOpaque, acceptedEpoch>>

\* Governed epoch rollover requires a certified predecessor height; once rolled over, prior epochs cannot commit.
RolloverEpoch ==
  /\ active
  /\ committed > 0
  /\ installed = committed
  /\ epoch < 2
  /\ epoch' = epoch + 1
  /\ UNCHANGED <<active, committed, installed, readPending, readBarrier, readDone, readSeen, readOpaque, opaqueReady, acceptedEpoch>>

\* Leader/committee issues a fresh-read barrier at the current committed height.
BeginFreshRead ==
  /\ active
  /\ ~readPending
  /\ readPending' = TRUE
  /\ readBarrier' = committed
  /\ readDone' = FALSE
  /\ UNCHANGED <<active, epoch, committed, installed, readSeen, readOpaque, opaqueReady, acceptedEpoch>>

\* Fresh read completes ONLY once the session has installed the certificate covering readBarrier
\* AND all selected private envelopes are resolved.
CompleteFreshRead ==
  /\ readPending
  /\ installed >= readBarrier
  /\ opaqueReady = TRUE
  /\ readPending' = FALSE
  /\ readDone' = TRUE
  /\ readSeen' = installed
  /\ readOpaque' = opaqueReady
  /\ UNCHANGED <<active, epoch, committed, installed, readBarrier, opaqueReady, acceptedEpoch>>

Stutter == UNCHANGED vars

Next ==
  \/ ActivateConsensus
  \/ CommitHeight
  \/ InstallCertificate
  \/ ResolveOpaque
  \/ RolloverEpoch
  \/ BeginFreshRead
  \/ CompleteFreshRead
  \/ Stutter

TypeOK ==
  /\ active \in BOOLEAN
  /\ epoch \in 0..2
  /\ committed \in 0..2
  /\ installed \in 0..2
  /\ readPending \in BOOLEAN
  /\ readBarrier \in 0..2
  /\ readDone \in BOOLEAN
  /\ readSeen \in 0..2
  /\ readOpaque \in BOOLEAN
  /\ opaqueReady \in BOOLEAN
  /\ acceptedEpoch \in 0..2

MonotonicActivation == (committed > 0 \/ epoch > 0) => active
InstalledBounded == installed <= committed
NoRetiredEpochCommit == acceptedEpoch <= epoch
FreshReadLinearizability == readDone => readSeen >= readBarrier
PrivateCompleteness == readDone => readOpaque

====
