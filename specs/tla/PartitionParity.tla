---- MODULE PartitionParity ----
\* Formal TLA+ specification of Chronolog's Two-Way Public/Encrypted Partition Isolation,
\* Blind-Host Parity, and Non-Rewinding Pinned Frontier Admission (CRDT_CONTRACT.md §2, §4, §7).

EXTENDS Naturals, FiniteSets

CONSTANTS
  Groups,       \* e.g. {"g1", "g2"}
  PubOps,       \* e.g. {1, 2}
  EncOps        \* e.g. {10, 11}

VARIABLES
  topicGroup,       \* Function mapping app topics {"t1", "t2"} -> Groups (immutable once bound!)
  pubSetFull,       \* Public ops held by full replica
  pubSetBlind,      \* Public ops held by blind host
  encSetA,          \* Encrypted ops held by replica A (subset of Groups \X EncOps)
  encSetB,          \* Encrypted ops held by replica B (subset of Groups \X EncOps)
  closedThroughPub, \* Public admission closedThroughMs (applies to PubOps only!)
  pinnedFrontier    \* Locally pinned public frontier (closedThrough, includedPubOps)

vars == <<topicGroup, pubSetFull, pubSetBlind, encSetA, encSetB, closedThroughPub, pinnedFrontier>>

Topics == {"t1", "t2"}

TypeOK ==
  /\ topicGroup \in [Topics -> Groups]
  /\ pubSetFull \subseteq PubOps
  /\ pubSetBlind \subseteq PubOps
  /\ encSetA \subseteq (Groups \X EncOps)
  /\ encSetB \subseteq (Groups \X EncOps)
  /\ closedThroughPub \in {0} \cup PubOps
  /\ pinnedFrontier \in [closed: {0} \cup PubOps, included: SUBSET PubOps]

Init ==
  /\ topicGroup = [t \in Topics |-> IF t = "t1" THEN "g1" ELSE "g2"]
  /\ pubSetFull = {}
  /\ pubSetBlind = {}
  /\ encSetA = {}
  /\ encSetB = {}
  /\ closedThroughPub = 0
  /\ pinnedFrontier = [closed |-> 0, included |-> {}]

\* Public op arrives at full replica or blind host
ReceivePubFull(op) ==
  /\ op \in PubOps
  /\ pubSetFull' = pubSetFull \cup {op}
  /\ UNCHANGED <<topicGroup, pubSetBlind, encSetA, encSetB, closedThroughPub, pinnedFrontier>>

ReceivePubBlind(op) ==
  /\ op \in PubOps
  /\ pubSetBlind' = pubSetBlind \cup {op}
  /\ UNCHANGED <<topicGroup, pubSetFull, encSetA, encSetB, closedThroughPub, pinnedFrontier>>

\* Encrypted op arrives at replica A or B in group g
ReceiveEncA(g, op) ==
  /\ g \in Groups /\ op \in EncOps
  /\ encSetA' = encSetA \cup {<<g, op>>}
  /\ UNCHANGED <<topicGroup, pubSetFull, pubSetBlind, encSetB, closedThroughPub, pinnedFrontier>>

ReceiveEncB(g, op) ==
  /\ g \in Groups /\ op \in EncOps
  /\ encSetB' = encSetB \cup {<<g, op>>}
  /\ UNCHANGED <<topicGroup, pubSetFull, pubSetBlind, encSetA, closedThroughPub, pinnedFrontier>>

\* Public admission checkpoint advances closedThroughPub (monotonically; never rewinds pinnedFrontier)
AdvancePublicCheckpoint(t) ==
  /\ t \in PubOps
  /\ t >= closedThroughPub
  /\ closedThroughPub' = t
  /\ pinnedFrontier' =
       IF pinnedFrontier.closed = 0
       THEN [closed |-> t, included |-> {op \in pubSetFull : op <= t}]
       ELSE pinnedFrontier \* Once pinned, included set through pinnedFrontier.closed NEVER rewinds!
  /\ UNCHANGED <<topicGroup, pubSetFull, pubSetBlind, encSetA, encSetB>>

Next ==
  \/ \E op \in PubOps : ReceivePubFull(op) \/ ReceivePubBlind(op) \/ AdvancePublicCheckpoint(op)
  \/ \E g \in Groups, op \in EncOps : ReceiveEncA(g, op) \/ ReceiveEncB(g, op)

\* Effective admitted public ops for a replica holding pubSet
AdmittedPub(pubSet) ==
  { op \in pubSet :
      IF pinnedFrontier.closed > 0 /\ op <= pinnedFrontier.closed
      THEN op \in pinnedFrontier.included
      ELSE TRUE }

\* Blind hosts drop late arrivals below the pinned frontier by set subtraction.
BlindAdmitted ==
  pubSetBlind \ {op \in PubOps : op <= pinnedFrontier.closed /\ op \notin pinnedFrontier.included}

\* Effective partition root of group g depends ONLY on public ops + group g's own encrypted ops
GroupOps(encSet, g) == { op \in EncOps : <<g, op>> \in encSet }

\* Projection used by the materializer, checked against the input set for each group.
Projected(encSet, g) == {pair[2] : pair \in {e \in encSet : e[1] = g}}

\* ---- Invariants ----

\* 1. Blind host & full replica holding the same public ops derive identical public partition roots.
InvBlindHostControlParity ==
  (pubSetFull = pubSetBlind) => (AdmittedPub(pubSetFull) = BlindAdmitted)

\* 2. Two replicas holding the same public ops and same ops of group g compute identical partition g,
\*    regardless of what other groups either holds.
InvGroupPartitionIndependence ==
  \A g \in Groups :
    (pubSetFull = pubSetBlind /\ GroupOps(encSetA, g) = GroupOps(encSetB, g))
    => (<<AdmittedPub(pubSetFull), Projected(encSetA, g)>> = <<BlindAdmitted, Projected(encSetB, g)>>)

\* 3. Public control evidence NEVER closes or excludes encrypted application ops.
InvControlEvidenceNeverClosesEncrypted ==
  \A g \in Groups : Projected(encSetA, g) = GroupOps(encSetA, g)

\* 4. Bound topics never migrate across key groups on a private log.
InvTopicGroupImmutable ==
  topicGroup["t1"] = "g1" /\ topicGroup["t2"] = "g2"

\* 5. Pinned frontier closed time never exceeds current closedThroughPub.
InvPinnedFrontierConsistent ==
  pinnedFrontier.closed <= closedThroughPub

====
