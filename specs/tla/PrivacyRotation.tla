---- MODULE PrivacyRotation ----
\* Bounded model of per-domain privacy changes (docs/SOVEREIGN_DOMAINS.md §6, §7). A domain's
\* privacy is a list of segments: the genesis value, then each rotation an authority fact at time r
\* sets for facts authored after r. Rotations are authority facts, so a new one lands only above the
\* authority domain's final cut, and a segment at or below that cut never changes again.
\*
\* An author may write under any privacy (a stale view, or a bug). The host stores a fact only when
\* its privacy is its segment's as the host knows it, and sees its content only when that is
\* public. A member receives a sealed fact only while it reads that fact's epoch; removing member b
\* starts a new epoch. A reader folds (accepts) a fact only once the authority is final through its
\* time and its privacy is its segment's; a refused write is re-authored under the privacy of its
\* new time, so nothing is lost. A past sealed fact is exposed only by an explicit disclosure.
EXTENDS Naturals

CONSTANTS N, T

Ids == 1..N
Times == 1..T
Levels == {"pub", "g"}
Parties == {"host", "a", "b"}

VARIABLES
  rots,     \* Rotations: <<r, level>> pairs (distinct r)
  authCut,  \* The authority domain's final cut
  ft,       \* Each fact's author time (0: not authored)
  flv,      \* Each fact's privacy as authored
  fep,      \* Each fact's epoch as authored
  stored,   \* Facts the host stores
  hostSaw,  \* <<id, segment level the host knew when it stored it>> for facts whose content it saw
  seen,     \* Facts whose content each party read
  accepted, \* Facts readers folded
  refused,  \* Facts readers refused for a privacy that is not their segment's
  epoch,    \* The group's current epoch
  removedAt,\* The epoch that excludes b (0: b is a member)
  disclosed \* Facts disclosed explicitly (an export under the domain's disclosure rule)

vars == <<rots, authCut, ft, flv, fep, stored, hostSaw, seen, accepted, refused, epoch, removedAt, disclosed>>

SegAt(t) ==
  IF \E x \in rots : x[1] < t
  THEN (CHOOSE x \in rots : x[1] < t /\ \A y \in rots : y[1] < t => y[1] <= x[1])[2]
  ELSE "pub"

Readers(lv, ep) ==
  IF lv = "pub" THEN Parties
  ELSE {"a"} \cup (IF removedAt = 0 \/ ep < removedAt THEN {"b"} ELSE {})

Init ==
  /\ rots = {}
  /\ authCut = 0
  /\ ft = [i \in Ids |-> 0]
  /\ flv = [i \in Ids |-> "pub"]
  /\ fep = [i \in Ids |-> 0]
  /\ stored = {}
  /\ hostSaw = {}
  /\ seen = [p \in Parties |-> {}]
  /\ accepted = {}
  /\ refused = {}
  /\ epoch = 0
  /\ removedAt = 0
  /\ disclosed = {}

\* An administrator changes the domain's privacy at time r, above the authority's final cut
Rotate(r, lv) ==
  /\ r > authCut
  /\ \A x \in rots : x[1] # r
  /\ rots' = rots \cup {<<r, lv>>}
  /\ UNCHANGED <<authCut, ft, flv, fep, stored, hostSaw, seen, accepted, refused, epoch, removedAt, disclosed>>

AdvanceAuthority ==
  /\ authCut < T
  /\ authCut' = authCut + 1
  /\ UNCHANGED <<rots, ft, flv, fep, stored, hostSaw, seen, accepted, refused, epoch, removedAt, disclosed>>

\* Member a writes at time t under any privacy (it may not hold the latest rotation)
Author(i, t, lv) ==
  /\ ft[i] = 0
  /\ ft' = [ft EXCEPT ![i] = t]
  /\ flv' = [flv EXCEPT ![i] = lv]
  /\ fep' = [fep EXCEPT ![i] = epoch]
  /\ seen' = [seen EXCEPT !["a"] = seen["a"] \cup {i}]
  /\ UNCHANGED <<rots, authCut, stored, hostSaw, accepted, refused, epoch, removedAt, disclosed>>

\* The host takes a fact only under its segment's privacy, and reads only a public one
Store(i) ==
  /\ ft[i] > 0
  /\ i \notin stored
  /\ flv[i] = SegAt(ft[i])
  /\ stored' = stored \cup {i}
  /\ hostSaw' = IF flv[i] = "pub" THEN hostSaw \cup {<<i, SegAt(ft[i])>>} ELSE hostSaw
  /\ seen' = IF flv[i] = "pub" THEN [seen EXCEPT !["host"] = seen["host"] \cup {i}] ELSE seen
  /\ UNCHANGED <<rots, authCut, ft, flv, fep, accepted, refused, epoch, removedAt, disclosed>>

\* The host or a peer passes a stored fact to a member that reads it
Deliver(i, p) ==
  /\ i \in stored
  /\ p # "host"
  /\ p \in Readers(flv[i], fep[i])
  /\ seen' = [seen EXCEPT ![p] = seen[p] \cup {i}]
  /\ UNCHANGED <<rots, authCut, ft, flv, fep, stored, hostSaw, accepted, refused, epoch, removedAt, disclosed>>

\* Readers decide a fact once the authority is final through its time
Decide(i) ==
  /\ ft[i] > 0
  /\ ft[i] <= authCut
  /\ i \notin accepted \cup refused
  /\ IF flv[i] = SegAt(ft[i])
     THEN accepted' = accepted \cup {i} /\ refused' = refused
     ELSE refused' = refused \cup {i} /\ accepted' = accepted
  /\ UNCHANGED <<rots, authCut, ft, flv, fep, stored, hostSaw, seen, epoch, removedAt, disclosed>>

\* The outbox writes a refused fact again, as fact j, under the privacy of its new time
Requeue(i, j, t) ==
  /\ i \in refused
  /\ ft[j] = 0
  /\ t > authCut
  /\ ft' = [ft EXCEPT ![j] = t]
  /\ flv' = [flv EXCEPT ![j] = SegAt(t)]
  /\ fep' = [fep EXCEPT ![j] = epoch]
  /\ seen' = [seen EXCEPT !["a"] = seen["a"] \cup {j}]
  /\ UNCHANGED <<rots, authCut, stored, hostSaw, accepted, refused, epoch, removedAt, disclosed>>

\* Removing b starts a new epoch it does not read
RemoveB ==
  /\ removedAt = 0
  /\ epoch' = epoch + 1
  /\ removedAt' = epoch + 1
  /\ UNCHANGED <<rots, authCut, ft, flv, fep, stored, hostSaw, seen, accepted, refused, disclosed>>

\* An explicit export discloses an accepted fact
Disclose(i) ==
  /\ i \in accepted
  /\ disclosed' = disclosed \cup {i}
  /\ seen' = [seen EXCEPT !["host"] = seen["host"] \cup {i}]
  /\ UNCHANGED <<rots, authCut, ft, flv, fep, stored, hostSaw, accepted, refused, epoch, removedAt>>

Next ==
  \/ \E r \in 0..T, lv \in Levels : Rotate(r, lv)
  \/ AdvanceAuthority
  \/ \E i \in Ids, t \in Times, lv \in Levels : Author(i, t, lv)
  \/ \E i \in Ids : Store(i) \/ Decide(i) \/ Disclose(i)
  \/ \E i \in Ids, p \in Parties : Deliver(i, p)
  \/ \E i, j \in Ids, t \in Times : Requeue(i, j, t)
  \/ RemoveB

\* The host reads a fact's content only if the segment it knew was public, or by disclosure
HostOnlyPublic == \A x \in hostSaw : x[2] = "pub" \/ x[1] \in disclosed
HostSeesNoSealed == \A i \in seen["host"] : flv[i] = "pub" \/ i \in disclosed
\* Whoever reads a fact reads it under the privacy it was written with: later changes never widen it
ExposureFixed == \A p \in Parties : \A i \in seen[p] : p \in Readers(flv[i], fep[i]) \/ i \in disclosed \/ p = "a"
\* A folded fact has its segment's privacy, and a later rotation never changes that segment
AcceptedMatchesSegment == \A i \in accepted : flv[i] = SegAt(ft[i])
\* Member b reads no sealed fact of an epoch after its removal
RemovedExcluded == \A i \in seen["b"] : flv[i] = "pub" \/ removedAt = 0 \/ fep[i] < removedAt
\* Only a folded fact is disclosed: a refused write never is
NoRefusedDisclosed == \A i \in disclosed : i \notin refused
\* Accepted and refused stay apart
Decided == accepted \cap refused = {}
====
