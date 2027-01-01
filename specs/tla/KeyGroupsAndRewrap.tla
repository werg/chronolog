---- MODULE KeyGroupsAndRewrap ----
\* A key group's epochs on a page log, and the rewrap of envelopes written offline
\* (docs/CRDT_CONTRACT.md §5).
\*
\* Every epoch's key is sealed to each member the group admits (a newcomer gets a lockbox for every
\* epoch held so far), and a removal rotates to a fresh epoch sealed only to the survivors
\* (a `group_epoch` authority fact). A member reaches an epoch only through its own lockbox.

EXTENDS Naturals, FiniteSets

CONSTANTS
  Members,      \* e.g. {"a", "b", "c"}
  MaxEpoch      \* e.g. 3

VARIABLES
  activeMembers,    \* Current readers in group
  removedAtEpoch,   \* Function Members -> 0..MaxEpoch (0 = never removed)
  joinedAtEpoch,    \* Function Members -> 0..MaxEpoch (0 = not yet joined)
  currentEpoch,     \* Latest committed on-log epoch (0..MaxEpoch)
  epochHolders,     \* [0..MaxEpoch -> SUBSET Members] direct lockbox holders
  offlineOpEpoch,   \* Epoch an offline op was originally encrypted under (0 = none)
  offlineApplied    \* Count of times the offline op's effect was applied (must be <= 1!)

vars == <<activeMembers, removedAtEpoch, joinedAtEpoch, currentEpoch, epochHolders, offlineOpEpoch, offlineApplied>>

Epochs == 0..MaxEpoch

TypeOK ==
  /\ activeMembers \subseteq Members
  /\ removedAtEpoch \in [Members -> Epochs]
  /\ joinedAtEpoch \in [Members -> Epochs]
  /\ currentEpoch \in Epochs
  /\ epochHolders \in [Epochs -> SUBSET Members]
  /\ offlineOpEpoch \in Epochs
  /\ offlineApplied \in 0..2

Init ==
  /\ activeMembers = {"a", "b"}
  /\ removedAtEpoch = [m \in Members |-> 0]
  /\ joinedAtEpoch = [m \in Members |-> 0]
  /\ currentEpoch = 0
  /\ epochHolders = [e \in Epochs |-> IF e = 0 THEN {"a", "b"} ELSE {}]
  /\ offlineOpEpoch = 0
  /\ offlineApplied = 0

\* Rotate to the next epoch for the current members
Rotate ==
  /\ currentEpoch < MaxEpoch
  /\ LET nextE == currentEpoch + 1
     IN /\ currentEpoch' = nextE
        /\ epochHolders' = [epochHolders EXCEPT ![nextE] = activeMembers]
  /\ UNCHANGED <<activeMembers, removedAtEpoch, joinedAtEpoch, offlineOpEpoch, offlineApplied>>

\* Admit newcomer m: every epoch held so far is sealed to it; no rotation
AdmitMember(m) ==
  /\ m \in Members
  /\ m \notin activeMembers
  /\ removedAtEpoch[m] = 0
  /\ activeMembers' = activeMembers \cup {m}
  /\ joinedAtEpoch' = [joinedAtEpoch EXCEPT ![m] = currentEpoch]
  /\ epochHolders' = [e \in Epochs |-> IF e <= currentEpoch THEN epochHolders[e] \cup {m} ELSE epochHolders[e]]
  /\ UNCHANGED <<removedAtEpoch, currentEpoch, offlineOpEpoch, offlineApplied>>

\* Remove member m: the group rotates in the same step
RemoveMember(m) ==
  /\ m \in activeMembers
  /\ Cardinality(activeMembers) > 1
  /\ currentEpoch < MaxEpoch
  /\ LET nextE == currentEpoch + 1
         remaining == activeMembers \ {m}
     IN /\ currentEpoch' = nextE
        /\ activeMembers' = remaining
        /\ removedAtEpoch' = [removedAtEpoch EXCEPT ![m] = nextE]
        /\ epochHolders' = [epochHolders EXCEPT ![nextE] = remaining]
  /\ UNCHANGED <<joinedAtEpoch, offlineOpEpoch, offlineApplied>>

\* Author an offline op under currentEpoch, later rewrap under newest epoch without double-applying
AuthorOfflineOp ==
  /\ offlineApplied = 0
  /\ offlineOpEpoch' = currentEpoch
  /\ UNCHANGED <<activeMembers, removedAtEpoch, joinedAtEpoch, currentEpoch, epochHolders, offlineApplied>>

RewrapAndApplyOfflineOp ==
  /\ offlineApplied = 0
  /\ offlineOpEpoch' = currentEpoch
  /\ offlineApplied' = offlineApplied + 1
  /\ UNCHANGED <<activeMembers, removedAtEpoch, joinedAtEpoch, currentEpoch, epochHolders>>

Next ==
  \/ Rotate
  \/ \E m \in Members : AdmitMember(m) \/ RemoveMember(m)
  \/ AuthorOfflineOp
  \/ RewrapAndApplyOfflineOp

\* ---- Invariants ----

\* 1. A removed member never holds the removal epoch or any later one.
InvRemovedNeverReachesPostRemoval ==
  \A m \in Members :
    removedAtEpoch[m] > 0 =>
      \A e \in Epochs : (e >= removedAtEpoch[m] /\ e <= currentEpoch) => m \notin epochHolders[e]

\* 2. Every current member holds every epoch so far (it reads the whole history).
InvMembersHoldHistory ==
  \A m \in activeMembers : \A e \in Epochs : e <= currentEpoch => m \in epochHolders[e]

\* 3. Offline rewrap never applies the same operation effect more than once.
InvRewrapNoDoubleApply ==
  offlineApplied <= 1

====
