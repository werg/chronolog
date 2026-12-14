---- MODULE KeyGroupsAndRewrap ----
\* Formal TLA+ specification of Chronolog's Key-Group Lifecycle, Backward Key Chain
\* (chronolog-key-chain/v1), history: 'from-join', rotateOnRemove, and Offline Envelope Rewrap
\* (docs/CRDT_CONTRACT.md §5).
\*
\* historyPolicy "direct" is the page log's: there is no key chain. Every epoch's key is sealed to
\* each member the group admits (a newcomer gets a lockbox for every epoch held so far), and a
\* removal rotates to a fresh epoch sealed only to the survivors (removeMemberAndRotateGroup).

EXTENDS Naturals, FiniteSets

CONSTANTS
  Members,      \* e.g. {"a", "b", "c"}
  MaxEpoch      \* e.g. 3

VARIABLES
  historyPolicy,    \* "visible" | "from-join" | "direct"
  activeMembers,    \* Current readers in group
  removedAtEpoch,   \* Function Members -> 0..MaxEpoch (0 = never removed)
  joinedAtEpoch,    \* Function Members -> 0..MaxEpoch (0 = not yet joined)
  currentEpoch,     \* Latest committed on-log epoch (0..MaxEpoch)
  epochHolders,     \* [0..MaxEpoch -> SUBSET Members] direct lockbox holders
  prevLink,         \* [0..MaxEpoch -> BOOLEAN] TRUE iff epoch e carries prev link to e-1
  offlineOpEpoch,   \* Epoch an offline op was originally encrypted under (0 = none)
  offlineApplied    \* Count of times the offline op's effect was applied (must be <= 1!)

vars == <<historyPolicy, activeMembers, removedAtEpoch, joinedAtEpoch, currentEpoch, epochHolders, prevLink, offlineOpEpoch, offlineApplied>>

Epochs == 0..MaxEpoch

\* Recursive backward reachability: member m can derive epoch e if they hold e
\* or can reach e by walking prevLink backward from a higher epoch they hold.
CanReach(m, e) ==
  \E k \in Epochs :
    /\ k >= e
    /\ k <= currentEpoch
    /\ m \in epochHolders[k]
    /\ \A j \in (e + 1)..k : prevLink[j] = TRUE

TypeOK ==
  /\ historyPolicy \in {"visible", "from-join", "direct"}
  /\ activeMembers \subseteq Members
  /\ removedAtEpoch \in [Members -> Epochs]
  /\ joinedAtEpoch \in [Members -> Epochs]
  /\ currentEpoch \in Epochs
  /\ epochHolders \in [Epochs -> SUBSET Members]
  /\ prevLink \in [Epochs -> BOOLEAN]
  /\ offlineOpEpoch \in Epochs
  /\ offlineApplied \in 0..2

Init ==
  /\ historyPolicy \in {"visible", "from-join", "direct"}
  /\ activeMembers = {"a", "b"}
  /\ removedAtEpoch = [m \in Members |-> 0]
  /\ joinedAtEpoch = [m \in Members |-> IF m \in {"a", "b"} THEN 0 ELSE 0]
  /\ currentEpoch = 0
  /\ epochHolders = [e \in Epochs |-> IF e = 0 THEN {"a", "b"} ELSE {}]
  /\ prevLink = [e \in Epochs |-> FALSE]
  /\ offlineOpEpoch = 0
  /\ offlineApplied = 0

\* Rotate to next epoch for current members (linked via prev backward chain)
RotateLinked ==
  /\ currentEpoch < MaxEpoch
  /\ LET nextE == currentEpoch + 1
     IN /\ currentEpoch' = nextE
        /\ epochHolders' = [epochHolders EXCEPT ![nextE] = activeMembers]
        /\ prevLink' = [prevLink EXCEPT ![nextE] = historyPolicy # "direct"]
  /\ UNCHANGED <<historyPolicy, activeMembers, removedAtEpoch, joinedAtEpoch, offlineOpEpoch, offlineApplied>>

\* Admit newcomer m:
\* - Under "visible": grant box for current epoch (chain opens older epochs)
\* - Under "from-join": MUST rotate into an UNLINKED fresh epoch (prevLink = FALSE!)
\* - Under "direct": seal every epoch held so far to the newcomer; no rotation, no chain
AdmitMember(m) ==
  /\ m \in Members
  /\ m \notin activeMembers
  /\ removedAtEpoch[m] = 0
  /\ IF historyPolicy = "visible"
     THEN /\ activeMembers' = activeMembers \cup {m}
          /\ joinedAtEpoch' = [joinedAtEpoch EXCEPT ![m] = currentEpoch]
          /\ epochHolders' = [epochHolders EXCEPT ![currentEpoch] = @ \cup {m}]
          /\ UNCHANGED <<currentEpoch, prevLink>>
     ELSE IF historyPolicy = "direct"
     THEN /\ activeMembers' = activeMembers \cup {m}
          /\ joinedAtEpoch' = [joinedAtEpoch EXCEPT ![m] = currentEpoch]
          /\ epochHolders' = [e \in Epochs |-> IF e <= currentEpoch THEN epochHolders[e] \cup {m} ELSE epochHolders[e]]
          /\ UNCHANGED <<currentEpoch, prevLink>>
     ELSE /\ currentEpoch < MaxEpoch
          /\ LET nextE == currentEpoch + 1
             IN /\ currentEpoch' = nextE
                /\ activeMembers' = activeMembers \cup {m}
                /\ joinedAtEpoch' = [joinedAtEpoch EXCEPT ![m] = nextE]
                /\ epochHolders' = [epochHolders EXCEPT ![nextE] = activeMembers \cup {m}]
                /\ prevLink' = [prevLink EXCEPT ![nextE] = FALSE]
  /\ UNCHANGED <<historyPolicy, removedAtEpoch, offlineOpEpoch, offlineApplied>>

\* Remove member m: MUST atomically rotate group first (rotateOnRemove)!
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
        /\ prevLink' = [prevLink EXCEPT ![nextE] = historyPolicy # "direct"]
  /\ UNCHANGED <<historyPolicy, joinedAtEpoch, offlineOpEpoch, offlineApplied>>

\* Author an offline op under currentEpoch, later rewrap under newest epoch without double-applying
AuthorOfflineOp ==
  /\ offlineApplied = 0
  /\ offlineOpEpoch' = currentEpoch
  /\ UNCHANGED <<historyPolicy, activeMembers, removedAtEpoch, joinedAtEpoch, currentEpoch, epochHolders, prevLink, offlineApplied>>

RewrapAndApplyOfflineOp ==
  /\ offlineApplied = 0
  /\ offlineOpEpoch' = currentEpoch
  /\ offlineApplied' = offlineApplied + 1
  /\ UNCHANGED <<historyPolicy, activeMembers, removedAtEpoch, joinedAtEpoch, currentEpoch, epochHolders, prevLink>>

Next ==
  \/ RotateLinked
  \/ \E m \in Members : AdmitMember(m) \/ RemoveMember(m)
  \/ AuthorOfflineOp
  \/ RewrapAndApplyOfflineOp

\* ---- Invariants ----

\* 1. Removed member NEVER reaches the removal epoch or any later epoch (chain never reaches forward!).
InvRemovedNeverReachesPostRemoval ==
  \A m \in Members :
    removedAtEpoch[m] > 0 =>
      \A e \in Epochs : (e >= removedAtEpoch[m] /\ e <= currentEpoch) => ~CanReach(m, e)

\* 2. Under history = "from-join", a member who joined at epoch j NEVER reaches any epoch < j.
InvFromJoinBlocksPreJoinHistory ==
  historyPolicy = "from-join" =>
    \A m \in Members :
      joinedAtEpoch[m] > 0 =>
        \A e \in Epochs : e < joinedAtEpoch[m] => ~CanReach(m, e)

\* 3. Offline rewrap never applies the same operation effect more than once.
InvRewrapNoDoubleApply ==
  offlineApplied <= 1

====
