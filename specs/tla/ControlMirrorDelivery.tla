---- MODULE ControlMirrorDelivery ----
\* Bounded delivery model for a durable local intent and a remote revision fence.
\* Requests may survive a crash, duplicate, fail, or finish in any order.
EXTENDS Naturals, FiniteSets
VARIABLES desired, wanted, requests, replies, remote, confirmed
vars == <<desired, wanted, requests, replies, remote, confirmed>>
Versions == 1..3
Init == /\ desired = 0 /\ wanted = FALSE /\ requests = {} /\ replies = {}
        /\ remote = 0 /\ confirmed = 0
Commit == /\ desired < 3 /\ desired' = desired + 1 /\ wanted' = TRUE
          /\ UNCHANGED <<requests, replies, remote, confirmed>>
Send == /\ wanted /\ requests' = requests \cup {desired}
        /\ UNCHANGED <<desired, wanted, replies, remote, confirmed>>
Deliver(v) == /\ v \in requests /\ remote' = IF v > remote THEN v ELSE remote
              /\ replies' = replies \cup {v}
              /\ requests' = requests \ {v}
              /\ UNCHANGED <<desired, wanted, confirmed>>
Ack(v) == /\ v \in replies /\ replies' = replies \ {v}
          /\ confirmed' = IF v = desired THEN v ELSE confirmed
          /\ wanted' = IF v = desired THEN FALSE ELSE wanted
          /\ UNCHANGED <<desired, requests, remote>>
Fail(v) == /\ v \in requests /\ requests' = requests \ {v}
           /\ UNCHANGED <<desired, wanted, replies, remote, confirmed>>
Crash == /\ replies' = {} /\ UNCHANGED <<desired, wanted, requests, remote, confirmed>>
Next == Commit \/ Send \/ Crash \/ (\E v \in Versions : Deliver(v) \/ Ack(v) \/ Fail(v))
TypeOK == /\ desired \in 0..3 /\ remote \in 0..3 /\ confirmed \in 0..3
          /\ wanted \in BOOLEAN /\ requests \subseteq Versions /\ replies \subseteq Versions
IntentSurvivesCrash == desired > confirmed => wanted
NoStaleMirrorAfterAcknowledgment == remote >= confirmed
ConfirmedMeansConverged == ~wanted => remote = desired /\ confirmed = desired
====
