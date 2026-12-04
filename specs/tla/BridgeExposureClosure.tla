---- MODULE BridgeExposureClosure ----
EXTENDS Naturals, FiniteSets
\* Keys are distinct authenticated commitments, represented by bounded epoch IDs.
\* A valid prev link reveals exactly its predecessor; absent links break reachability.
\* Signature verification, AEAD soundness and eventual delivery of retained facts
\* are assumptions. This model checks debt after rollback, not global freshness.
CONSTANT MaxEpoch
VARIABLES current, prev, sourceLive, deviceLive, known, notices
vars == <<current, prev, sourceLive, deviceLive, known, notices>>
Epochs == 0..MaxEpoch
Recipients == {"sourceGroup", "device"}
Reach(e) == {k \in Epochs : k <= e /\ \A j \in (k+1)..e : prev[j]}
Authorized(r) == IF r = "sourceGroup" THEN sourceLive ELSE deviceLive
Debt(r) == current \in notices[r] /\ ~Authorized(r)
Init == /\ current = MaxEpoch
        /\ prev \in [1..MaxEpoch -> BOOLEAN]
        /\ sourceLive = TRUE /\ deviceLive = TRUE
        /\ known = [r \in Recipients |-> {}]
        /\ notices = [r \in Recipients |-> {}]
Release(r) == /\ r \in Recipients /\ sourceLive /\ Authorized(r)
              /\ known' = [known EXCEPT ![r] = @ \cup Reach(current)]
              /\ notices' = [notices EXCEPT ![r] = @ \cup Reach(current)]
              /\ UNCHANGED <<current, prev, sourceLive, deviceLive>>
RevokeSource == /\ sourceLive /\ sourceLive' = FALSE
                /\ UNCHANGED <<current, prev, deviceLive, known, notices>>
RevokeDevice == /\ deviceLive /\ deviceLive' = FALSE
                /\ UNCHANGED <<current, prev, sourceLive, known, notices>>
Rollback(e) == /\ e \in Epochs /\ e < current /\ current' = e
               /\ UNCHANGED <<prev, sourceLive, deviceLive, known, notices>>
Next == (\E r \in Recipients : Release(r)) \/ RevokeSource \/ RevokeDevice \/ (\E e \in Epochs : Rollback(e))
TypeOK == /\ current \in Epochs /\ prev \in [1..MaxEpoch -> BOOLEAN]
          /\ sourceLive \in BOOLEAN /\ deviceLive \in BOOLEAN
          /\ known \in [Recipients -> SUBSET Epochs]
          /\ notices \in [Recipients -> SUBSET Epochs]
KnownKeyRequiresRotation == \A r \in Recipients : (current \in known[r] /\ ~Authorized(r)) => Debt(r)
NoInventedExposure == \A r \in Recipients : notices[r] \subseteq known[r]
====
