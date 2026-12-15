---- MODULE ReleaseRotation ----
EXTENDS Naturals, FiniteSets
VARIABLES epoch, votes, applied
Init == /\ epoch = 0 /\ votes = {} /\ applied = FALSE
Vote == /\ ~applied /\ \E k \in {1,2,3,4}: votes' = votes \cup {k}
        /\ UNCHANGED <<epoch, applied>>
Enough == Cardinality(votes \cap {1,2,3}) >= 2
Rotate == /\ ~applied /\ Enough /\ epoch' = epoch + 1
          /\ applied' = TRUE /\ UNCHANGED votes
Next == Vote \/ Rotate
OutgoingQuorum == applied => Cardinality(votes \cap {1,2,3}) >= 2
Contiguous == epoch <= 1
====
