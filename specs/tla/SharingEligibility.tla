---- MODULE SharingEligibility ----
\* Ideal signature/replay soundness. Historical support covers exact operation IDs;
\* its existence never grants current membership or effects to another operation.
EXTENDS Naturals, FiniteSets
VARIABLES initialRights, rights, retired, historical, known, effects
vars == <<initialRights, rights, retired, historical, known, effects>>
Ops == {"native", "app"}
Init == /\ rights \in {{"native"}, Ops}
        /\ initialRights = rights
        /\ retired = FALSE /\ historical = {} /\ known = {} /\ effects = {}
Certify(o) == /\ o \in rights /\ historical' = historical \cup {o}
              /\ UNCHANGED <<initialRights, rights, retired, known, effects>>
Receive(o) == /\ o \in Ops /\ (o \in rights \/ o \in historical)
              /\ historical' = historical \cup {o}
              /\ known' = known \cup {o}
              /\ effects' = (known \cup {o}) \cap rights
              /\ UNCHANGED <<initialRights, rights, retired>>
Revoke == /\ ~retired /\ retired' = TRUE /\ rights' = {} /\ effects' = {}
          /\ UNCHANGED <<initialRights, known, historical>>
Next == \/ \E o \in Ops : Certify(o)
        \/ \E o \in Ops : Receive(o)
        \/ Revoke
TypeOK == /\ initialRights \subseteq Ops /\ rights \subseteq Ops /\ historical \subseteq Ops
          /\ known \subseteq Ops /\ effects \subseteq Ops /\ retired \in BOOLEAN
ExactHistoricalEligibility == known \subseteq historical
NoUnrelatedOperationEligibility == known \subseteq initialRights
CurrentEffectsOnly == effects = (known \cap rights)
NoHistoricalResurrection == retired => (rights = {} /\ effects = {})
====
