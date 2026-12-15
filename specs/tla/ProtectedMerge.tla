---- MODULE ProtectedMerge ----
EXTENDS Naturals
VARIABLES branch, reviewed, owner, service, main, admin, offline, rotated
Init == /\ branch = 1 /\ reviewed = 1 /\ main = 0
        /\ owner \in BOOLEAN /\ service \in BOOLEAN
        /\ admin \in BOOLEAN /\ offline \in BOOLEAN /\ rotated = FALSE
Current == branch = reviewed
Approved == service
Recoverable == admin /\ offline
Push == /\ main = 0 /\ branch = 1 /\ branch' = 2
        /\ UNCHANGED <<reviewed, owner, service, main, admin, offline, rotated>>
Recover == /\ main = 0 /\ ~rotated /\ Recoverable
           /\ rotated' = TRUE
           /\ UNCHANGED <<branch, reviewed, owner, service, main, admin, offline>>
Merge == /\ main = 0 /\ Current /\ Approved /\ owner /\ ~rotated
         /\ main' = branch
         /\ UNCHANGED <<branch, reviewed, owner, service, admin, offline, rotated>>
Next == Push \/ Merge \/ Recover
ReviewedOnly == main = 0 \/ main = reviewed
BothRequired == main = 0 \/ (owner /\ service)
RecoveryAuthorized == ~rotated \/ (admin /\ offline)
OldApprovalInvalid == ~rotated \/ main = 0
====
