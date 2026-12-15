---- MODULE ProtectedMerge ----
EXTENDS Naturals
VARIABLES branch, reviewed, owner, service, main
Init == /\ branch = 1 /\ reviewed = 1 /\ main = 0
        /\ owner \in BOOLEAN /\ service \in BOOLEAN
Current == branch = reviewed
Approved == service
Push == /\ main = 0 /\ branch = 1 /\ branch' = 2
        /\ UNCHANGED <<reviewed, owner, service, main>>
Merge == /\ main = 0 /\ Current /\ Approved /\ owner
         /\ main' = branch
         /\ UNCHANGED <<branch, reviewed, owner, service>>
Next == Push \/ Merge
ReviewedOnly == main = 0 \/ main = reviewed
BothRequired == main = 0 \/ (owner /\ service)
====
