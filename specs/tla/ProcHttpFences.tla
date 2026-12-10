---- MODULE ProcHttpFences ----
\* Two PIDs can share a checkpoint and request ID after a fork. Model a
\* delayed delivery to either PID and reuse of the ID after another wait.
EXTENDS Naturals
VARIABLES target, incarnation, checkpoint, step, pending, accepted
Init == /\ target = 1 /\ incarnation = 1 /\ checkpoint = 1 /\ step = 1
        /\ pending = TRUE /\ accepted = FALSE
Fork == /\ pending /\ incarnation = 1
        /\ target' = 2 /\ incarnation' = 2
        /\ UNCHANGED <<checkpoint, step, pending, accepted>>
AnotherWait == /\ pending /\ step < 3
               /\ step' = step + 1 /\ checkpoint' \in 1..2
               /\ UNCHANGED <<target, incarnation, pending, accepted>>
Kill == /\ pending /\ pending' = FALSE
        /\ UNCHANGED <<target, incarnation, checkpoint, step, accepted>>
\* The in-flight receipt was sealed for PID 1, incarnation 1, step 1.
Deliver == /\ pending /\ pending' = FALSE
           /\ accepted' = (incarnation = 1 /\ checkpoint = 1 /\ step = 1)
           /\ UNCHANGED <<target, incarnation, checkpoint, step>>
Next == Fork \/ AnotherWait \/ Kill \/ Deliver
NoCrossFork == accepted => target = 1
NoStaleWait == accepted => step = 1
AtMostOnce == accepted => ~pending
====
