---- MODULE ContinuationConsent ----
\* A received claim can name any successor. A local execution prefix is lost on
\* rotation. The installed adapter is assumed to authenticate the initial seed.
EXTENDS Naturals
VARIABLES granted, installed, public, mayRun, claimed, executed, next, usedClaim, dispatched
vars == <<granted, installed, public, mayRun, claimed, executed, next, usedClaim, dispatched>>
Init ==
  /\ granted \in BOOLEAN /\ installed \in BOOLEAN /\ public \in BOOLEAN /\ mayRun \in BOOLEAN
  /\ claimed = 0 /\ executed = 0 /\ next = 0 /\ usedClaim = FALSE /\ dispatched = FALSE
Receive ==
  /\ claimed' \in 1..3
  /\ UNCHANGED <<granted, installed, public, mayRun, executed, next, usedClaim, dispatched>>
Execute ==
  /\ granted /\ installed /\ public /\ mayRun
  /\ \E parent \in 0..2 :
       /\ parent <= executed
       /\ next' = parent + 1
       /\ usedClaim' = (parent > executed)
       /\ executed' = IF parent = executed THEN executed + 1 ELSE executed
  /\ dispatched' = TRUE
  /\ UNCHANGED <<granted, installed, public, mayRun, claimed>>
Rotate ==
  /\ executed' = 0 /\ next' = 0 /\ usedClaim' = FALSE /\ dispatched' = FALSE
  /\ UNCHANGED <<granted, installed, public, mayRun, claimed>>
Next == Receive \/ Execute \/ Rotate
LocalConsent == dispatched => (granted /\ installed /\ public /\ mayRun)
NoClaimedParent == ~usedClaim /\ next <= executed
====
