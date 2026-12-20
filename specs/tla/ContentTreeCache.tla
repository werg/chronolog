---- MODULE ContentTreeCache ----
EXTENDS Integers
\* A reader observes the root, then its leaf. A sweep or rollback may
\* remove the root between reads. A later fetch can repair the root.
VARIABLES generation, held, walk, complete
Init ==
  /\ generation = 0
  /\ held = TRUE
  /\ walk = -1
  /\ complete = FALSE

ReadRoot ==
  /\ walk = -1 /\ held
  /\ walk' = generation
  /\ UNCHANGED <<generation, held, complete>>

ReadLeaf ==
  /\ walk >= 0
  /\ complete' = (complete \/ (walk = generation))
  /\ walk' = -1
  /\ UNCHANGED <<generation, held>>

Invalidate ==
  /\ generation < 2 /\ held
  /\ generation' = generation + 1
  /\ held' = FALSE
  /\ complete' = FALSE
  /\ UNCHANGED walk

Refetch ==
  /\ ~held
  /\ held' = TRUE
  /\ UNCHANGED <<generation, walk, complete>>

Next == ReadRoot \/ ReadLeaf \/ Invalidate \/ Refetch
CompleteIsHeld == complete => held
====
