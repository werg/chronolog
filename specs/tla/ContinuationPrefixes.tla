---- MODULE ContinuationPrefixes ----
\* Bounded conditional-tail admission from an already authorized checkpoint.
\* A cut change needs a newly authorized seed. Received candidates are never seeds.
\* Execution, signatures, CAS availability and the owner's checkpoint policy are
\* assumptions of this abstraction, not proved by the model.
EXTENDS Naturals
VARIABLES cut, seed, head, checked, candidate, candidateCut, corruptAt,
          phase, acceptedCut, acceptedCorrupt, released
vars == <<cut, seed, head, checked, candidate, candidateCut, corruptAt,
          phase, acceptedCut, acceptedCorrupt, released>>
Init ==
  /\ cut = 0 /\ seed \in 0..1
  /\ head = seed /\ checked = seed /\ candidate = seed
  /\ candidateCut = 0 /\ corruptAt = 0 /\ phase = "idle"
  /\ acceptedCut = 0 /\ acceptedCorrupt = 0 /\ released = 0
Receive ==
  /\ phase = "idle" /\ head < 3
  /\ \E e \in 1..3, c \in 0..1, b \in 0..3 :
       /\ e > head /\ (b = 0 \/ (b > head /\ b <= e))
       /\ candidate' = e /\ candidateCut' = c /\ corruptAt' = b
  /\ checked' = head /\ phase' = "verifying"
  /\ UNCHANGED <<cut, seed, head, acceptedCut, acceptedCorrupt, released>>
Check ==
  /\ phase = "verifying" /\ candidateCut = cut /\ checked < candidate
  /\ checked + 1 # corruptAt
  /\ checked' = checked + 1
  /\ UNCHANGED <<cut, seed, head, candidate, candidateCut, corruptAt,
                 phase, acceptedCut, acceptedCorrupt, released>>
Reject ==
  /\ phase = "verifying"
  /\ (candidateCut # cut \/ checked + 1 = corruptAt)
  /\ checked' = head /\ phase' = "idle"
  /\ UNCHANGED <<cut, seed, head, candidate, candidateCut, corruptAt,
                 acceptedCut, acceptedCorrupt, released>>
Adopt ==
  /\ phase = "verifying" /\ checked = candidate /\ candidateCut = cut
  /\ head' = candidate /\ acceptedCut' = candidateCut
  /\ acceptedCorrupt' = corruptAt /\ phase' = "idle"
  /\ UNCHANGED <<cut, seed, checked, candidate, candidateCut, corruptAt, released>>
Revise ==
  /\ cut = 0
  /\ cut' = 1 /\ acceptedCut' = 1
  /\ head' = seed /\ checked' = seed /\ phase' = "idle"
  /\ released' = 0 /\ acceptedCorrupt' = 0
  /\ UNCHANGED <<seed, candidate, candidateCut, corruptAt>>
Crash ==
  /\ checked' = head /\ phase' = "idle"
  /\ UNCHANGED <<cut, seed, head, candidate, candidateCut, corruptAt,
                 acceptedCut, acceptedCorrupt, released>>
Release ==
  /\ phase = "idle"
  /\ released' = head
  /\ UNCHANGED <<cut, seed, head, checked, candidate, candidateCut, corruptAt,
                 phase, acceptedCut, acceptedCorrupt>>
Next == Receive \/ Check \/ Reject \/ Adopt \/ Revise \/ Crash \/ Release
TypeOK ==
  /\ cut \in 0..1 /\ seed \in 0..1 /\ head \in seed..3 /\ checked \in seed..3
  /\ candidate \in 0..3 /\ candidateCut \in 0..1 /\ corruptAt \in 0..3
  /\ phase \in {"idle", "verifying"}
  /\ acceptedCut \in 0..1 /\ acceptedCorrupt \in 0..3 /\ released \in 0..3
NoForgedPrefix == acceptedCorrupt = 0
NoForeignCut == acceptedCut = cut
NoUnverifiedAdoption == head <= checked
NoUnverifiedRelease == released <= head
====
