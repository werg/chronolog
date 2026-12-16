---- MODULE ReleaseExecutor ----
\* The owner selects the policy once. The executor can only advance the candidate.
VARIABLES ownerMode, scoped, built, staged, reviewed, promoted, changed

Init == /\ ownerMode \in BOOLEAN /\ scoped \in BOOLEAN
        /\ built = FALSE /\ staged = FALSE /\ reviewed = FALSE /\ promoted = FALSE /\ changed = FALSE
CanExecute == ownerMode /\ scoped
Build == /\ CanExecute /\ built' = TRUE /\ UNCHANGED <<ownerMode, scoped, staged, reviewed, promoted, changed>>
Stage == /\ CanExecute /\ built /\ staged' = TRUE /\ UNCHANGED <<ownerMode, scoped, built, reviewed, promoted, changed>>
Review == /\ staged /\ reviewed' = TRUE /\ UNCHANGED <<ownerMode, scoped, built, staged, promoted, changed>>
Promote == /\ staged /\ reviewed /\ promoted' = TRUE /\ UNCHANGED <<ownerMode, scoped, built, staged, reviewed, changed>>
Reconfigure == /\ FALSE /\ changed' = TRUE /\ UNCHANGED <<ownerMode, scoped, built, staged, reviewed, promoted>>
Next == Build \/ Stage \/ Review \/ Promote \/ Reconfigure
OwnerControl == ~changed
ScopedOnly == built => (ownerMode /\ scoped)
ReviewedOnly == promoted => (built /\ staged /\ reviewed)
====
