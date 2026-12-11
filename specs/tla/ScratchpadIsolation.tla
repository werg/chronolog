---- MODULE ScratchpadIsolation ----
\* Abstract copy-on-write branch storage. Local admission never becomes parent authority.
\* An absent remote dependency interrupts, but a later fetch allows the retry to complete.
EXTENDS FiniteSets
VARIABLES phase, parent, overlay, result
vars == <<phase, parent, overlay, result>>
Init ==
  /\ phase = "ready"
  /\ parent = {"base"}
  /\ overlay = {}
  /\ result = "none"
Needed == "cold" \in (parent \cup overlay)
Fetch ==
  /\ phase # "closed" /\ ~Needed
  /\ overlay' = overlay \cup {"cold"}
  /\ UNCHANGED <<phase, parent, result>>
Write ==
  /\ phase # "closed" /\ result # "accepted"
  /\ result' = IF Needed THEN "accepted" ELSE "waiting"
  /\ overlay' = IF Needed THEN overlay \cup {"local"} ELSE overlay
  /\ UNCHANGED <<phase, parent>>
ParentAdvance ==
  /\ "advanced" \notin parent
  /\ parent' = parent \cup {"advanced"}
  /\ UNCHANGED <<phase, overlay, result>>
Close ==
  /\ phase # "closed"
  /\ phase' = "closed"
  /\ overlay' = {}
  /\ result' = "none"
  /\ UNCHANGED parent
Next == Fetch \/ Write \/ ParentAdvance \/ Close
ParentUnchangedByScratch == parent \subseteq {"base", "advanced"}
AcceptedOnlyAfterFaultIn == result = "accepted" => (Needed /\ "local" \in overlay)
CloseDiscards == phase = "closed" => (overlay = {} /\ result = "none")
====
