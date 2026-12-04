---- MODULE PostQuantumKeyPolicy ----
\* Fixed-suite key-group admission and rotation. An attacker may request classical
\* keys/suites, but cannot commit a downgrade through any authoring path.
EXTENDS Naturals, FiniteSets

CONSTANTS Members, MaxSteps
VARIABLES keys, members, holders, suite, rejected, steps
vars == <<keys, members, holders, suite, rejected, steps>>
Schemes == {"mlkem", "classical"}

TypeOK ==
  /\ keys \in [Members -> Schemes]
  /\ members \subseteq Members
  /\ holders \subseteq Members
  /\ suite \in Schemes
  /\ rejected \in BOOLEAN
  /\ steps \in 0..MaxSteps

Init ==
  /\ keys = [m \in Members |-> IF m = "a" THEN "mlkem" ELSE "classical"]
  /\ members = {"a"}
  /\ holders = {"a"}
  /\ suite = "mlkem"
  /\ rejected = FALSE
  /\ steps = 0

\* A member may replace its wrap key only with a valid ML-KEM-768 key. Inactive
\* candidates can advertise either key type, but cannot join with a classical key.
SetKey(m, requested) ==
  /\ steps < MaxSteps
  /\ steps' = steps + 1
  /\ IF m \in members /\ requested # "mlkem"
     THEN /\ rejected' = TRUE
          /\ UNCHANGED keys
     ELSE /\ keys' = [keys EXCEPT ![m] = requested]
          /\ rejected' = FALSE
  /\ UNCHANGED <<members, holders, suite>>

Admit(m) ==
  /\ steps < MaxSteps
  /\ m \notin members
  /\ steps' = steps + 1
  /\ IF keys[m] = "mlkem"
     THEN /\ members' = members \cup {m}
          /\ holders' = holders \cup {m}
          /\ rejected' = FALSE
     ELSE /\ rejected' = TRUE
          /\ UNCHANGED <<members, holders>>
  /\ UNCHANGED <<keys, suite>>

\* The same fixed-suite rule applies to flat boxes, TreeKEM internal/leaf keys,
\* recovery shares and selective recipient boxes.
Rotate(requested) ==
  /\ steps < MaxSteps
  /\ steps' = steps + 1
  /\ IF requested = "mlkem" /\ (\A m \in members : keys[m] = "mlkem")
     THEN /\ suite' = requested
          /\ holders' = members
          /\ rejected' = FALSE
     ELSE /\ rejected' = TRUE
          /\ UNCHANGED <<suite, holders>>
  /\ UNCHANGED <<keys, members>>

Next ==
  \/ \E m \in Members, requested \in Schemes : SetKey(m, requested)
  \/ \E m \in Members : Admit(m)
  \/ \E requested \in Schemes : Rotate(requested)

InvNoClassicalSuite == suite = "mlkem"
InvEveryReaderHasPostQuantumKey == \A m \in members : keys[m] = "mlkem"
InvEveryRecipientIsAdmitted == holders \subseteq members
InvNoReaderSilentlyDropped == members = holders
====
