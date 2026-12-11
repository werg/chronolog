---- MODULE SequenceProofComposition ----
\* qualified is chosen by the local current-semantics registry, never the sender.
\* Cryptographic soundness is assumed; this checks composition and evidence retention.
EXTENDS Naturals, FiniteSets
VARIABLES known, covered, authenticated, computation, matches, accepted, qualified
vars == <<known, covered, authenticated, computation, matches, accepted, qualified>>
Ops == {"add", "remove"}
Init == /\ known = {} /\ covered = {} /\ authenticated = {}
        /\ computation = FALSE /\ matches = FALSE /\ accepted = FALSE /\ qualified = FALSE
Learn(o) == /\ o \in Ops /\ known' = known \cup {o}
            /\ accepted' = (accepted /\ (known \cup {o}) \subseteq covered)
            /\ UNCHANGED <<covered, authenticated, computation, matches, qualified>>
Receive(c, a, v, m, q) ==
  /\ c \in SUBSET Ops /\ a \in SUBSET Ops /\ v \in BOOLEAN /\ m \in BOOLEAN /\ q \in BOOLEAN
  /\ covered' = c /\ authenticated' = a /\ computation' = v /\ matches' = m
  /\ qualified' = q
  /\ accepted' = (q /\ v /\ m /\ c \subseteq a /\ known \subseteq c)
  /\ known' = IF q /\ v /\ m /\ c \subseteq a THEN known \cup c ELSE known
Next == \/ \E o \in Ops : Learn(o)
        \/ \E c \in SUBSET Ops, a \in SUBSET Ops, v \in BOOLEAN, m \in BOOLEAN, q \in BOOLEAN : Receive(c,a,v,m,q)
TypeOK == /\ known \subseteq Ops /\ covered \subseteq Ops /\ authenticated \subseteq Ops
          /\ computation \in BOOLEAN /\ matches \in BOOLEAN /\ accepted \in BOOLEAN /\ qualified \in BOOLEAN
NoUnauthenticatedComputation == accepted => (computation /\ matches /\ covered \subseteq authenticated)
NoForgottenEvidence == accepted => known \subseteq covered
LearningRequiresBothProofs == (qualified /\ computation /\ matches /\ covered \subseteq authenticated) => covered \subseteq known
NoUnqualifiedProgram == accepted => qualified
====
