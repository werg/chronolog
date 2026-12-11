---- MODULE PrivateProjectionCoverage ----
\* Cryptographic soundness is an assumption of Verify, not a theorem of this model.
\* The model checks the separate, monotone knowledge/coverage admission rule.
EXTENDS Naturals, FiniteSets
VARIABLES known, covered, proofValid, predicate, queryMatches, accepted
vars == <<known, covered, proofValid, predicate, queryMatches, accepted>>
Ops == {"add", "remove"}
Init ==
  /\ known = {}
  /\ covered = {}
  /\ proofValid = FALSE
  /\ predicate = FALSE
  /\ queryMatches = FALSE
  /\ accepted = FALSE

Learn(o) ==
  /\ o \in Ops
  /\ known' = known \cup {o}
  /\ accepted' = (accepted /\ (known \cup {o}) \subseteq covered)
  /\ UNCHANGED <<covered, proofValid, predicate, queryMatches>>

Receive(c, v, p, q) ==
  /\ c \in SUBSET Ops
  /\ v \in BOOLEAN /\ p \in BOOLEAN /\ q \in BOOLEAN
  /\ covered' = c /\ proofValid' = v /\ predicate' = p /\ queryMatches' = q
  /\ accepted' = (v /\ p /\ q /\ known \subseteq c)
  /\ known' = IF v /\ q THEN known \cup c ELSE known

Next ==
  \/ \E o \in Ops : Learn(o)
  \/ \E c \in SUBSET Ops, v \in BOOLEAN, p \in BOOLEAN, q \in BOOLEAN : Receive(c, v, p, q)

TypeOK == /\ known \subseteq Ops /\ covered \subseteq Ops
          /\ proofValid \in BOOLEAN /\ predicate \in BOOLEAN
          /\ queryMatches \in BOOLEAN /\ accepted \in BOOLEAN
VerifiedCoverageLearned == (proofValid /\ queryMatches) => covered \subseteq known
AcceptedRequiresProof == accepted => (proofValid /\ predicate /\ queryMatches)
AcceptedCoversKnowledge == accepted => known \subseteq covered
LearnedRemovalInvalidatesAddOnly == ("remove" \in known /\ ~("remove" \in covered)) => ~accepted
====
