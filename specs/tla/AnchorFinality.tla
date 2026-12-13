---- MODULE AnchorFinality ----
\* Bounded model of page-log finality without a trusted clock (docs/FINALITY.md). Facts carry
\* author times. Three signers each keep one chain of anchor statements; a statement at time `now`
\* lists some of the facts injected so far (those that reached the signer). A signer's vote on a fact is fixed by its chain: it accepts a
\* fact listed no later than its first statement dated `at + Slack`, and vetoes one it had not listed
\* by then (including facts nobody has injected yet). Authors may inject a fact at any time, also
\* long after its author time (backdating). A replica holds some facts and a prefix of each signer's
\* chain, delivered in any order. It accepts a fact with Q accepting signers, refuses it with
\* V = |Signers| - Q + 1 vetoing ones, and is final through the last time every fact at or before it
\* is decided and held, with V signers past that time's window. Any other replica's view is the
\* same function of other prefixes, so each invariant compares the replica with the signers' chains
\* as they stand (every view a replica could reach), not with a second replica.
EXTENDS Naturals, FiniteSets

CONSTANTS Tmax, Slack, Q

Signers == {1, 2, 3}
Facts == {1}
AT == [f \in Facts |-> 1]
V == Cardinality(Signers) - Q + 1
Votes == {"none", "accept", "veto"}

VARIABLES
  now,      \* Real time (no replica reads it; signers stamp statements with it)
  created,  \* Facts injected so far
  nstmt,    \* Statements each signer signed
  stmtAt,   \* The time of each signer's k-th statement
  vote,     \* Each signer's vote on each fact, as its chain fixes it
  vidx,     \* The statement that cast it (0: none)
  held,     \* Facts the replica holds
  seen,     \* How many of each signer's statements the replica holds (a prefix)
  lateSet   \* Facts injected after V signers had closed their windows

vars == <<now, created, nstmt, stmtAt, vote, vidx, held, seen, lateSet>>

Init ==
  /\ now = 1
  /\ created = {}
  /\ nstmt = [s \in Signers |-> 0]
  /\ stmtAt = [s \in Signers |-> [k \in 1..Tmax |-> 0]]
  /\ vote = [s \in Signers |-> [f \in Facts |-> "none"]]
  /\ vidx = [s \in Signers |-> [f \in Facts |-> 0]]
  /\ held = {}
  /\ seen = [s \in Signers |-> 0]
  /\ lateSet = {}

Last(s) == IF nstmt[s] = 0 THEN 0 ELSE stmtAt[s][nstmt[s]]
Closed(f) == Cardinality({s \in Signers : Last(s) >= AT[f] + Slack}) >= V

Tick ==
  /\ now < Tmax
  /\ now' = now + 1
  /\ UNCHANGED <<created, nstmt, stmtAt, vote, vidx, held, seen, lateSet>>

\* An author injects a fact, possibly long after its author time
Inject(f) ==
  /\ f \notin created
  /\ AT[f] <= now
  /\ created' = created \cup {f}
  /\ lateSet' = IF Closed(f) THEN lateSet \cup {f} ELSE lateSet
  /\ UNCHANGED <<now, nstmt, stmtAt, vote, vidx, held, seen>>

\* A signer signs at most Tmax statements, never back in time, listing the facts that reached it (L); the statement casts the votes it fixes
Sign(s, L) ==
  /\ nstmt[s] < Tmax
  /\ Last(s) <= now
  /\ nstmt' = [nstmt EXCEPT ![s] = nstmt[s] + 1]
  /\ stmtAt' = [stmtAt EXCEPT ![s][nstmt[s] + 1] = now]
  /\ vote' = [vote EXCEPT ![s] = [f \in Facts |->
       IF vote[s][f] # "none" THEN vote[s][f]
       ELSE IF f \in L THEN (IF Last(s) >= AT[f] + Slack THEN "veto" ELSE "accept")
       ELSE IF now >= AT[f] + Slack THEN "veto"
       ELSE "none"]]
  /\ vidx' = [vidx EXCEPT ![s] = [f \in Facts |-> IF vote[s][f] = "none" /\ vote'[s][f] # "none" THEN nstmt[s] + 1 ELSE vidx[s][f]]]
  /\ UNCHANGED <<now, created, held, seen, lateSet>>

Hold(f) ==
  /\ f \in created \ held
  /\ held' = held \cup {f}
  /\ UNCHANGED <<now, created, nstmt, stmtAt, vote, vidx, seen, lateSet>>

See(s) ==
  /\ seen[s] < nstmt[s]
  /\ seen' = [seen EXCEPT ![s] = seen[s] + 1]
  /\ UNCHANGED <<now, created, nstmt, stmtAt, vote, vidx, held, lateSet>>

Next ==
  \/ Tick
  \/ \E f \in Facts : Inject(f)
  \/ \E s \in Signers, L \in SUBSET created : Sign(s, L)
  \/ \E f \in Facts : Hold(f)
  \/ \E s \in Signers : See(s)

\* What the replica can tell from the statements it holds
VoteSeen(s, f) == IF vidx[s][f] # 0 /\ vidx[s][f] <= seen[s] THEN vote[s][f] ELSE "none"
LastSeen(s) == IF seen[s] = 0 THEN 0 ELSE stmtAt[s][seen[s]]
Accepted(f) == Cardinality({s \in Signers : VoteSeen(s, f) = "accept"}) >= Q
Refused(f) == Cardinality({s \in Signers : VoteSeen(s, f) = "veto"}) >= V
Listed(f) == \E s \in Signers : VoteSeen(s, f) = "accept"
Sealed(t) == Cardinality({s \in Signers : LastSeen(s) >= t + Slack}) >= V
\* Every fact at or before t is decided, and every listed one is held
Complete(t) == \A f \in Facts : AT[f] <= t =>
  /\ (Accepted(f) \/ Refused(f) \/ (~Listed(f) /\ f \notin held))
  /\ (Listed(f) => f \in held)
FinalAt(t) == \A u \in 1..t : Sealed(u) /\ Complete(u)
FT == IF \E t \in 1..Tmax : FinalAt(t) THEN CHOOSE t \in 1..Tmax : FinalAt(t) /\ ~FinalAt(t + 1) ELSE 0

\* What the signers' chains decide, whatever any replica holds
GlobalAccepted(f) == Cardinality({s \in Signers : vote[s][f] = "accept"}) >= Q
GlobalRefused(f) == Cardinality({s \in Signers : vote[s][f] = "veto"}) >= V

TypeOK ==
  /\ now \in 1..Tmax
  /\ created \subseteq Facts
  /\ \A s \in Signers : nstmt[s] \in 0..Tmax /\ seen[s] \in 0..nstmt[s]
  /\ \A s \in Signers, f \in Facts : vote[s][f] \in Votes /\ vidx[s][f] \in 0..Tmax
  /\ held \subseteq created

\* No fact is both accepted and refused, by this replica or by any view of the chains
DecisionAgreement == \A f \in Facts : ~(Accepted(f) /\ GlobalRefused(f)) /\ ~(Refused(f) /\ GlobalAccepted(f))
\* A final cut never changes: whatever statements come later, a fact at or before it stays decided
FinalStable == \A f \in Facts : AT[f] <= FT => (Accepted(f) <=> GlobalAccepted(f))
\* The final prefix is held: every accepted fact at or before the cut is here
FinalHeld == \A f \in Facts : (AT[f] <= FT /\ Accepted(f)) => f \in held
\* A fact injected after V signers closed its window is never accepted
BoundedBackdating == \A f \in lateSet : ~GlobalAccepted(f)
====
