---- MODULE AnchorFinality ----
\* Bounded model of page-log finality without a trusted clock (docs/FINALITY.md). Facts carry
\* author times. Three signers each keep a chain of anchor statements; a statement at time `now`
\* lists some facts (an honest signer those injected so far that reached it). A signer's vote on a
\* fact is fixed by its chain: it accepts a fact listed no later than its first statement dated
\* `at + Slack`, and vetoes one it had not listed by then (including facts nobody has injected yet).
\* Authors may inject a fact at any time, also long after its author time (backdating).
\*
\* The signers in Byz equivocate: the chain modelled here is the one shown to this replica, and any
\* other replica may be shown another chain, so a Byz signer's vote there is anything. An honest
\* signer has one chain. The replica holds some facts and a prefix of each chain, delivered in any
\* order. It accepts a fact with Q accepting signers, refuses it with R = |Signers| - Q + 1 + E
\* vetoing ones (E the equivocators the policy tolerates), and is final through the last time every
\* fact at or before it is decided and held (a listed fact unless refused), with R signers past that
\* time's window. Any other replica's view is a prefix of the honest chains plus any Byz votes, so
\* each invariant compares the replica with what the chains allow (every view another replica could
\* reach), not with a second replica.
EXTENDS Naturals, FiniteSets

CONSTANTS Tmax, Slack, Q, E, Byz

Signers == {1, 2, 3}
Honest == Signers \ Byz
Facts == {1}
AT == [f \in Facts |-> 1]
R == Cardinality(Signers) - Q + 1 + E
Votes == {"none", "accept", "veto"}

VARIABLES
  now,      \* Real time (no replica reads it; signers stamp statements with it)
  created,  \* Facts injected so far
  nstmt,    \* Statements each signer signed
  stmtAt,   \* The time of each signer's k-th statement
  vote,     \* Each signer's vote on each fact, as its chain fixes it
  vidx,     \* The statement that cast it (0: none)
  lst,      \* The first statement listing each fact (0: none), in time or late
  held,     \* Facts the replica holds
  seen,     \* How many of each signer's statements the replica holds (a prefix)
  lateSet,  \* Facts injected after R signers had closed their windows
  prevFT    \* The replica's cut before the last step

vars == <<now, created, nstmt, stmtAt, vote, vidx, lst, held, seen, lateSet, prevFT>>

Init ==
  /\ now = 1
  /\ created = {}
  /\ nstmt = [s \in Signers |-> 0]
  /\ stmtAt = [s \in Signers |-> [k \in 1..Tmax |-> 0]]
  /\ vote = [s \in Signers |-> [f \in Facts |-> "none"]]
  /\ vidx = [s \in Signers |-> [f \in Facts |-> 0]]
  /\ lst = [s \in Signers |-> [f \in Facts |-> 0]]
  /\ held = {}
  /\ seen = [s \in Signers |-> 0]
  /\ lateSet = {}
  /\ prevFT = 0

Last(s) == IF nstmt[s] = 0 THEN 0 ELSE stmtAt[s][nstmt[s]]
Closed(f) == Cardinality({s \in Signers : Last(s) >= AT[f] + Slack}) >= R

Tick ==
  /\ now < Tmax
  /\ now' = now + 1
  /\ UNCHANGED <<created, nstmt, stmtAt, vote, vidx, lst, held, seen, lateSet>>

\* An author injects a fact, possibly long after its author time
Inject(f) ==
  /\ f \notin created
  /\ AT[f] <= now
  /\ created' = created \cup {f}
  /\ lateSet' = IF Closed(f) THEN lateSet \cup {f} ELSE lateSet
  /\ UNCHANGED <<now, nstmt, stmtAt, vote, vidx, lst, held, seen>>

\* A signer signs at most Tmax statements, never back in time, listing L (an honest signer only
\* facts that reached it, an equivocator any); the statement casts the votes it fixes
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
  /\ lst' = [lst EXCEPT ![s] = [f \in Facts |-> IF lst[s][f] = 0 /\ f \in L THEN nstmt[s] + 1 ELSE lst[s][f]]]
  /\ UNCHANGED <<now, created, held, seen, lateSet>>

Hold(f) ==
  /\ f \in created \ held
  /\ held' = held \cup {f}
  /\ UNCHANGED <<now, created, nstmt, stmtAt, vote, vidx, lst, seen, lateSet>>

See(s) ==
  /\ seen[s] < nstmt[s]
  /\ seen' = [seen EXCEPT ![s] = seen[s] + 1]
  /\ UNCHANGED <<now, created, nstmt, stmtAt, vote, vidx, lst, held, lateSet>>

\* What the replica can tell from the statements it holds
VoteSeen(s, f) == IF vidx[s][f] # 0 /\ vidx[s][f] <= seen[s] THEN vote[s][f] ELSE "none"
LastSeen(s) == IF seen[s] = 0 THEN 0 ELSE stmtAt[s][seen[s]]
Accepted(f) == Cardinality({s \in Signers : VoteSeen(s, f) = "accept"}) >= Q
Refused(f) == Cardinality({s \in Signers : VoteSeen(s, f) = "veto"}) >= R
Listed(f) == \E s \in Signers : lst[s][f] # 0 /\ lst[s][f] <= seen[s]
Sealed(t) == Cardinality({s \in Signers : LastSeen(s) >= t + Slack}) >= R
\* Every fact at or before t is decided, and every listed one not refused is held
Complete(t) == \A f \in Facts : AT[f] <= t =>
  /\ (Accepted(f) \/ Refused(f) \/ (~Listed(f) /\ f \notin held))
  /\ ((Listed(f) /\ ~Refused(f)) => f \in held)
FinalAt(t) == \A u \in 1..t : Sealed(u) /\ Complete(u)
FT == IF \E t \in 1..Tmax : FinalAt(t) THEN CHOOSE t \in 1..Tmax : FinalAt(t) /\ ~FinalAt(t + 1) ELSE 0

Next ==
  /\ prevFT' = FT
  /\ \/ Tick
     \/ \E f \in Facts : Inject(f)
     \/ \E s \in Honest, L \in SUBSET created : Sign(s, L)
     \/ \E s \in Byz, L \in SUBSET Facts : Sign(s, L)
     \/ \E f \in Facts : Hold(f)
     \/ \E s \in Signers : See(s)

\* What the chains decide, whatever this replica holds
GlobalAccepted(f) == Cardinality({s \in Signers : vote[s][f] = "accept"}) >= Q
\* What another replica may decide: the honest votes as they stand (or will), and each Byz vote either way
ElsewhereAccepted(f) == Cardinality({s \in Honest : vote[s][f] = "accept"}) + Cardinality(Byz) >= Q
ElsewhereRefused(f) == Cardinality({s \in Honest : vote[s][f] = "veto"}) + Cardinality(Byz) >= R

TypeOK ==
  /\ now \in 1..Tmax
  /\ created \subseteq Facts
  /\ \A s \in Signers : nstmt[s] \in 0..Tmax /\ seen[s] \in 0..nstmt[s]
  /\ \A s \in Signers, f \in Facts : vote[s][f] \in Votes /\ vidx[s][f] \in 0..Tmax /\ lst[s][f] \in 0..Tmax
  /\ held \subseteq created
  /\ prevFT \in 0..Tmax

\* No fact is accepted on one replica and refused on another: this one against any other, or two others
DecisionAgreement == \A f \in Facts :
  /\ ~(Accepted(f) /\ ElsewhereRefused(f))
  /\ ~(Refused(f) /\ ElsewhereAccepted(f))
  /\ ~(ElsewhereAccepted(f) /\ ElsewhereRefused(f))
\* A final cut never changes: whatever statements come later, a fact at or before it stays decided
\* here, and one not accepted here is accepted nowhere
FinalStable == \A f \in Facts : AT[f] <= FT => ((Accepted(f) <=> GlobalAccepted(f)) /\ (~Accepted(f) => ~ElsewhereAccepted(f)))
\* The final prefix is held: every accepted fact at or before the cut is here
FinalHeld == \A f \in Facts : (AT[f] <= FT /\ Accepted(f)) => f \in held
\* A fact injected after R signers closed its window is accepted on no replica
BoundedBackdating == \A f \in lateSet : ~ElsewhereAccepted(f)
\* The cut never moves back, so a cut once reached may be kept (the runtime ratchet changes nothing)
CutMonotone == FT >= prevFT
====
