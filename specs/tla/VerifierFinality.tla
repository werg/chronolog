---- MODULE VerifierFinality ----
\* Bounded model of the finality verifier runtime (docs/SOVEREIGN_DOMAINS.md §3, §7, §10).
\*
\* A domain's finality is decided by the verifier its binding names, per binding segment. A
\* verifier is any function from (state, evidence) to a proposed decision: a cut and sets of
\* accepted and refused facts. The runtime's guard applies a proposal only if the cut does not move
\* back and stays within the ceiling (the authority domain's final cut and the segment's end), no
\* decided fact changes, and it names only held facts in the segment, at or before the ceiling.
\* Anything else is dropped and the record stays as it was.
\*
\* The model runs in one of two modes, chosen at Init (the state space is their sum):
\*
\* - "abs": an adversarial verifier per segment proposes anything, at any time. The authority
\*   domain's cut moves up at any time. A rotation authored at R starts segment 2 at R + 1 once the
\*   authority cut reaches R (an application domain's bindings are known only through that cut).
\*   The guard keeps the cut monotone and behind the authority cut, keeps refused facts refused,
\*   decides only held facts, and keeps every decision in the segment whose binding governs the
\*   fact's time: the old binding never decides a fact past a rotation that was not final yet.
\*
\* - "aq": the anchor-quorum verifier on segment 1, a refinement check. Three signers keep chains
\*   of anchor statements. A statement at time `now` lists some of the facts injected so far. A
\*   signer's vote is fixed by its chain: it accepts a fact listed no later than its first statement
\*   dated `at + Slack`, and vetoes one not listed by then. Authors may inject a fact long after its
\*   author time. The replica holds some facts and a prefix of each chain, delivered in any order,
\*   and evaluates the verifier on each delivery (proposing exactly what the replica's view decides)
\*   through the guard. Refinement: the guard never drops an anchor-quorum proposal, so its record
\*   is a behaviour of the abstract model (part of `FinalStable`: a drop is the cut moving back or a
\*   decision changing). Today's safety properties then hold of the record.
EXTENDS Naturals, FiniteSets

CONSTANTS Tmax, Slack, Q, R

\* The abstract mode's times run to the fact after the rotation
AMax == R + 1

Max(a, b) == IF a > b THEN a ELSE b
Min(a, b) == IF a < b THEN a ELSE b

\* --- The anchor-quorum instance (mode "aq") ---
Signers == {1, 2, 3}
Facts == {1}
AT == [f \in Facts |-> 1]
N == Cardinality(Signers)
\* Equivocating signers tolerated: refusing takes N + F - Q + 1 vetoes
F == Min(N - Q, (Q - 1) \div 2)
V == N + F - Q + 1
Votes == {"none", "accept", "veto"}

\* --- The abstract verifier (mode "abs") ---
Segs == {1, 2}
AFacts == {1, 2}
\* Fact 1 before the rotation, fact 2 after it
AAT == [f \in AFacts |-> IF f = 1 THEN R ELSE R + 1]

VARIABLES
  mode,
  \* aq: the signers' chains and the replica's view
  now,      \* Real time (no replica reads it; signers stamp statements with it)
  created,  \* Facts injected so far
  nstmt,    \* Statements each signer signed
  stmtAt,   \* The time of each signer's k-th statement
  vote,     \* Each signer's vote on each fact, as its chain fixes it
  vidx,     \* The statement that cast it (0: none)
  held,     \* Facts the replica holds
  seen,     \* How many of each signer's statements the replica holds (a prefix)
  lateSet,  \* Facts injected after V signers had closed their windows
  \* aq: the decision record of segment 1, and whether the guard ever dropped a proposal
  rcut, racc, rref, aqDropped,
  \* abs: the authority domain's final cut, the domain's held facts and its record per segment
  acut,     \* 0: nothing final
  applied,  \* The rotation is applied (segment 2 exists)
  aheld,
  cut,      \* Per segment (0: none)
  acc, ref,
  \* abs: ghosts — the highest cut ever applied, and every fact ever refused, per segment
  maxCut, everRef

aqVars == <<now, created, nstmt, stmtAt, vote, vidx, held, seen, lateSet, rcut, racc, rref, aqDropped>>
absVars == <<acut, applied, aheld, cut, acc, ref, maxCut, everRef>>
vars == <<mode, aqVars, absVars>>

Init ==
  /\ mode \in {"aq", "abs"}
  /\ now = 1
  /\ created = {}
  /\ nstmt = [s \in Signers |-> 0]
  /\ stmtAt = [s \in Signers |-> [k \in 1..Tmax |-> 0]]
  /\ vote = [s \in Signers |-> [f \in Facts |-> "none"]]
  /\ vidx = [s \in Signers |-> [f \in Facts |-> 0]]
  /\ held = {}
  /\ seen = [s \in Signers |-> 0]
  /\ lateSet = {}
  /\ rcut = 0 /\ racc = {} /\ rref = {} /\ aqDropped = FALSE
  /\ acut = 0
  /\ applied = FALSE
  /\ aheld = {}
  /\ cut = [s \in Segs |-> 0]
  /\ acc = [s \in Segs |-> {}]
  /\ ref = [s \in Segs |-> {}]
  /\ maxCut = [s \in Segs |-> 0]
  /\ everRef = [s \in Segs |-> {}]

\* ---------------------------------------------------------------------------------------------
\* The guard, for a segment whose record is (c0, a0, r0), judging the facts in `range` it holds
\* (`h`), under ceiling `ceil`, with the facts' times `at`: may the proposal (c, A, Rf) apply?
Guard(c0, a0, r0, h, range, ceil, at, c, A, Rf) ==
  /\ c >= c0
  /\ c <= ceil
  /\ A \cap Rf = {}
  /\ A \cap r0 = {}
  /\ Rf \cap a0 = {}
  /\ A \cup Rf \subseteq h \cap range
  /\ \A f \in A \cup Rf : at[f] <= ceil

\* ---------------------------------------------------------------------------------------------
\* Mode "aq": the anchor-quorum verifier

Last(s) == IF nstmt[s] = 0 THEN 0 ELSE stmtAt[s][nstmt[s]]
Closed(f) == Cardinality({s \in Signers : Last(s) >= AT[f] + Slack}) >= V

\* What a replica holding `sn` statements of each chain and facts `h` decides
VoteSeen(s, f, sn) == IF vidx[s][f] # 0 /\ vidx[s][f] <= sn[s] THEN vote[s][f] ELSE "none"
LastSeen(s, sn) == IF sn[s] = 0 THEN 0 ELSE stmtAt[s][sn[s]]
Accepted(f, sn) == Cardinality({s \in Signers : VoteSeen(s, f, sn) = "accept"}) >= Q
Refused(f, sn) == Cardinality({s \in Signers : VoteSeen(s, f, sn) = "veto"}) >= V
Listed(f, sn) == \E s \in Signers : VoteSeen(s, f, sn) = "accept"
Sealed(t, sn) == Cardinality({s \in Signers : LastSeen(s, sn) >= t + Slack}) >= V
\* Every fact at or before t is decided, and every listed one not refused is held (a late listing
\* of a refused fact the replica does not hold never moves the cut back)
Complete(t, sn, h) == \A f \in Facts : AT[f] <= t =>
  /\ (Accepted(f, sn) \/ Refused(f, sn) \/ (~Listed(f, sn) /\ f \notin h))
  /\ ((Listed(f, sn) /\ ~Refused(f, sn)) => f \in h)
FinalAt(t, sn, h) == \A u \in 1..t : Sealed(u, sn) /\ Complete(u, sn, h)
FT(sn, h) == IF \E t \in 1..Tmax : FinalAt(t, sn, h) THEN CHOOSE t \in 1..Tmax : FinalAt(t, sn, h) /\ ~FinalAt(t + 1, sn, h) ELSE 0

\* The anchor-quorum verifier evaluated on the replica's new view, through the guard
Evaluate(sn, h) ==
  LET c == FT(sn, h)
      A == {f \in h : Accepted(f, sn)} \ racc
      Rf == {f \in h : Refused(f, sn)} \ rref
  IN IF Guard(rcut, racc, rref, h, Facts, Tmax, AT, c, A, Rf)
     THEN /\ rcut' = c /\ racc' = racc \cup A /\ rref' = rref \cup Rf /\ UNCHANGED aqDropped
     ELSE /\ aqDropped' = TRUE /\ UNCHANGED <<rcut, racc, rref>>

Tick ==
  /\ now < Tmax
  /\ now' = now + 1
  /\ UNCHANGED <<created, nstmt, stmtAt, vote, vidx, held, seen, lateSet, rcut, racc, rref, aqDropped>>

\* An author injects a fact, possibly long after its author time
Inject(f) ==
  /\ f \notin created
  /\ AT[f] <= now
  /\ created' = created \cup {f}
  /\ lateSet' = IF Closed(f) THEN lateSet \cup {f} ELSE lateSet
  /\ UNCHANGED <<now, nstmt, stmtAt, vote, vidx, held, seen, rcut, racc, rref, aqDropped>>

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
  /\ UNCHANGED <<now, created, held, seen, lateSet, rcut, racc, rref, aqDropped>>

Hold(f) ==
  /\ f \in created \ held
  /\ held' = held \cup {f}
  /\ Evaluate(seen, held \cup {f})
  /\ UNCHANGED <<now, created, nstmt, stmtAt, vote, vidx, seen, lateSet>>

See(s) ==
  /\ seen[s] < nstmt[s]
  /\ seen' = [seen EXCEPT ![s] = seen[s] + 1]
  /\ Evaluate([seen EXCEPT ![s] = seen[s] + 1], held)
  /\ UNCHANGED <<now, created, nstmt, stmtAt, vote, vidx, held, lateSet>>

AQNext ==
  /\ mode = "aq"
  /\ \/ Tick
     \/ \E f \in Facts : Inject(f)
     \/ \E s \in Signers, L \in SUBSET created : Sign(s, L)
     \/ \E f \in Facts : Hold(f)
     \/ \E s \in Signers : See(s)
  /\ UNCHANGED <<mode, absVars>>

\* ---------------------------------------------------------------------------------------------
\* Mode "abs": an adversarial verifier per segment

\* Segment 2 exists once the rotation is applied; segment 1 then ends at R
Live == IF applied THEN Segs ELSE {1}
Range(s) == IF s = 1 THEN {f \in AFacts : applied => AAT[f] <= R} ELSE {f \in AFacts : AAT[f] > R}
Until(s) == IF s = 1 /\ applied THEN R ELSE AMax
Ceiling(s) == Min(acut, Until(s))

\* The authority domain's cut moves up; the rotation applies once the cut reaches its author time
AuthorityFinal(t) ==
  /\ t > acut
  /\ acut' = t
  /\ applied' = (t >= R)
  /\ UNCHANGED <<aheld, cut, acc, ref, maxCut, everRef>>

AHold(f) ==
  /\ f \notin aheld
  /\ aheld' = aheld \cup {f}
  /\ UNCHANGED <<acut, applied, cut, acc, ref, maxCut, everRef>>

\* The verifier proposes anything; the guard applies it or drops it (the record stays)
Propose(s, c, A, Rf) ==
  /\ s \in Live
  /\ Guard(cut[s], acc[s], ref[s], aheld, Range(s), Ceiling(s), AAT, c, A, Rf)
  /\ cut' = [cut EXCEPT ![s] = c]
  /\ acc' = [acc EXCEPT ![s] = acc[s] \cup A]
  /\ ref' = [ref EXCEPT ![s] = ref[s] \cup Rf]
  /\ maxCut' = [maxCut EXCEPT ![s] = Max(maxCut[s], c)]
  /\ everRef' = [everRef EXCEPT ![s] = everRef[s] \cup Rf]
  /\ UNCHANGED <<acut, applied, aheld>>

AbsNext ==
  /\ mode = "abs"
  /\ \/ \E t \in 1..AMax : AuthorityFinal(t)
     \/ \E f \in AFacts : AHold(f)
     \/ \E s \in Segs, c \in 0..AMax, A \in SUBSET AFacts, Rf \in SUBSET AFacts : Propose(s, c, A, Rf)
  /\ UNCHANGED <<mode, aqVars>>

Next == AQNext \/ AbsNext

\* ---------------------------------------------------------------------------------------------
\* What the signers' chains decide, whatever any replica holds
GlobalAccepted(f) == Cardinality({s \in Signers : vote[s][f] = "accept"}) >= Q
GlobalRefused(f) == Cardinality({s \in Signers : vote[s][f] = "veto"}) >= V

TypeOK ==
  /\ mode \in {"aq", "abs"}
  /\ now \in 1..Tmax
  /\ created \subseteq Facts
  /\ \A s \in Signers : nstmt[s] \in 0..Tmax /\ seen[s] \in 0..nstmt[s]
  /\ \A s \in Signers, f \in Facts : vote[s][f] \in Votes /\ vidx[s][f] \in 0..Tmax
  /\ held \subseteq created
  /\ rcut \in 0..Tmax /\ racc \subseteq held /\ rref \subseteq held
  /\ acut \in 0..AMax /\ aheld \subseteq AFacts
  /\ \A s \in Segs : cut[s] \in 0..AMax /\ acc[s] \subseteq AFacts /\ ref[s] \subseteq AFacts

\* abs: the guard keeps each segment's cut where it was or higher
CutMonotone == \A s \in Segs : cut[s] = maxCut[s]
\* abs: a refused fact stays refused and is never accepted
RefusedStaysRefused == \A s \in Segs : everRef[s] \subseteq ref[s] /\ acc[s] \cap ref[s] = {} /\ \A t \in Segs : acc[s] \cap ref[t] = {}
\* abs: only held facts are decided
DecidedHeld == \A s \in Segs : acc[s] \cup ref[s] \subseteq aheld
\* abs: a segment's cut stays behind the authority domain's cut
BehindAuthority == \A s \in Segs : cut[s] <= acut
\* abs: the rotation applies only behind the authority cut, and every decision stands in the
\* segment whose binding governs its fact's time (none was made by the old binding past the rotation)
RotationBehindCut == applied => acut >= R
DecidedInGoverningSegment == \A s \in Segs : acc[s] \cup ref[s] \subseteq Range(s)

\* aq: no fact is both accepted and refused, by this replica's record or by any view of the chains
DecisionAgreement == \A f \in Facts : ~(f \in racc /\ GlobalRefused(f)) /\ ~(f \in rref /\ GlobalAccepted(f))
\* aq: a final cut never changes. The guard never dropped an anchor-quorum proposal (the
\* refinement: its cut never moved back and no decision changed), and whatever statements come
\* later, a fact at or before the cut stays decided
FinalStable == ~aqDropped /\ \A f \in Facts : AT[f] <= rcut => (f \in racc <=> GlobalAccepted(f))
\* aq: the final prefix is held: every accepted fact at or before the cut is here
FinalHeld == \A f \in Facts : (AT[f] <= rcut /\ Accepted(f, seen)) => f \in held
\* aq: a fact injected after V signers closed its window is never accepted
BoundedBackdating == \A f \in lateSet : ~GlobalAccepted(f)
====
