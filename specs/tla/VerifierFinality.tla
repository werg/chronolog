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
\*   domain's cut moves up at any time. A rotation authored at Rot starts segment 2 at Rot + 1 once
\*   the authority cut reaches Rot (an application domain's bindings are known only through that cut).
\*   The guard keeps the cut monotone and behind the authority cut, keeps refused facts refused,
\*   decides only held facts, and keeps every decision in the segment whose binding governs the
\*   fact's time: the old binding never decides a fact past a rotation that was not final yet.
\*
\* - "aq": the anchor-quorum verifier on segment 1 (specs/tla/AnchorFinality.tla, carried over
\*   whole), a refinement check. Three signers keep chains of anchor statements. A statement at time
\*   `now` lists some facts (an honest signer those injected so far that reached it). A signer's
\*   vote is fixed by its chain: it accepts a fact listed no later than its first statement dated
\*   `at + Slack`, and vetoes one not listed by then. Authors may inject a fact long after its
\*   author time. The signers in Byz equivocate: the chain modelled is the one shown to this
\*   replica, and any other replica may be shown another, so a Byz signer's vote there is anything.
\*   Each signer has a weight (`wt`, fixed at Init: all 1, or signer 1 weighing 2, the three-signer
\*   case of a committee such as [4,1,1,1] whose heavy signer is a quorum alone). The replica accepts
\*   a fact once its accepting signers weigh Q and refuses it once its vetoing ones weigh
\*   R = W - Q + 1 + E (W the total weight, E the equivocating weight the policy tolerates); the cut
\*   passes a time once signers weighing R closed its window. It holds some facts and a prefix of each
\*   chain, delivered in any order, and evaluates the verifier on each delivery (proposing exactly
\*   what its view decides) through the guard. Each invariant compares the replica with what the
\*   chains allow (every view another replica could reach). Refinement: the guard never drops an
\*   anchor-quorum proposal and the record is the view (`RecordIsView`), so the record is a
\*   behaviour of the abstract model and the safety properties hold of it. `before_genesis` is a
\*   function of the fact alone and adds no transition.
EXTENDS Naturals, FiniteSets

CONSTANTS Tmax, Slack, Q, E, Byz, Rot

\* The abstract mode's times run to the fact after the rotation
AMax == Rot + 1

Max(a, b) == IF a > b THEN a ELSE b
Min(a, b) == IF a < b THEN a ELSE b

\* --- The anchor-quorum instance (mode "aq") ---
Signers == {1, 2, 3}
Honest == Signers \ Byz
Facts == {1}
AT == [f \in Facts |-> 1]
\* The signers' weights: equal, or signer 1 heavy (weight 2: a quorum alone, and its veto with Byz's
\* refuses, where counting members would take a light signer too)
Weightings == {<<1, 1, 1>>, <<2, 1, 1>>}
Votes == {"none", "accept", "veto"}

\* --- The abstract verifier (mode "abs") ---
Segs == {1, 2}
AFacts == {1, 2}
\* Fact 1 before the rotation, fact 2 after it
AAT == [f \in AFacts |-> IF f = 1 THEN Rot ELSE Rot + 1]

VARIABLES
  mode,
  wt,       \* aq: each signer's weight (fixed for a run)
  \* aq: the signers' chains and the replica's view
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
  prevFT,   \* The replica's cut before the last step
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

aqVars == <<now, created, nstmt, stmtAt, vote, vidx, lst, held, seen, lateSet, prevFT, rcut, racc, rref, aqDropped>>
absVars == <<acut, applied, aheld, cut, acc, ref, maxCut, everRef>>
vars == <<mode, wt, aqVars, absVars>>

\* What the signers in S weigh together, and the refusal quorum
Wt(S) == (IF 1 \in S THEN wt[1] ELSE 0) + (IF 2 \in S THEN wt[2] ELSE 0) + (IF 3 \in S THEN wt[3] ELSE 0)
R == Wt(Signers) - Q + 1 + E

Init ==
  /\ mode \in {"aq", "abs"}
  /\ wt \in (IF mode = "aq" THEN Weightings ELSE {<<1, 1, 1>>})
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
Closed(f) == Wt({s \in Signers : Last(s) >= AT[f] + Slack}) >= R

\* What a replica holding `sn` statements of each chain and facts `h` decides
VoteSeen(s, f, sn) == IF vidx[s][f] # 0 /\ vidx[s][f] <= sn[s] THEN vote[s][f] ELSE "none"
LastSeen(s, sn) == IF sn[s] = 0 THEN 0 ELSE stmtAt[s][sn[s]]
Accepted(f, sn) == Wt({s \in Signers : VoteSeen(s, f, sn) = "accept"}) >= Q
Refused(f, sn) == Wt({s \in Signers : VoteSeen(s, f, sn) = "veto"}) >= R
Listed(f, sn) == \E s \in Signers : lst[s][f] # 0 /\ lst[s][f] <= sn[s]
Sealed(t, sn) == Wt({s \in Signers : LastSeen(s, sn) >= t + Slack}) >= R
\* Every fact at or before t is decided, and every listed one not refused is held (a late minority
\* listing of a refused fact the replica does not hold never moves the cut back)
Complete(t, sn, h) == \A f \in Facts : AT[f] <= t =>
  /\ (Accepted(f, sn) \/ Refused(f, sn) \/ (~Listed(f, sn) /\ f \notin h))
  /\ ((Listed(f, sn) /\ ~Refused(f, sn)) => f \in h)
FinalAt(t, sn, h) == \A u \in 1..t : Sealed(u, sn) /\ Complete(u, sn, h)
FT(sn, h) == IF \E t \in 1..Tmax : FinalAt(t, sn, h) THEN CHOOSE t \in 1..Tmax : FinalAt(t, sn, h) /\ ~FinalAt(t + 1, sn, h) ELSE 0
\* The replica's cut over what it holds now
FTNow == FT(seen, held)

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
  /\ UNCHANGED <<created, nstmt, stmtAt, vote, vidx, lst, held, seen, lateSet, rcut, racc, rref, aqDropped>>

\* An author injects a fact, possibly long after its author time
Inject(f) ==
  /\ f \notin created
  /\ AT[f] <= now
  /\ created' = created \cup {f}
  /\ lateSet' = IF Closed(f) THEN lateSet \cup {f} ELSE lateSet
  /\ UNCHANGED <<now, nstmt, stmtAt, vote, vidx, lst, held, seen, rcut, racc, rref, aqDropped>>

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
  /\ UNCHANGED <<now, created, held, seen, lateSet, rcut, racc, rref, aqDropped>>

Hold(f) ==
  /\ f \in created \ held
  /\ held' = held \cup {f}
  /\ Evaluate(seen, held \cup {f})
  /\ UNCHANGED <<now, created, nstmt, stmtAt, vote, vidx, lst, seen, lateSet>>

See(s) ==
  /\ seen[s] < nstmt[s]
  /\ seen' = [seen EXCEPT ![s] = seen[s] + 1]
  /\ Evaluate([seen EXCEPT ![s] = seen[s] + 1], held)
  /\ UNCHANGED <<now, created, nstmt, stmtAt, vote, vidx, lst, held, lateSet>>

AQNext ==
  /\ mode = "aq"
  /\ prevFT' = FTNow
  /\ \/ Tick
     \/ \E f \in Facts : Inject(f)
     \/ \E s \in Honest, L \in SUBSET created : Sign(s, L)
     \/ \E s \in Byz, L \in SUBSET Facts : Sign(s, L)
     \/ \E f \in Facts : Hold(f)
     \/ \E s \in Signers : See(s)
  /\ UNCHANGED <<mode, absVars>>

\* ---------------------------------------------------------------------------------------------
\* Mode "abs": an adversarial verifier per segment

\* Segment 2 exists once the rotation is applied; segment 1 then ends at Rot
Live == IF applied THEN Segs ELSE {1}
Range(s) == IF s = 1 THEN {f \in AFacts : applied => AAT[f] <= Rot} ELSE {f \in AFacts : AAT[f] > Rot}
Until(s) == IF s = 1 /\ applied THEN Rot ELSE AMax
Ceiling(s) == Min(acut, Until(s))

\* The authority domain's cut moves up; the rotation applies once the cut reaches its author time
AuthorityFinal(t) ==
  /\ t > acut
  /\ acut' = t
  /\ applied' = (t >= Rot)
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

Next == (AQNext \/ AbsNext) /\ wt' = wt

\* ---------------------------------------------------------------------------------------------
\* What the chains decide, whatever this replica holds
GlobalAccepted(f) == Wt({s \in Signers : vote[s][f] = "accept"}) >= Q
\* What another replica may decide: the honest votes as they stand (or will), and each Byz vote either way
ElsewhereAccepted(f) == Wt({s \in Honest : vote[s][f] = "accept"}) + Wt(Byz) >= Q
ElsewhereRefused(f) == Wt({s \in Honest : vote[s][f] = "veto"}) + Wt(Byz) >= R

TypeOK ==
  /\ mode \in {"aq", "abs"}
  /\ wt \in Weightings
  /\ now \in 1..Tmax
  /\ created \subseteq Facts
  /\ \A s \in Signers : nstmt[s] \in 0..Tmax /\ seen[s] \in 0..nstmt[s]
  /\ \A s \in Signers, f \in Facts : vote[s][f] \in Votes /\ vidx[s][f] \in 0..Tmax /\ lst[s][f] \in 0..Tmax
  /\ held \subseteq created
  /\ prevFT \in 0..Tmax
  /\ rcut \in 0..Tmax /\ racc \subseteq held /\ rref \subseteq held
  /\ acut \in 0..AMax /\ aheld \subseteq AFacts
  /\ \A s \in Segs : cut[s] \in 0..AMax /\ acc[s] \subseteq AFacts /\ ref[s] \subseteq AFacts

\* The cut never moves back: the guard keeps each abs segment's cut where it was or higher, and the
\* anchor-quorum replica's cut never falls (so a cut once reached may be kept: the ratchet changes nothing)
CutMonotone == (\A s \in Segs : cut[s] = maxCut[s]) /\ FTNow >= prevFT
\* abs: a refused fact stays refused and is never accepted
RefusedStaysRefused == \A s \in Segs : everRef[s] \subseteq ref[s] /\ acc[s] \cap ref[s] = {} /\ \A t \in Segs : acc[s] \cap ref[t] = {}
\* abs: only held facts are decided
DecidedHeld == \A s \in Segs : acc[s] \cup ref[s] \subseteq aheld
\* abs: a segment's cut stays behind the authority domain's cut
BehindAuthority == \A s \in Segs : cut[s] <= acut
\* abs: the rotation applies only behind the authority cut, and every decision stands in the
\* segment whose binding governs its fact's time (none was made by the old binding past the rotation)
RotationBehindCut == applied => acut >= Rot
DecidedInGoverningSegment == \A s \in Segs : acc[s] \cup ref[s] \subseteq Range(s)

\* aq: what AnchorFinality.tla checks of the replica's view. No fact is accepted on one replica and
\* refused on another: this one against any other, or two others
DecisionAgreement == \A f \in Facts :
  /\ ~(Accepted(f, seen) /\ ElsewhereRefused(f))
  /\ ~(Refused(f, seen) /\ ElsewhereAccepted(f))
  /\ ~(ElsewhereAccepted(f) /\ ElsewhereRefused(f))
\* aq: a final cut never changes: whatever statements come later, a fact at or before it stays
\* decided here, and one not accepted here is accepted nowhere
FinalStable == \A f \in Facts : AT[f] <= FTNow => ((Accepted(f, seen) <=> GlobalAccepted(f)) /\ (~Accepted(f, seen) => ~ElsewhereAccepted(f)))
\* aq: the final prefix is held: every accepted fact at or before the cut is here
FinalHeld == \A f \in Facts : (AT[f] <= FTNow /\ Accepted(f, seen)) => f \in held
\* aq: a fact injected after R signers closed its window is accepted on no replica
BoundedBackdating == \A f \in lateSet : ~ElsewhereAccepted(f)
\* aq: the refinement. The guard never dropped an anchor-quorum proposal (its cut never moved back
\* and no decision changed), and the record is the replica's view: its cut, and the held facts the
\* view accepts and refuses. So every property above holds of the record
RecordIsView ==
  /\ ~aqDropped
  /\ rcut = FTNow
  /\ racc = {f \in held : Accepted(f, seen)}
  /\ rref = {f \in held : Refused(f, seen)}
====
