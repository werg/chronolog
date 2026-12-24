---- MODULE SettledSequence ----
\* Bounded model of a domain on the `settled-sequence` lane (docs/SOVEREIGN_DOMAINS.md sections 2, 3
\* and 7; packages/peer-session/src/sequence-runtime.ts). Two bindings name the members that certify
\* batches: binding 1 from the start, binding 2 from authority position R on. The members of a binding
\* certify at most one batch a height (their verifier's fault bound), but members rotated away may
\* certify any batch at any time after. A batch names facts, its time, the authority cut they fold under and
\* the batch below it. Its time is past that of the batch below, and at most W past its cut where it names facts. It settles,
\* of the facts it names, those dated at or before its time and not before the floor; the floor is W below the
\* latest time so far, and a held fact before it that never settled is refused.
\* One replica takes facts, authority cuts and batches in any order. Which binding judges a height
\* follows from the settled batch below it, never from what the replica happens to know: so the
\* batches it may settle are the same on every replica (`OneHistory`, `OnlyJudged`), and two replicas
\* differ only in how far they are. `rec` is what the replica has shown: it never changes (`NoFlip`).
\* Two batches of one binding at one height break the fault bound and stop the chain; that and the
\* position governance then names are tested, not modelled (sequence-runtime.test.ts).
EXTENDS Naturals, FiniteSets

CONSTANTS R, W, Tmax

Heights == {1, 2}
Bindings == {1, 2}
Slots == {<<h, b>> : h \in Heights, b \in Bindings}
\* Fact 1 may come late: it is dated at 1, fact 2 at 2
Facts == {1, 2}
AT == [f \in Facts |-> f]
Decisions == {"none", "final", "refused"}

VARIABLES
  cert,  \* The batch each binding certified at each height (at 0: none)
  height, \* The replica's settled height
  by,    \* Whose batch the replica settled at each height
  held,  \* The facts the replica holds
  cut,   \* The authority cut that is final at the replica
  rec    \* The decisions the replica has shown

vars == <<cert, height, by, held, cut, rec>>

Init ==
  /\ cert = [s \in Slots |-> [ids |-> {}, at |-> 0, auth |-> 0, prev |-> 0]]
  /\ height = 0
  /\ by = [h \in Heights |-> 0]
  /\ held = {}
  /\ cut = 0
  /\ rec = [f \in Facts |-> "none"]

Max(a, b) == IF a > b THEN a ELSE b
Below(t) == IF t > W THEN t - W ELSE 0

\* The binding in force over the batch binding p certified at height 1 (height 1 itself: the first)
InForce(h, p) == IF h = 1 THEN 1 ELSE IF cert[<<1, p>>].auth >= R THEN 2 ELSE 1
Judges(h, p, b) == b = InForce(h, p)

\* What the replica decides once it settled n heights by the bindings B, holding S
FloorAt(n, B) == IF n = 0 THEN 0 ELSE Below(cert[<<n, B[n]>>].at)
Settles(i, B, f) ==
  /\ f \in cert[<<i, B[i]>>].ids
  /\ AT[f] <= cert[<<i, B[i]>>].at
  /\ AT[f] >= FloorAt(i, B)
Dec(n, B, S, f) ==
  IF \E i \in Heights : i <= n /\ Settles(i, B, f) THEN "final"
  ELSE IF f \in S /\ AT[f] < FloorAt(n, B) THEN "refused"
  ELSE "none"
\* The first decision shown is kept, so one that would change it is caught
Shown(n, B, S) == [f \in Facts |-> IF rec[f] = "none" THEN Dec(n, B, S, f) ELSE rec[f]]

\* The members of b certify a batch over p's batch below: those in force, or those rotated away
Certify(h, b, p, I, a, t) ==
  /\ cert[<<h, b>>].at = 0
  /\ a <= t
  /\ I = {} \/ t <= a + W
  /\ IF h = 1 THEN p = 0 ELSE p # 0 /\ cert[<<1, p>>].at > 0 /\ t > cert[<<1, p>>].at /\ a >= cert[<<1, p>>].auth
  /\ Judges(h, p, b) \/ (h = 2 /\ b = 1)
  /\ cert' = [cert EXCEPT ![<<h, b>>] = [ids |-> I, at |-> t, auth |-> a, prev |-> p]]
  /\ UNCHANGED <<height, by, held, cut, rec>>

Take(f) ==
  /\ f \notin held
  /\ held' = held \cup {f}
  /\ rec' = Shown(height, by, held \cup {f})
  /\ UNCHANGED <<cert, height, by, cut>>

AuthorityFinal ==
  /\ cut < Tmax
  /\ cut' = cut + 1
  /\ UNCHANGED <<cert, height, by, held, rec>>

Settle(b) ==
  LET h == height + 1
      below == IF height = 0 THEN 0 ELSE by[1]
      next == [by EXCEPT ![h] = b]
  IN /\ height < 2
     /\ cert[<<h, b>>].at > 0
     /\ cert[<<h, b>>].prev = below
     /\ Judges(h, below, b)
     /\ cert[<<h, b>>].auth <= cut
     /\ cert[<<h, b>>].ids \subseteq held
     /\ height' = h
     /\ by' = next
     /\ rec' = Shown(h, next, held)
     /\ UNCHANGED <<cert, held, cut>>

Next ==
  \/ \E h \in Heights : \E b \in Bindings : \E p \in 0..2 : \E I \in SUBSET Facts : \E a \in 0..Tmax : \E t \in 1..Tmax : Certify(h, b, p, I, a, t)
  \/ \E f \in Facts : Take(f)
  \/ AuthorityFinal
  \/ \E b \in Bindings : Settle(b)

TypeOK ==
  /\ height \in 0..2
  /\ held \subseteq Facts
  /\ cut \in 0..Tmax
  /\ \A f \in Facts : rec[f] \in Decisions

\* (1) At each height one batch at most may settle, on any replica
OneHistory == \A h \in Heights : Cardinality({b \in Bindings : cert[<<h, b>>].at > 0 /\ Judges(h, cert[<<h, b>>].prev, b)}) <= 1
\* (2) The replica settled only batches of the binding the prefix puts in force, each over the one below
OnlyJudged == \A h \in Heights : h <= height => by[h] = InForce(h, by[1]) /\ (h = 2 => cert[<<2, by[2]>>].prev = by[1])
\* (3) A decision, once shown, never changes
NoFlip == \A f \in Facts : rec[f] = "none" \/ Dec(height, by, held, f) = rec[f]
\* (4) Only facts the replica holds settle, and only under an authority that is final here
HeldOnly == \A f \in Facts : Dec(height, by, held, f) = "final" => f \in held
UnderCut == \A h \in Heights : h <= height => cert[<<h, by[h]>>].auth <= cut
\* (5) No fact settles under an authority from longer ago than the window
NotLongAgo == \A f \in Facts : Dec(height, by, held, f) = "final" => AT[f] <= cut + W
====
