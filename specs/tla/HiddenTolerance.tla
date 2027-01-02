---- MODULE HiddenTolerance ----
\* What the log shows of how much somebody wants withstood (docs/PRIVATE_COMPUTE.md §12.8; `offered` of rust/private/runs/src/shape.rs, `ask_drawn` of rust/private/groups-program/src/drawn.rs, `askingFor` of
\* packages/derivations/src/split/offers.ts). Two people want different things and do the same in the same log: their groups have the same risk. `seen` is all that anybody reads of each. If one offer is the first that is enough for both, nobody
\* may tell them apart by it.
\*
\* What is seen of a request has its shape and its number of tries in it. So have the count of those who compute, the size of the dealing and the traffic, and none of them says more than these two.
\*
\* Without one of these an invariant fails:
\*   -any         Only FALSE       the program takes every tolerance, and people ask for theirs                                          Alike
\*   -tries       Tries FALSE      the program doesn't look at how often they want it tried again                                         Alike
\*   -refused     Looks FALSE      a device asks for what its person wants, and for an offer once that is refused                         Alike
\*   -after       Before FALSE     a device compares the risk once it sees the group, and deals to no group that is too bad               Alike
\*   -less        Enough FALSE     a device takes the smallest offer                                                                      AsMuchAsWanted
\* And with the rules as they are:
\*   -reaches     two who want different things both deal                                                                                 NeverBoth
EXTENDS Naturals, Sequences

CONSTANTS Offers, Most, Risks, Only, Tries, Looks, Before, Enough

VARIABLES
  wish,     \* of each person: how many colluders, how many more tries, and the highest risk they accept
  step,
  asked,    \* whether they asked at all. Who didn't left nothing behind
  seen

vars == <<wish, step, asked, seen>>
People == {1, 2}
\* The domain draws no group with more risk than Bound
Bound == Risks

Least(S) == CHOOSE x \in S : \A y \in S : x <= y
Fits(c) == {o \in Offers : o >= c}
First(c) == Least(Fits(c))
Shape(p) == IF ~Only THEN wish[p].c ELSE IF Enough THEN First(wish[p].c) ELSE Least(Offers)
Again(p) == IF Tries THEN 1 ELSE wish[p].tries

Init ==
  /\ wish \in [People -> [c : 1..Most, tries : 1..2, risk : 1..Risks]]
  \* Each could take an offer, and it is the same one
  /\ \A p \in People : Fits(wish[p].c) # {}
  /\ First(wish[1].c) = First(wish[2].c)
  /\ step = "ask"
  /\ asked = [p \in People |-> FALSE]
  /\ seen = [p \in People |-> <<>>]

WantsTo(p) == Before => wish[p].risk >= Bound
Refused(p) == IF ~Looks /\ wish[p].c \notin Offers THEN <<<<"refused", wish[p].c, Again(p)>>>> ELSE <<>>
Ask ==
  /\ step = "ask"
  /\ asked' = [p \in People |-> WantsTo(p)]
  /\ seen' = [p \in People |-> IF WantsTo(p) THEN Refused(p) \o <<<<"asked", Shape(p), Again(p)>>>> ELSE <<>>]
  /\ step' = "draw"
  /\ UNCHANGED wish
\* Anybody can work out the risk of a group that was drawn
Draw(r) ==
  /\ step = "draw"
  /\ seen' = [p \in People |-> IF asked[p] THEN Append(seen[p], <<"drawn", Shape(p), r>>) ELSE seen[p]]
  /\ step' = "deal"
  /\ UNCHANGED <<wish, asked>>
Deal(r) ==
  /\ step = "deal"
  /\ \A p \in People : asked[p] => seen[p][Len(seen[p])][3] = r
  /\ seen' = [p \in People |-> IF asked[p] /\ (Before \/ r <= wish[p].risk) THEN Append(seen[p], <<"dealt", Shape(p), Again(p)>>) ELSE seen[p]]
  /\ step' = "over"
  /\ UNCHANGED <<wish, asked>>

Next == Ask \/ \E r \in 1..Bound : Draw(r) \/ Deal(r)

Dealt(p) == Len(seen[p]) > 0 /\ seen[p][Len(seen[p])][1] = "dealt"

TypeOK == step \in {"ask", "draw", "deal", "over"} /\ \A p \in People : asked[p] \in BOOLEAN /\ Len(seen[p]) <= 4
Alike == asked[1] /\ asked[2] => seen[1] = seen[2]
AsMuchAsWanted == \A p \in People : asked[p] => Shape(p) >= wish[p].c
\* Nobody's data goes to a group with more risk than they accept
NoMoreRisk == \A p \in People : Dealt(p) => seen[p][Len(seen[p]) - 1][3] <= wish[p].risk
NeverBoth == ~(Dealt(1) /\ Dealt(2) /\ wish[1].c # wish[2].c)
====
