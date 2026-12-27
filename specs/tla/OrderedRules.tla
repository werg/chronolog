---- MODULE OrderedRules ----
\* Bounded model of a log whose rules have an order of their own (docs/ONE_TREE.md, "Who orders the rules").
\* Whoever orders the rules puts changes in batches. A change was dated by its author, and may reach the orderer
\* late. It counts from its POSITION on: its own date, but never before the end of the batch below and never
\* before a change that stands ahead of it. So positions go up along the chain, everybody finds the same ones, and a
\* batch dated T says that no change will ever have a position at or before T again.
\* A branch whose entries stay in their authors' order judges an entry by the changes with positions up to the
\* entry's date. It is final only up to where the rules are closed: `shown` is what it has said, and it never changes
\* (`NoFlip`). A branch with an orderer of its own names a closed position for each of its batches (`named`), and what
\* it was judged by there stays the same too (`NamedStays`).
\* Change 1 lets a member in, change 2 removes them again. Who may replace the orderer, and from which batch on, is
\* decided beside the order (SettledSequence, DeferredRotation).
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS Tmax

Changes == {1, 2}
Times == 1..Tmax

VARIABLES
  dated,  \* When each change says it was made (0: not made yet)
  chain,  \* The batches: the changes each places, in order, and its time
  shown,  \* What the branch has said of the member's entry of each date
  named   \* What a batch of an ordered branch found at the position it names (by position)

vars == <<dated, chain, shown, named>>

Max(a, b) == IF a > b THEN a ELSE b
Closed(c) == IF Len(c) = 0 THEN 0 ELSE c[Len(c)].at
Placed(c) == {x \in Changes : \E i \in 1..Len(c) : \E k \in 1..Len(c[i].ids) : c[i].ids[k] = x}

\* The position of the change that stands k-th in batch i: a batch holds two at most
First(c, i) == Max(dated[c[i].ids[1]], IF i = 1 THEN 1 ELSE c[i - 1].at + 1)
Position(c, i, k) == IF k = 1 THEN First(c, i) ELSE Max(dated[c[i].ids[2]], First(c, i))
PositionOf(c, x) ==
  LET s == CHOOSE s \in (1..Len(c)) \X (1..2) : s[2] <= Len(c[s[1]].ids) /\ c[s[1]].ids[s[2]] = x
  IN Position(c, s[1], s[2])

In(c, x, t) == x \in Placed(c) /\ PositionOf(c, x) <= t
\* Whether the member may write at t, as the rules in the chain say
Member(c, t) == In(c, 1, t) /\ ~In(c, 2, t)

Init ==
  /\ dated = [x \in Changes |-> 0]
  /\ chain = <<>>
  /\ shown = [t \in Times |-> "open"]
  /\ named = [t \in Times |-> "none"]

\* Somebody makes a change. Whoever removes the member knows of them
Make(x, t) ==
  /\ dated[x] = 0
  /\ x = 2 => dated[1] > 0 /\ t > dated[1]
  /\ dated' = [dated EXCEPT ![x] = t]
  /\ UNCHANGED <<chain, shown, named>>

Lists == {<<>>, <<1>>, <<2>>, <<1, 2>>}
Order(ids, t) ==
  /\ Len(chain) < 3
  /\ t > Closed(chain)
  /\ \A k \in 1..Len(ids) : dated[ids[k]] > 0 /\ dated[ids[k]] <= t /\ ids[k] \notin Placed(chain)
  /\ (Len(ids) > 0 /\ ids[1] = 2) => 1 \in Placed(chain)
  /\ chain' = Append(chain, [ids |-> ids, at |-> t])
  /\ UNCHANGED <<dated, shown, named>>

\* The branch closes past t, which takes rules that are closed there
Close(t) ==
  /\ t <= Closed(chain)
  /\ shown[t] = "open"
  /\ shown' = [shown EXCEPT ![t] = IF Member(chain, t) THEN "counts" ELSE "refused"]
  /\ UNCHANGED <<dated, chain, named>>

Name(t) ==
  /\ t <= Closed(chain)
  /\ named[t] = "none"
  /\ named' = [named EXCEPT ![t] = IF Member(chain, t) THEN "in" ELSE "out"]
  /\ UNCHANGED <<dated, chain, shown>>

Next ==
  \/ \E x \in Changes : \E t \in Times : Make(x, t)
  \/ \E ids \in Lists : \E t \in Times : Order(ids, t)
  \/ \E t \in Times : Close(t) \/ Name(t)

TypeOK == Len(chain) \in 0..3 /\ Closed(chain) \in 0..Tmax

\* (1) What a branch said stays so, whatever the orderer places later
NoFlip == \A t \in Times : shown[t] = "open" \/ shown[t] = (IF Member(chain, t) THEN "counts" ELSE "refused")
\* (2) So does what a batch of an ordered branch was judged by
NamedStays == \A t \in Times : named[t] = "none" \/ named[t] = (IF Member(chain, t) THEN "in" ELSE "out")
\* (3) Positions go up along the chain, and none lies past its batch
Upwards == \A i \in 1..Len(chain) : \A k \in 1..Len(chain[i].ids) :
  /\ Position(chain, i, k) <= chain[i].at
  /\ i > 1 => Position(chain, i, k) > chain[i - 1].at
  /\ k > 1 => Position(chain, i, k) >= Position(chain, i, k - 1)
\* (4) Nobody who was let in waits for the batch: what they write from the change's own date on counts, unless the
\*     rules had been closed past that date before
FromItsDate == 1 \in Placed(chain) =>
  \A t \in Times : (t >= dated[1] /\ ~In(chain, 2, t) /\ \A i \in 1..Len(chain) : (chain[i].at >= dated[1] /\ i < Len(chain)) => 1 \in Placed(SubSeq(chain, 1, i))) => Member(chain, t)
\* (5) A removal counts from the next position after the last closed one at the latest
RemovalCounts == 2 \in Placed(chain) => ~Member(chain, Closed(chain))
====
