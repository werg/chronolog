---- MODULE OrderedRules ----
\* Bounded model of a log whose rules have an order of their own (docs/ONE_TREE.md, "Who orders the rules").
\* Whoever orders the rules puts changes in batches. A change was dated by its author, and may reach the orderer
\* late. It counts from its POSITION on: its own date, but never before the end of the batch below and never
\* before a change that stands ahead of it. So positions go up along the chain, everybody finds the same ones, and a
\* batch dated T says that no change will ever have a position at or before T again.
\* A branch whose entries stay in their authors' order judges an entry by the changes with positions up to the
\* entry's date. It is final only up to where the rules are closed: `shown` is what it has said. A branch with an
\* orderer of its own names a closed position for each of its batches (`named`), and never an earlier one than that
\* of a change it holds which touches what it orders.
\* An orderer who stays away is replaced by a step of the log's signers, which their keys prove and no batch has to
\* hold. It names the batch that the new orderer goes on from. A signer who says yes holds none after that one, and
\* takes none of the former orderer's any more. So no batch falls away that more than half of the signers hold
\* (`Final`). One that fewer hold can, and whoever went by it takes that back and says so (`tookBack`).
\* Change 1 lets a member in, change 2 removes them again.
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS Tmax

Changes == {1, 2}
Times == 1..Tmax
Signers == {1, 2, 3}

VARIABLES
  dated,    \* When each change says it was made (0: not made yet)
  chain,    \* The first orderer's batches: the changes each places, in order, and its time
  signer,   \* How many of these each signer holds, and whether they said yes to the step
  asked,    \* The batch that the step names, once somebody asks for it (0: the start)
  step,     \* When the step was made (0: it wasn't)
  after,    \* The new orderer's batches
  holds,    \* What the branch's device holds: batches of the first orderer, the step, batches of the new one
  shown,    \* What the branch has said of the member's entry of each date
  named,    \* The last position a batch of an ordered branch names, what it found there, and whether the removal was in the rules
  tookBack  \* Whether this device said that something fell away

vars == <<dated, chain, signer, asked, step, after, holds, shown, named, tookBack>>
NotAsked == 9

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

\* The rules as whoever holds this goes by them
Kept(n) == SubSeq(chain, 1, n)
Counts(n, s, m) ==
  IF s /\ n >= asked THEN Kept(asked) \o SubSeq(after, 1, m) ELSE Kept(n)
Rules == Counts(holds.old, holds.step, holds.new)
Whole == Counts(Len(chain), step > 0, Len(after))

\* More than half of the signers hold it
Final == {n \in 1..Len(chain) : Cardinality({s \in Signers : signer[s].holds >= n}) >= 2}

Init ==
  /\ dated = [x \in Changes |-> 0]
  /\ chain = <<>>
  /\ signer = [s \in Signers |-> [holds |-> 0, yes |-> FALSE]]
  /\ asked = NotAsked
  /\ step = 0
  /\ after = <<>>
  /\ holds = [old |-> 0, step |-> FALSE, new |-> 0]
  /\ shown = [t \in Times |-> "open"]
  /\ named = [at |-> 0, found |-> "none", gone |-> FALSE]
  /\ tookBack = FALSE

\* Somebody makes a change. Whoever removes the member knows of them
Make(x, t) ==
  /\ dated[x] = 0
  /\ x = 2 => dated[1] > 0 /\ t > dated[1]
  /\ dated' = [dated EXCEPT ![x] = t]
  /\ UNCHANGED <<chain, signer, asked, step, after, holds, shown, named, tookBack>>

Lists == {<<>>, <<1>>, <<2>>, <<1, 2>>}
CanFollow(c, ids, t) ==
  /\ t > Closed(c)
  /\ \A k \in 1..Len(ids) : dated[ids[k]] > 0 /\ dated[ids[k]] <= t /\ ids[k] \notin Placed(c)
  /\ (Len(ids) > 0 /\ ids[1] = 2) => 1 \in Placed(c)
\* The first orderer goes on whether they were replaced or not
Order(ids, t) ==
  /\ Len(chain) < 2
  /\ CanFollow(chain, ids, t)
  /\ chain' = Append(chain, [ids |-> ids, at |-> t])
  /\ UNCHANGED <<dated, signer, asked, step, after, holds, shown, named, tookBack>>

\* Of signers who are in the same place the first goes on: which of them it is makes no difference
GoesFirst(s) == \A r \in Signers : r < s => signer[r] # signer[s]
Hear(s) ==
  /\ GoesFirst(s)
  /\ signer[s].holds < Len(chain)
  /\ ~signer[s].yes
  /\ signer' = [signer EXCEPT ![s].holds = @ + 1]
  /\ UNCHANGED <<dated, chain, asked, step, after, holds, shown, named, tookBack>>
\* Whoever asks names the last batch they hold
Ask(s) ==
  /\ GoesFirst(s)
  /\ asked = NotAsked
  /\ asked' = signer[s].holds
  /\ signer' = [signer EXCEPT ![s].yes = TRUE]
  /\ UNCHANGED <<dated, chain, step, after, holds, shown, named, tookBack>>
Yes(s, t) ==
  /\ GoesFirst(s)
  /\ asked # NotAsked
  /\ step = 0
  /\ ~signer[s].yes
  /\ signer[s].holds <= asked
  /\ t > Closed(Kept(asked))
  /\ signer' = [signer EXCEPT ![s].yes = TRUE]
  /\ step' = t
  /\ UNCHANGED <<dated, chain, asked, after, holds, shown, named, tookBack>>

\* The new orderer goes on from the batch that the step names, and its first batch is later than the step
Follow(ids, t) ==
  /\ step > 0
  /\ Len(after) < 2
  /\ t >= step
  /\ CanFollow(Kept(asked) \o after, ids, t)
  /\ after' = Append(after, [ids |-> ids, at |-> t])
  /\ UNCHANGED <<dated, chain, signer, asked, step, holds, shown, named, tookBack>>

\* The device takes the next batch, or the step
Goes(now) ==
  LET rules == Counts(now.old, now.step, now.new)
      back == Closed(rules) < Closed(Rules)
      stay == Closed(Kept(asked))
  IN /\ holds' = now
     /\ shown' = [t \in Times |-> IF back /\ t > stay THEN "open" ELSE shown[t]]
     /\ named' = IF back /\ named.at > stay THEN [at |-> stay, found |-> "none", gone |-> FALSE] ELSE named
     /\ tookBack' = (tookBack \/ back)
     /\ UNCHANGED <<dated, chain, signer, asked, step, after>>
Take ==
  \/ holds.old < Len(chain) /\ ~(holds.step /\ holds.old >= asked) /\ Goes([holds EXCEPT !.old = @ + 1])
  \/ step > 0 /\ ~holds.step /\ Goes([holds EXCEPT !.step = TRUE])
  \/ holds.step /\ holds.new < Len(after) /\ Goes([holds EXCEPT !.new = @ + 1])

\* The branch closes past one date after the other, which takes rules that are closed there
Close(t) ==
  /\ t <= Closed(Rules)
  /\ shown[t] = "open"
  /\ \A u \in 1..(t - 1) : shown[u] # "open"
  /\ shown' = [shown EXCEPT ![t] = IF Member(Rules, t) THEN "counts" ELSE "refused"]
  /\ UNCHANGED <<dated, chain, signer, asked, step, after, holds, named, tookBack>>

\* A batch of the ordered branch, with an entry of the member in it. Both changes touch them
Name(t) ==
  /\ t <= Closed(Rules)
  /\ t >= named.at
  /\ \A x \in Placed(Rules) : t >= PositionOf(Rules, x)
  /\ named' = [at |-> t, found |-> IF Member(Rules, t) THEN "in" ELSE "out", gone |-> 2 \in Placed(Rules)]
  /\ UNCHANGED <<dated, chain, signer, asked, step, after, holds, shown, tookBack>>

Next ==
  \/ \E x \in Changes : \E t \in Times : Make(x, t)
  \/ \E ids \in Lists : \E t \in Times : Order(ids, t) \/ Follow(ids, t)
  \/ \E s \in Signers : Hear(s) \/ Ask(s) \/ \E t \in Times : Yes(s, t)
  \/ Take
  \/ \E t \in Times : Close(t) \/ Name(t)

TypeOK == Len(chain) \in 0..2 /\ Len(after) \in 0..2 /\ Closed(Whole) \in 0..Tmax

\* (1) What a branch said stays so, whatever anybody places later, unless this device says that it fell away
NoFlip == \A t \in Times : shown[t] = "open" \/ shown[t] = (IF Member(Rules, t) THEN "counts" ELSE "refused")
\* (2) So does what a batch of an ordered branch was judged by
NamedStays == named.found = "none" \/ named.found = (IF Member(Rules, named.at) THEN "in" ELSE "out")
\* (3) Nothing gets into a branch by a right that the rules had taken when its batch was made
NoOldRules == named.found = "in" => ~named.gone
\* (4) Positions go up along the chain, and none lies past its batch
UpwardsIn(c) == \A i \in 1..Len(c) : \A k \in 1..Len(c[i].ids) :
  /\ Position(c, i, k) <= c[i].at
  /\ i > 1 => Position(c, i, k) > c[i - 1].at
  /\ k > 1 => Position(c, i, k) >= Position(c, i, k - 1)
Upwards == UpwardsIn(chain) /\ UpwardsIn(Whole)
\* (5) Nobody who was let in waits for the batch: what they write from the change's own date on counts, unless the
\*     rules had been closed past that date before
FromItsDate == 1 \in Placed(Whole) =>
  \A t \in Times : (t >= dated[1] /\ ~In(Whole, 2, t) /\ \A i \in 1..Len(Whole) : (Whole[i].at >= dated[1] /\ i < Len(Whole)) => 1 \in Placed(SubSeq(Whole, 1, i))) => Member(Whole, t)
\* (6) A removal counts from the next position after the last closed one at the latest
RemovalCounts == 2 \in Placed(Whole) => ~Member(Whole, Closed(Whole))
\* (7) One orderer for each stretch: whoever knows of the step holds a beginning of the one chain that counts
OneOrderer == holds.step =>
  /\ Len(Rules) <= Len(Whole)
  /\ Rules = SubSeq(Whole, 1, Len(Rules))
\* (8) What is final stays, whoever is replaced
FinalStays == step > 0 => \A n \in Final : n <= asked
\* (9) Nothing falls away in silence, and only what the step leaves out
OnlyTheStep == tookBack <=> holds.step /\ holds.old > asked
====
