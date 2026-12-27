---- MODULE RootStep ----
\* Bounded model of a broken root program that a step of the log's signers replaces. From some place on the program says
\* anything, also no to everything. The step names the place it goes on from. The new program begins with the state as it
\* stands there and may mend it. What stood after that place it judges anew.
\* Entries are final where more than half of those who make them final hold them. These may be others than the signers.
\* A step may not name a place before the last final one. The signers can't see every vote, so those who vote agree to
\* the place: they say that they hold nothing after it, and take nothing of the broken program after it any more.
\* What `admit` wrote for an entry (`fees`) stays when its run is dropped. It is no more final than the entry: before
\* that is final, it can fall with it.
\* This describes the runner to come, not the code of today.
EXTENDS Naturals, Integers, Sequences, FiniteSets

CONSTANTS Places

Voters == {1, 2, 3}
NotAsked == 9

VARIABLES
  good,   \* The last place that the program judged as it should
  log,    \* The entries: a deposit that has to be refused ("false"), a proper one ("true"), a payment of 1 ("pay"), whether it was let in, and what came of it
  hold,   \* Up to which place each voter holds the entries as they were judged
  yes,    \* Which voters agreed to the step
  asked,  \* The place that the step names
  step,   \* Whether it is made
  mend,   \* What the new program took back from the state when it began
  told,   \* What was called final, and what the state was there, as other logs were shown it
  fees    \* For which entries the state has what `admit` wrote

vars == <<good, log, hold, yes, asked, step, mend, told, fees>>

Kinds == {"false", "true", "pay"}
Min(a, b) == IF a < b THEN a ELSE b
Worth(e) == IF e.out = "no" THEN 0 ELSE IF e.kind = "pay" THEN -1 ELSE 1
RECURSIVE Sum(_, _)
Sum(l, n) == IF n = 0 THEN 0 ELSE Sum(l, n - 1) + Worth(l[n])
\* What is there after n entries. The mending stands between the place that the step names and the next
Money(l, n, made, at, off) == Sum(l, n) - (IF made /\ n > at THEN off ELSE 0)
Now(n) == Money(log, n, step, asked, mend)

\* The topic below, which has the money, runs its own program all the time: it pays only what is there
Judge(kind, lets, money) == [kind |-> kind, door |-> lets, out |-> IF lets /\ (kind = "pay" => money > 0) THEN "in" ELSE "no"]
Right(kind) == kind # "false"
LetIn(l) == {i \in 1..Len(l) : l[i].door}

Final(h) == CHOOSE n \in 0..Places : /\ Cardinality({v \in Voters : h[v] >= n}) >= 2
                                      /\ \A m \in (n + 1)..Places : Cardinality({v \in Voters : h[v] >= m}) < 2
None == [out |-> "none", money |-> 0, fee |-> FALSE]
Tell(h, l, made, at, off) == [n \in 1..Places |-> IF told[n] = None /\ n <= Final(h) THEN [out |-> l[n].out, money |-> Money(l, n, made, at, off), fee |-> n \in fees] ELSE told[n]]

Init ==
  /\ good \in 0..(Places - 1)
  /\ log = <<>>
  /\ hold = [v \in Voters |-> 0]
  /\ yes = {}
  /\ asked = NotAsked
  /\ step = FALSE
  /\ mend = 0
  /\ told = [n \in 1..Places |-> None]
  /\ fees = {}

\* An entry comes. The broken program says what it likes
Write(kind, says) ==
  /\ Len(log) < Places
  /\ LET n == Len(log) + 1
         right == step \/ n <= good
         money == Sum(log, n - 1) - (IF step /\ n > asked THEN mend ELSE 0)
     IN /\ right => says = Right(kind)
        /\ log' = Append(log, Judge(kind, says, money))
        \* It stays if the topic below then says no
        /\ fees' = IF says THEN fees \cup {n} ELSE fees
  /\ UNCHANGED <<good, hold, yes, asked, step, mend, told>>

\* Of voters who are in the same place the first goes on
GoesFirst(v) == \A u \in Voters : u < v => ~(hold[u] = hold[v] /\ (u \in yes <=> v \in yes))
Vote(v) ==
  /\ GoesFirst(v)
  /\ hold[v] < Len(log)
  /\ v \in yes /\ ~step => hold[v] < asked
  /\ hold' = [hold EXCEPT ![v] = @ + 1]
  /\ told' = Tell(hold', log, step, asked, mend)
  /\ UNCHANGED <<good, log, yes, asked, step, mend, fees>>

\* The signers ask for the step. No program is asked, neither the broken one nor one above it
Ask(n) ==
  /\ asked = NotAsked
  /\ n \in good..Len(log)
  /\ asked' = n
  /\ UNCHANGED <<good, log, hold, yes, step, mend, told, fees>>
Agree(v) ==
  /\ GoesFirst(v)
  /\ asked # NotAsked
  /\ ~step
  /\ v \notin yes
  /\ hold[v] <= asked
  /\ yes' = yes \cup {v}
  /\ UNCHANGED <<good, log, hold, asked, step, mend, told, fees>>

RECURSIVE Again(_, _, _)
\* The entries after the place, judged by the new program one after the other
Again(l, n, off) ==
  IF n > Len(l) THEN l
  ELSE Again([l EXCEPT ![n] = Judge(l[n].kind, Right(l[n].kind), Sum(l, n - 1) - off)], n + 1, off)
Agreed == Cardinality(yes) >= 2
Step(off) ==
  /\ asked # NotAsked
  /\ ~step
  /\ Agreed
  /\ off \in {0, 1}
  /\ off <= Sum(log, asked)
  /\ step' = TRUE
  /\ mend' = off
  /\ log' = Again(log, asked + 1, off)
  \* A vote for what the broken program said after that place says nothing of what the new one says
  /\ hold' = [v \in Voters |-> Min(hold[v], asked)]
  /\ fees' = {n \in fees : n <= asked} \cup {n \in LetIn(log') : n > asked}
  /\ UNCHANGED <<good, yes, asked, told>>

Next ==
  \/ \E kind \in Kinds, says \in BOOLEAN : Write(kind, says)
  \/ \E v \in Voters : Vote(v) \/ Agree(v)
  \/ \E n \in 0..Places : Ask(n)
  \/ \E off \in {0, 1} : Step(off)

\* (1) What was called final stays, and so does what another log was shown
FinalStays == \A n \in 1..Places : told[n] # None => told[n].out = log[n].out /\ told[n].fee = (n \in fees)
ShownStays == \A n \in 1..Places : told[n] # None => told[n].money = Now(n)
\* (2) The broken program can't hinder its replacement: once enough have agreed, the step can be made
NotHindered == Agreed /\ ~step => ENABLED Step(0)
\* (3) After the step the new program judges: nothing after that place goes by the broken one
NewJudges == step => \A n \in (asked + 1)..Len(log) : log[n].kind = "false" => log[n].out = "no"
\* (4) Nobody ever paid what wasn't there
NoDebt == \A n \in 0..Len(log) : Now(n) >= 0
\* (5) What `admit` wrote is there for every entry that was let in, whatever came of its run, and for no other
FeesStay == fees = LetIn(log)
====
