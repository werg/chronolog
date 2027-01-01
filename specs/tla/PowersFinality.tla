---- MODULE PowersFinality ----
\* Bounded model of docs/POWERS.md, section 3, "What is final": a ledger at g goes ahead of the authority of its log, and the
\* root may bind another program there, by its own rule and not by g's notice.
\* No code lets a domain in its authors' order be final ahead of the authority: one that its members order names a final cut of the
\* authority in each batch. So this is what whoever builds that has to keep, and why it isn't just a cut.
\* Dates are 1..Tmax. An act of the authority is dated by its author and may arrive late, but never at or before
\* `closed`. It holds from its date plus the wait of the rule by which it was decided, as that rule stood at its date.
\* There are two acts: a program is bound at g, by g or by the root, and g or the root decides to wait no more, which waits itself.
\* The entry of each date (a payment) is judged by the program that holds then. It is final once no act that may
\* still arrive can hold at its date: up to `Reach`.
\*
\* The text says that a domain may go ahead "only if every rule up to / waits". It doesn't say how far. Here it is as far
\* as the earliest act that could still come, and with a wait of 0 that is the cut of the authority itself.
\*   Looks "all"   every place on the way up, and decisions to wait less that don't hold yet       FinalStays holds
\*   -own          Looks "own"  only g's own notice, though the root has none                      FinalStays fails
\*   -text-next    Looks "now"  every place, by the waits in force at the cut. A shorter one that is already
\*                 decided holds soon after it, and lets an act in before the end of the longer one   FinalStays fails
\*   -reach        "all", and NeverAhead must fail: with waits the ledger does go ahead
\*
\* Left out: more than one act of each kind, a rule that is made or ended (a wait of 0 stands for a place without a rule, which so never
\* counts as waiting), rules about `govern` and `seal` apart from those about `bind`, and who decides (PowersRules).
\* Tmax leaves out what needs two waits one after the other.
EXTENDS Naturals

CONSTANTS Tmax, MaxWait, Looks

Places == {"/", "g"}
Dates == 1..Tmax
Nothing == [by |-> "-", at |-> 0]

VARIABLES
  waits,   \* how long the rule of each place waits at the start
  less,    \* the decision of a place to wait no more
  bind,    \* the decision to bind another program at g
  now, closed,
  shown    \* what was said of the entry of each date
vars == <<waits, less, bind, now, closed, shown>>

WaitAt(p, d) == IF less.by = p /\ d >= less.at + waits[p] THEN 0 ELSE waits[p]
HoldsFrom(act) == act.at + WaitAt(act.by, act.at)
Program(t) == IF bind # Nothing /\ t >= HoldsFrom(bind) THEN "new" ELSE "old"

\* The last date that no act still to come can reach
Least(S) == CHOOSE x \in S : \A y \in S : x <= y
Reach ==
  CASE Looks = "own" -> closed + WaitAt("g", closed)
    [] Looks = "now" -> closed + Least({WaitAt(p, closed) : p \in Places})
    [] OTHER -> Least({d + WaitAt(p, d) : p \in Places, d \in (closed + 1)..(closed + 1 + MaxWait)}) - 1

Init ==
  /\ waits \in [Places -> 0..MaxWait]
  /\ less = Nothing /\ bind = Nothing /\ now = 0 /\ closed = 0
  /\ shown = [t \in Dates |-> "open"]

Tick == now < Tmax /\ now' = now + 1 /\ UNCHANGED <<waits, less, bind, closed, shown>>
Close == closed < now /\ closed' = closed + 1 /\ UNCHANGED <<waits, less, bind, now, shown>>
WaitLess(p, d) ==
  /\ less = Nothing /\ waits[p] > 0
  /\ less' = [by |-> p, at |-> d]
  /\ UNCHANGED <<waits, bind, now, closed, shown>>
Bind(p, d) ==
  /\ bind = Nothing
  /\ bind' = [by |-> p, at |-> d]
  /\ UNCHANGED <<waits, less, now, closed, shown>>
\* One date after the other
Finish(t) ==
  /\ shown[t] = "open" /\ t <= now /\ t <= Reach
  /\ \A u \in 1..(t - 1) : shown[u] # "open"
  /\ shown' = [shown EXCEPT ![t] = Program(t)]
  /\ UNCHANGED <<waits, less, bind, now, closed>>

Next ==
  \/ Tick
  \/ Close
  \/ \E p \in Places : \E d \in (closed + 1)..now : WaitLess(p, d) \/ Bind(p, d)
  \/ \E t \in Dates : Finish(t)

TypeOK == closed <= now /\ now <= Tmax /\ less.at <= now /\ bind.at <= now
\* What was said of a payment is never said otherwise
FinalStays == \A t \in Dates : shown[t] = "open" \/ shown[t] = Program(t)
\* To be violated
NeverAhead == \A t \in Dates : shown[t] = "open" \/ t <= closed
====
