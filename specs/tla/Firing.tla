---- MODULE Firing ----
\* Standing tasks as the program `tasks` folds them (rust/private/tasks-program): when a slot acts, and what becomes of one that nobody did.
\* A task has two seats, 0 and 1. Slot n is due at First + n * Every, and is seat 1's from Grace later on.
\*
\* t is the date of the entries that are folded now, and not the time anywhere. A log folds them by their dates, whatever order they came in. So a seat whose clock is off is one whose entry comes at another t than it should, and
\* here each entry may come at any t, from either seat. Seats are corrupt: they write anything, or nothing.
\*
\* A changed task is another one: the old one ends, and task 2, which has the same slots, begins in the same write.
\*
\* Two halves, each with its own configuration, since nothing in one is asked by the other:
\*   Firing          acts, the end and the change
\*   Firing-beats    beats, questions and answers, for one task
\* Not in here: what a leaf says, announcing and stopping, rows that change, and entries that come after the log is final.
\*
\* Without one of these an invariant fails:
\*   -again          RowKey FALSE       no row for (task, slot), so nothing says that it acted               ActsOnce
\*   -arrival        TurnByTime FALSE   the turn is whose entry comes first                                  InTurn
\*   -noend          Ends FALSE         an ended task goes on                                                NothingAfterTheEnd
\*   -changed        Ends FALSE         and then the changed one does what the old one did                   OneDeed
\*   -overwritten    AsksInTime FALSE   asked for a beat that gives way to a later one before the answer      NobodyRobbed
EXTENDS Naturals, FiniteSets

CONSTANTS LastSlot, First, Every, Grace, Late, Beat, Answer, Kept, MaxTime, Acting, Asking, RowKey, TurnByTime, Ends, AsksInTime

VARIABLES
  t,        \* the date of what is folded
  ended,    \* <<k, at>>: task k was ended
  began,    \* <<k, at>>: task k was begun
  deeds,    \* <<k, n, s, at>>: seat s acted for slot n of task k
  wrote,    \* <<s, p, c>>: seat s wrote its beat of period p. c: 2 if the slot's leaf is in it, 1 if not
  asked,    \* <<n, s, until>>: seat s was asked for slot n
  shown,    \* <<n, s>>: and has shown it
  missed    \* for each seat, as the program counts it

vars == <<t, ended, began, deeds, wrote, asked, shown, missed>>

Seats == {0, 1}
Slots == 0..LastSlot
Due(n) == First + n * Every
Turn(n, at) == IF at < Due(n) + Grace THEN 0 ELSE 1
Period(at) == at \div Beat
\* In whose beat the leaf of a slot stands: that of the period in which the seat's turn begins
Place(n, s) == Period(Due(n) + s * Grace)

Init ==
  /\ t = 0 /\ ended = {} /\ began = {<<1, 0>>} /\ deeds = {}
  /\ wrote = {} /\ asked = {} /\ shown = {} /\ missed = [s \in Seats |-> 0]

Tick == t < MaxTime /\ t' = t + 1 /\ UNCHANGED <<ended, began, deeds, wrote, asked, shown, missed>>

\* ---- Acts ----

IsEnded(k) == \E e \in ended : e[1] = k
\* What is due at the very moment in which the new task begins is the old one's
Has(k, n) == \E b \in began : b[1] = k /\ b[2] < Due(n)
HasActed(k, n) == \E d \in deeds : d[1] = k /\ d[2] = n

Act(k, n, s) ==
  /\ Acting /\ Has(k, n) /\ (Ends => ~IsEnded(k))
  /\ Due(n) <= t /\ t < Due(n) + Late
  /\ (TurnByTime => s = Turn(n, t))
  /\ (RowKey => ~HasActed(k, n))
  /\ deeds' = deeds \cup {<<k, n, s, t>>}
  /\ UNCHANGED <<t, ended, began, wrote, asked, shown, missed>>
End ==
  /\ Acting /\ ~IsEnded(1)
  /\ ended' = ended \cup {<<1, t>>}
  /\ UNCHANGED <<t, began, deeds, wrote, asked, shown, missed>>
Change ==
  /\ Acting /\ ~IsEnded(1)
  /\ ended' = ended \cup {<<1, t>>} /\ began' = began \cup {<<2, t>>}
  /\ UNCHANGED <<t, deeds, wrote, asked, shown, missed>>

\* ---- Beats and questions ----

Wrote(s, p) == \E w \in wrote : w[1] = s /\ w[2] = p
HasLeaf(s, p) == <<s, p, 2>> \in wrote
\* A seat's beats are kept by their period mod Kept, so a later one takes the place of this one
IsKept(s, p) == ~\E w \in wrote : w[1] = s /\ w[2] > p /\ w[2] % Kept = p % Kept
WasAsked(n, s) == \E a \in asked : a[1] = n /\ a[2] = s

\* Once, in the period after it. Beats that share no place with one that somebody is asked for make no difference, so they aren't written here
Write(s, p, c) ==
  /\ Asking /\ Period(t) = p + 1 /\ ~Wrote(s, p)
  /\ \E n \in Slots : p = Place(n, s) \/ (p = Place(n, s) + Kept /\ c = 1)
  /\ wrote' = wrote \cup {<<s, p, c>>}
  /\ UNCHANGED <<t, ended, began, deeds, asked, shown, missed>>
MayAsk(n, s) ==
  /\ Period(t) >= Place(n, s) + 2
  /\ (AsksInTime => Period(t + Answer) <= Place(n, 0) + Kept)
\* Seat 1 only if seat 0 wrote nothing: else it had no reason to run
Ask(n, s) ==
  /\ Asking /\ ~WasAsked(n, s) /\ MayAsk(n, s)
  /\ (s = 1 => ~Wrote(0, Place(n, 0)))
  /\ asked' = asked \cup {<<n, s, t + Answer>>} /\ missed' = [missed EXCEPT ![s] = @ + 1]
  /\ UNCHANGED <<t, ended, began, deeds, wrote, shown>>
\* With a proof that leads to the root of the beat that is kept
Reply(n, s) ==
  /\ Asking /\ <<n, s>> \notin shown /\ (\E a \in asked : a[1] = n /\ a[2] = s /\ t <= a[3])
  /\ HasLeaf(s, Place(n, s)) /\ IsKept(s, Place(n, s))
  /\ shown' = shown \cup {<<n, s>>} /\ missed' = [missed EXCEPT ![s] = @ - 1]
  /\ UNCHANGED <<t, ended, began, deeds, wrote, asked>>

Next ==
  \/ Tick \/ End \/ Change
  \/ \E k \in {1, 2} : \E n \in Slots : \E s \in Seats : Act(k, n, s)
  \/ \E s \in Seats : \E p \in 0..MaxTime : \E c \in {1, 2} : Write(s, p, c)
  \/ \E n \in Slots : \E s \in Seats : Ask(n, s) \/ Reply(n, s)

TypeOK ==
  /\ t \in 0..MaxTime /\ missed \in [Seats -> 0..(LastSlot + 1)]
  /\ \A d \in deeds : d[1] \in {1, 2} /\ d[2] \in Slots /\ d[3] \in Seats /\ d[4] <= t
  /\ \A k \in shown : WasAsked(k[1], k[2])

\* Each slot acts once at most, whoever asks for it and however often.
ActsOnce == \A d, e \in deeds : (d[1] = e[1] /\ d[2] = e[2]) => d = e
\* By the seat whose turn it is at its date, for everybody who folds it.
InTurn == \A d \in deeds : d[3] = Turn(d[2], d[4])
InTime == \A d \in deeds : Due(d[2]) <= d[4] /\ d[4] < Due(d[2]) + Late
NothingAfterTheEnd == \A d \in deeds : \A e \in ended : d[1] = e[1] => d[4] <= e[2]
\* Nor do a task and what it was changed into both do what was due at one time.
OneDeed == \A d, e \in deeds : d[2] = e[2] => d[1] = e[1]

\* Whoever was asked has shown the leaf in its beat, or it is counted as missed. It needs nobody who notices the silence.
FiredOrMissed ==
  /\ \A k \in shown : HasLeaf(k[2], Place(k[1], k[2]))
  /\ \A s \in Seats : missed[s] = Cardinality({a \in asked : a[2] = s /\ <<a[1], s>> \notin shown})
\* And there is a time at which one can ask about each slot.
CanBeAsked == \A n \in Slots : (Asking /\ Period(t) = Place(n, 0) + 2) => MayAsk(n, 0)
\* Whoever wrote the leaf in time can show it as long as the question stands, whatever anybody does.
NobodyRobbed == \A a \in asked : (t <= a[3] /\ HasLeaf(a[2], Place(a[1], a[2]))) => IsKept(a[2], Place(a[1], a[2]))
====
