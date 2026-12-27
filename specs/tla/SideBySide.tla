---- MODULE SideBySide ----
\* Bounded model of entries that run side by side, and of the fair share that the topic above them all counts.
\* An entry is let in at the root by its author's share, and then does one thing to the parts of the topics below. A
\* run notes what it read and how, what it put in place, and what it added. A device may run an entry ahead, on
\* the state as it has it. When the entry's turn comes, that run counts if everything it read still gives the
\* same answer; else the entry runs again.
\* A share: each window of time has room for so many entries. The highest number for each person is the one with which
\* what was asked for in the window before the last would just have fitted. That is kept in classes, by size of use: how
\* many persons asked for so much. Who writes reads their own count, and only adds to the classes.
\* An entry may come late, up to one window. It then stands in its own window, and what stood after it is done again.
\*
\* What counts as use is what was asked for, also what the share refused. If only what was let in counted, a full window
\* with a low number would look as if everything had fitted: the highest number would hold again, and the load would jump up
\* in every other window for ever.
\* This describes the runner to come, not the code of today.
EXTENDS Naturals, Integers, Sequences, FiniteSets

CONSTANTS
  Persons,
  Deeds,     \* What entries do below the root
  Windows,
  Entries,   \* How many there are at most
  Rows,      \* Whether it begins with other rows than none as well
  Room, Top, \* What fits in a window, and the fixed highest number for one person. The least is 1
  Ahead,     \* Whether anything runs ahead
  Steady,    \* Whether everybody asks for as much in every window as in the one before
  Most       \* and for how much at most (else as many as there are entries)

VARIABLES
  start,  \* The rows at the beginning
  load,   \* What each person asks for in a window, if that is steady
  log,    \* The entries in the order that counts
  done,   \* How many of them count already on this device
  state,  \* What the device has
  outs,   \* What came of each
  runs,   \* What ran ahead, by the entry's own number
  now,    \* The window that it is
  told    \* What was said of each entry first, by its number: whether it was let in

vars == <<start, load, log, done, state, outs, runs, now, told>>

Uses == 1..Most
Starts == {<<0, 0, 0>>} \cup (IF Rows THEN {<<1, 0, 1>>, <<0, 1, 2>>, <<1, 1, 1>>} ELSE {})
X == <<"x", 0, 0>>
Y == <<"y", 0, 0>>
Sum == <<"sum", 0, 0>>
Used(p, w) == <<"used", p, w>>
Class(w, u) == <<"class", w, u>>
Parts == {X, Y, Sum} \cup {Used(p, w) : p \in Persons, w \in 1..Windows} \cup {Class(w, u) : w \in 1..Windows, u \in Uses}

Min(a, b) == IF a < b THEN a ELSE b
RECURSIVE Total(_, _, _, _)
\* What a window would have used, had nobody had more than c
Total(s, w, c, u) == IF u = 0 THEN 0 ELSE s[Class(w, u)] * Min(u, c) + Total(s, w, c, u - 1)
Share(s, w) ==
  IF w <= 2 THEN Top
  ELSE LET fits == {c \in 1..Top : Total(s, w - 2, c, Most) <= Room}
       IN IF fits = {} THEN 1 ELSE CHOOSE c \in fits : \A d \in fits : d <= c

\* A read is a part, a question about it and the answer. "is": the value itself. "below": whether it is below the limit
Limit == 2
Answer(s, q) ==
  CASE q[1] = "is" -> s[q[2]]
    [] q[1] = "below" -> IF s[q[2]] < Limit THEN 1 ELSE 0
    [] q[1] = "share" -> Share(s, q[2][2])
Is(s, p) == <<<<"is", p>>, s[p]>>
Nothing == [ok |-> TRUE, reads |-> {}, puts |-> {}, adds |-> {}]

\* The work, on the state as admission left it
Deed(s, d) ==
  CASE d = "none" -> Nothing
    [] d = "put" -> [Nothing EXCEPT !.puts = {<<X, 1>>}]
    [] d = "add" -> [Nothing EXCEPT !.adds = {<<Sum, 1>>}]
    [] d = "copy" -> [Nothing EXCEPT !.reads = {Is(s, X)}, !.puts = {<<Y, s[X]>>}]
    [] d = "take" -> [ok |-> s[X] = 1, reads |-> {Is(s, X)}, puts |-> IF s[X] = 1 THEN {<<X, 0>>} ELSE {}, adds |-> {}]
    \* Where it goes on reading depends on what it found
    [] d = "look" -> IF s[X] = 1 THEN [Nothing EXCEPT !.reads = {Is(s, X), Is(s, Y)}, !.puts = {<<Y, 1 - s[Y]>>}]
                     ELSE [Nothing EXCEPT !.reads = {Is(s, X)}, !.adds = {<<Sum, 1>>}]
    \* It adds to what everybody adds to, up to a limit, and asks only whether there is room
    [] d = "room" -> [ok |-> s[Sum] < Limit, reads |-> {<<<<"below", Sum>>, Answer(s, <<"below", Sum>>)>>}, puts |-> {},
                      adds |-> IF s[Sum] < Limit THEN {<<Sum, 1>>} ELSE {}]

\* One entry: let in by the share or not. It counts either way, and that stays whatever comes of the work
Run(s, e) ==
  LET u == s[Used(e.who, e.at)]
      cap == Share(s, e.at)
      asked == {Is(s, Used(e.who, e.at)), <<<<"share", Class(e.at, 1)>>, cap>>}
      counts == {<<Used(e.who, e.at), 1>>, <<Class(e.at, u + 1), 1>>} \cup (IF u = 0 THEN {} ELSE {<<Class(e.at, u), -1>>})
      work == Deed(s, e.deed)
  IN IF u >= cap THEN [out |-> "over", reads |-> asked, puts |-> {}, adds |-> counts]
     ELSE [out |-> IF work.ok THEN "in" ELSE "no", reads |-> asked \cup work.reads,
           puts |-> IF work.ok THEN work.puts ELSE {}, adds |-> counts \cup (IF work.ok THEN work.adds ELSE {})]

Commit(s, r) ==
  [p \in Parts |->
    IF \E x \in r.puts : x[1] = p THEN (CHOOSE x \in r.puts : x[1] = p)[2]
    ELSE IF \E x \in r.adds : x[1] = p THEN s[p] + (CHOOSE x \in r.adds : x[1] = p)[2]
    ELSE s[p]]
Holds(s, r) == \A x \in r.reads : Answer(s, x[1]) = x[2]

\* What one after the other gives
RECURSIVE Fold(_, _, _)
Fold(s, l, n) == IF n = 0 THEN s ELSE LET b == Fold(s, l, n - 1) IN Commit(b, Run(b, l[n]))
Out(l, n) == Run(Fold(start, l, n - 1), l[n]).out

NoRun == [out |-> "none", reads |-> {}, puts |-> {}, adds |-> {}]
Init ==
  /\ start \in {[p \in Parts |-> IF p = X THEN v[1] ELSE IF p = Y THEN v[2] ELSE IF p = Sum THEN v[3] ELSE 0] : v \in Starts}
  /\ load \in IF Steady THEN [Persons -> 1..Most] ELSE [Persons -> {0}]
  /\ log = <<>>
  /\ done = 0
  /\ state = start
  /\ outs = <<>>
  /\ runs = [i \in 1..Entries |-> NoRun]
  /\ now = 1
  /\ told = [i \in 1..Entries |-> "none"]

Asked(p, w) == Cardinality({i \in 1..Len(log) : log[i].who = p /\ log[i].at = w})
Full(w) == \A p \in Persons : Asked(p, w) = load[p]
\* An entry's own number. With a steady load it doesn't depend on when the entry came
Number(w, p) == IF Steady THEN (w - 1) * Cardinality(Persons) * Most + (p - 1) * Most + Asked(p, w) + 1 ELSE Len(log) + 1
\* A steady load comes person by person, each entry in its window or late, and each counts before the next comes
InTurn(w, p, k) ==
  /\ done = Len(log)
  /\ Asked(p, w) < load[p]
  /\ \A q \in Persons : q < p => Asked(q, w) = load[q]
  /\ k = Cardinality({i \in 1..Len(log) : log[i].at <= w})
\* An entry comes, in this window or late out of the one before, and may stand anywhere in its window
Arrive(w, p, d, k) ==
  /\ Len(log) < Entries
  /\ w \in {now, now - 1} \cap 1..Windows
  /\ k \in 0..Len(log)
  /\ \A i \in 1..Len(log) : IF i <= k THEN log[i].at <= w ELSE log[i].at >= w
  /\ Steady => InTurn(w, p, k)
  /\ log' = SubSeq(log, 1, k) \o <<[id |-> Number(w, p), at |-> w, who |-> p, deed |-> d]>> \o SubSeq(log, k + 1, Len(log))
  \* What stood after it is done again. What ran of that is kept, and looked at once more
  /\ done' = Min(done, k)
  /\ state' = Fold(start, log, Min(done, k))
  /\ outs' = SubSeq(outs, 1, Min(done, k))
  \* In its own window it may take the place of a later one of the same person
  /\ told' = [i \in 1..Entries |-> IF \E j \in (k + 1)..Len(log) : log[j].id = i /\ log[j].at = w THEN "none" ELSE told[i]]
  /\ UNCHANGED <<start, load, runs, now>>

RunAhead(i) ==
  /\ Ahead
  /\ i \in (done + 1)..Len(log)
  /\ runs[log[i].id] = NoRun
  /\ runs' = [runs EXCEPT ![log[i].id] = Run(state, log[i])]
  /\ UNCHANGED <<start, load, log, done, state, outs, now, told>>

Count ==
  /\ done < Len(log)
  /\ LET e == log[done + 1]
         ahead == runs[e.id]
         r == IF ahead # NoRun /\ Holds(state, ahead) THEN ahead ELSE Run(state, e)
         door == IF r.out = "over" THEN "over" ELSE "let in"
     IN /\ state' = Commit(state, r)
        /\ outs' = Append(outs, r.out)
        /\ told' = IF told[e.id] = "none" THEN [told EXCEPT ![e.id] = door] ELSE told
  /\ done' = done + 1
  /\ UNCHANGED <<start, load, log, runs, now>>

Tick ==
  /\ now < Windows
  /\ Steady => done = Len(log) /\ (now > 1 => Full(now - 1))
  /\ now' = now + 1
  /\ UNCHANGED <<start, load, log, done, state, outs, runs, told>>

Next ==
  \/ \E w \in 1..Windows, p \in Persons, d \in Deeds, k \in 0..Entries : Arrive(w, p, d, k)
  \/ \E i \in 1..Entries : RunAhead(i)
  \/ Count
  \/ Tick

\* (1) Whatever ran ahead, and when: the result is that of one after the other
AsOneByOne == state = Fold(start, log, done) /\ \A i \in 1..done : outs[i] = Out(log, i)
\* (2) Two entries of which neither changes an answer the other got, nor puts something where the other writes, go in either order. Both may
\*     add to the same part, also in the topics above them
Written(r) == {x[1] : x \in r.puts \cup r.adds}
Free(s, r, q) == /\ Holds(Commit(s, q), r)
                 /\ Holds(Commit(s, r), q)
                 /\ {x[1] : x \in r.puts} \cap Written(q) = {}
                 /\ {x[1] : x \in q.puts} \cap Written(r) = {}
EitherOrder == \A i \in 1..(Len(log) - 1) :
  LET s == Fold(start, log, i - 1)
      r == Run(s, log[i])
      q == Run(s, log[i + 1])
      one == Commit(s, r)
      other == Commit(s, q)
  IN log[i].at = log[i + 1].at /\ Free(s, r, q) =>
       /\ Commit(one, Run(one, log[i + 1])) = Commit(other, Run(other, log[i]))
       /\ Run(one, log[i + 1]).out = q.out
       /\ Run(other, log[i]).out = r.out
\* (3) The share puts nobody in a line: entries of two persons whose work shares nothing go in either order
ShareIsFree == \A i \in 1..(Len(log) - 1) :
  LET s == Fold(start, log, i - 1)
  IN log[i].at = log[i + 1].at /\ log[i].who # log[i + 1].who /\ (log[i].deed \in {"none", "add"}) /\ (log[i + 1].deed \in {"none", "add"})
       => Free(s, Run(s, log[i]), Run(s, log[i + 1]))
\* (4) A late entry in window n changes for nobody in window n + 1 whether they are let in
LateStays == \A i \in 1..done : LET t == told[log[i].id] IN t = (IF outs[i] = "over" THEN "over" ELSE "let in")
\* (5) With a steady load the share follows what was asked for: what is let in fits, unless everybody has only the least,
\*     and the highest number doesn't swing
LetIn(w) == Cardinality({i \in 1..done : log[i].at = w /\ outs[i] # "over"})
Follows == Steady /\ done = Len(log) => \A w \in 3..now : LetIn(w) <= Room \/ LetIn(w) <= Cardinality(Persons)
NoSwing == Steady /\ done = Len(log) => \A w \in 3..now : Share(state, w) = Share(state, 3)
====
