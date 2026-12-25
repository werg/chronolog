---- MODULE ThreadSchedule ----
\* The threads of the processes of a job (docs/THREADS.md): `packages/materializer/src/process-schedule.ts`, what it has beyond
\* `ProcessSchedule.tla`, where each process has one.
\*
\*   - The threads take the turns and wait. Their IDs are of the same numbers as the PIDs, and the first one's is the PID.
\*   - A new thread goes to the end of the queue and the one that started it goes on. The copy that a `fork` makes has only the
\*     thread that called, which is its first, and runs at once.
\*   - A thread waits at a word while that is 0. A wake is for those that have waited for longest, and puts them at the end
\*     of the queue in that order. A signal ends the wait of one of a process's threads: of the first, or the one that has for
\*     longest, or the one that it is for (`thread_interrupt`).
\*   - Whoever goes on from a wait makes its call again. It is `told` why the wait ended, or waits again. It does not look
\*     at the word again, so whoever is not told would miss the wake: that has to last over a step's end (`Cut`, `Rouse`).
\*   - The return of a thread, or `thread_exit`, ends the process if it was the last. The first may go before others. An exit ends all, and another program in its place all but one.
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS MaxThreads

T == 1..MaxThreads
VARIABLES
  next,
  of,       \* the process of a thread; 0: there is none
  status,   \* "none", "ready", "running", "waiting"
  ready,    \* those that may run, the next first
  waiting,  \* those that wait, the one that has for longest first
  running,  \* 0: none
  asks,     \* in a wait: "no", "word", "timed"
  told,     \* those whose wait was ended, which have not heard of it
  over,     \* those whose time is over, likewise
  word,     \* of the memory of each process
  owed      \* those that a wake was for and whose wait has not returned: only for `NoLostWake`

vars == <<next, of, status, ready, waiting, running, asks, told, over, word, owed>>

Threads(p) == {t \in T : of[t] = p}
Without(s, S) == SelectSeq(s, LAMBDA t : t \notin S)
Elements(s) == {s[i] : i \in 1..Len(s)}
Of(p) == SelectSeq(waiting, LAMBDA t : of[t] = p)
Min(a, b) == IF a < b THEN a ELSE b
\* It runs, and is in no call that waits
Goes == running # 0 /\ asks[running] = "no"

Init ==
  /\ next = 2 /\ of = [t \in T |-> IF t = 1 THEN 1 ELSE 0] /\ status = [t \in T |-> IF t = 1 THEN "ready" ELSE "none"]
  /\ ready = <<1>> /\ waiting = <<>> /\ running = 0 /\ asks = [t \in T |-> "no"]
  /\ told = {} /\ over = {} /\ word = [t \in T |-> 0] /\ owed = {}

Pick ==
  /\ running = 0 /\ ready # <<>>
  /\ running' = Head(ready) /\ ready' = Tail(ready) /\ status' = [status EXCEPT ![Head(ready)] = "running"]
  /\ UNCHANGED <<next, of, waiting, asks, told, over, word, owed>>

\* The end of a turn, and that of a step within one
Stop(first) ==
  /\ running # 0
  /\ ready' = (IF first THEN <<running>> \o ready ELSE Append(ready, running)) /\ status' = [status EXCEPT ![running] = "ready"] /\ running' = 0
  /\ UNCHANGED <<next, of, waiting, asks, told, over, word, owed>>

Start ==
  /\ Goes /\ next <= MaxThreads
  /\ next' = next + 1 /\ of' = [of EXCEPT ![next] = of[running]] /\ status' = [status EXCEPT ![next] = "ready"] /\ ready' = Append(ready, next)
  /\ UNCHANGED <<waiting, running, asks, told, over, word, owed>>

Fork ==
  /\ Goes /\ next <= MaxThreads
  /\ next' = next + 1 /\ of' = [of EXCEPT ![next] = next] /\ word' = [word EXCEPT ![next] = word[of[running]]]
  /\ status' = [status EXCEPT ![next] = "running", ![running] = "ready"] /\ ready' = <<running>> \o ready /\ running' = next
  /\ UNCHANGED <<waiting, asks, told, over, owed>>

Waits(how) ==
  /\ status' = [status EXCEPT ![running] = "waiting"] /\ waiting' = Append(waiting, running) /\ running' = 0 /\ asks' = [asks EXCEPT ![running] = how]
  /\ UNCHANGED <<next, of, ready, told, over, word, owed>>
\* The program looks at the word and waits, with nobody else in between
Wait(how) == Goes /\ word[of[running]] = 0 /\ Waits(how)

\* It makes its call again
Again ==
  /\ running # 0 /\ asks[running] # "no"
  /\ IF running \in told \cup over
     THEN /\ told' = told \ {running} /\ over' = over \ {running} /\ asks' = [asks EXCEPT ![running] = "no"] /\ owed' = owed \ {running}
          /\ UNCHANGED <<next, of, status, ready, waiting, running, word>>
     ELSE Waits(asks[running])

Store(v) == Goes /\ word' = [word EXCEPT ![of[running]] = v] /\ UNCHANGED <<next, of, status, ready, waiting, running, asks, told, over, owed>>

\* The threads of `s` go on, in its order
Woken(s) ==
  /\ ready' = ready \o s /\ waiting' = Without(waiting, Elements(s)) /\ status' = [t \in T |-> IF t \in Elements(s) THEN "ready" ELSE status[t]]
  /\ UNCHANGED <<next, of, running, asks, word>>
Wake(n) ==
  /\ Goes
  /\ LET s == SubSeq(Of(of[running]), 1, Min(n, Len(Of(of[running])))) IN Woken(s) /\ told' = told \cup Elements(s) /\ owed' = owed \cup Elements(s) /\ UNCHANGED over
\* A signal that a process takes itself, in whichever thread
Interrupt == running # 0 /\ \E t \in Elements(waiting) : Woken(<<t>>) /\ told' = told \cup {t} /\ UNCHANGED <<over, owed>>
\* Between two steps: a thread looks whether what has come is for it
Rouse == running = 0 /\ \E t \in Elements(waiting) : Woken(<<t>>) /\ UNCHANGED <<told, over, owed>>
Elapse == running = 0 /\ \E t \in Elements(waiting) : asks[t] = "timed" /\ Woken(<<t>>) /\ over' = over \cup {t} /\ UNCHANGED <<told, owed>>

\* The threads `S` are no more, and `r` runs
Forget(S, r) ==
  /\ of' = [t \in T |-> IF t \in S THEN 0 ELSE of[t]] /\ status' = [t \in T |-> IF t \in S THEN "none" ELSE status[t]] /\ running' = r
  /\ ready' = Without(ready, S) /\ waiting' = Without(waiting, S) /\ told' = told \ S /\ over' = over \ S /\ owed' = owed \ S
  /\ asks' = [t \in T |-> IF t \in S THEN "no" ELSE asks[t]] /\ UNCHANGED <<next, word>>
Return == Goes /\ Forget({running}, 0)
Exit == Goes /\ Forget(Threads(of[running]), 0)
Kill == Goes /\ \E p \in T : Threads(p) # {} /\ Forget(Threads(p), IF of[running] = p THEN 0 ELSE running)
\* Another program: the first thread is there again if it had ended, and has the turn
Exec ==
  /\ Goes
  /\ LET p == of[running] S == Threads(p) IN
     /\ of' = [t \in T |-> IF t = p THEN p ELSE IF t \in S THEN 0 ELSE of[t]]
     /\ status' = [t \in T |-> IF t = p THEN "running" ELSE IF t \in S THEN "none" ELSE status[t]] /\ running' = p
     /\ ready' = Without(ready, S) /\ waiting' = Without(waiting, S) /\ told' = told \ S /\ over' = over \ S /\ owed' = owed \ S
     /\ asks' = [t \in T |-> IF t \in S THEN "no" ELSE asks[t]] /\ word' = [word EXCEPT ![p] = 0] /\ UNCHANGED next

\* All have ended, or those that are left wait for each other
Over == running = 0 /\ ready = <<>> /\ UNCHANGED vars

Next ==
  \/ Pick \/ Stop(TRUE) \/ Stop(FALSE) \/ Start \/ Fork \/ Wait("word") \/ Wait("timed") \/ Again \/ Store(0) \/ Store(1)
  \/ Wake(1) \/ Wake(MaxThreads) \/ Interrupt \/ Rouse \/ Elapse \/ Return \/ Exit \/ Kill \/ Exec \/ Over

Spec == Init /\ [][Next]_vars

\* --- What holds always ----------------------------------------------------------------------------------------------
TypeOK ==
  /\ next \in 2..(MaxThreads + 1) /\ of \in [T -> 0..MaxThreads] /\ running \in 0..MaxThreads
  /\ status \in [T -> {"none", "ready", "running", "waiting"}] /\ asks \in [T -> {"no", "word", "timed"}] /\ word \in [T -> {0, 1}]

\* Each thread that is ready is in the queue once, and each that waits in the other
Queues ==
  /\ Len(ready) = Cardinality(Elements(ready)) /\ Elements(ready) = {t \in T : status[t] = "ready"}
  /\ Len(waiting) = Cardinality(Elements(waiting)) /\ Elements(waiting) = {t \in T : status[t] = "waiting"}
  /\ {t \in T : status[t] = "running"} = {running} \ {0} /\ \A t \in T : of[t] = 0 <=> status[t] = "none"

\* Whoever a wake was for goes on until its wait returns
NoLostWake == \A t \in owed : status[t] \in {"ready", "running"}

\* Only a thread in a wait can be told of its end, and one that waits has not been
Told == \A t \in told \cup over : asks[t] # "no" /\ status[t] # "waiting"

\* A process's number is that of no other's thread
Numbers == \A t \in T : of[t] # 0 => of[of[t]] \in {0, of[t]}
====
