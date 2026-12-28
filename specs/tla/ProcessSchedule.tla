---- MODULE ProcessSchedule ----
\* The schedule of the processes of a job (docs/WASI_PROCESSES.md): `packages/materializer/src/process-schedule.ts`, and
\* `proofs/system/core/src/schedule.rs`, which follows it call for call for the jobs that a proof can run: those of one step.
\*
\*   - One process runs at a time. A child runs before its parent, which is next. The child of a parent that cannot
\*     stop where it is runs after those that are ready.
\*   - Whoever got what it waits for goes behind those that are ready, by PID.
\*   - A pipe holds at most `Cap` bytes. A write of up to `Atomic` bytes goes in whole or not at all.
\*     A longer one that waits is several `Write`s here: the process makes the next as soon as it goes on.
\*   - A process that ends closes its pipe ends, the read end first, and then wakes the parent that waits for it. The job
\*     goes on after its first process, until nobody is ready.
\*   - A process may have fuel of its own within its parent's. Where it is used up, all that use it end, the last first.
\*     Where the memory is, the youngest ends. `kill` ends any process, in the one-shot runs that have it.
\*   - In a long-running job a process may wait for something outside: input, a time, an answer. It comes between two steps.
\*     With `poll` it waits for that or for bytes in the pipe. The job is idle while one waits so, and not at a deadlock.
\*   - In a one-shot run a process may wait with a time limit (`Sleep`), with `doze` for bytes in the pipe as well. It
\*     elapses at a turn boundary (`Elapse`): when the others have done the work of that time, which here is any boundary,
\*     and where nobody else can go on. A turn is over for one that computes while another sleeps.
\*   - A step may end within a turn. The process is the next then, so no other runs that would not have run (`CutChangesNothing`).
\*
\*   - A signal may stop a process, which one is picked no more until another continues it (`Stop`, `Continue`). One that runs leaves its
\*     turn soon after. It keeps its place among those that are ready, and gets what it waits for. Its parent may wait for the news of either as for
\*     its end, and is told once. Who waits at the pipe asks again when it goes on. A signal that ends a stopped process as soon as it goes
\*     on is a `Kill` after `Continue`. Process groups and terminals, which say who gets these signals, are not here.
\*
\*   - A child's end sends its parent SIGCHLD, if that takes it: a `kill` by the child as it ends. It adds no state either.
\*   - Sockets add no state here. A connection is two pipes, and who accepts reads a byte from a third. Until then the
\*     accepting side's ends are open as if whoever has the listening socket held them, and they close with it. A shutdown
\*     is that every holder closes its end. A datagram is an atomic `Write`, and its reader takes it whole.
\*
\* The suite has three processes with a byte, two with a pipe that fills (`-writes`), and two in steps (`-steps`), and three
\* with time limits (`-limits`), and two in steps that stop each other (`-stops`). TLC found nothing either in the 1,527,201 states of the first with signals and time limits.
EXTENDS Naturals, Sequences

CONSTANTS MaxProcs, Cap, Atomic, TotalBytes, Fuel,
  OwnFuel,  \* at least 1, as nobody starts a process with none
  Steps,    \* a long-running job: with steps and waits for something outside
  Signals,  \* processes send signals that others take themselves
  Limits,   \* waits with a time limit, in a one-shot run
  Stops     \* signals stop and continue processes

P == 1..MaxProcs
VARIABLES
  nextPid,
  ready,    \* those that may run, the next first
  running,  \* 0: none
  cut,      \* the process that the last step stopped within its turn; 0: none
  status,   \* "none", "ready", "running", "read", "write", "child", "news", "outside", "poll", "sleep", "doze", "ended", "gone" (nobody can ask for it)
  parent,   \* 0: nobody waits for it
  child,    \* the child a process waits for: to end, or with "news" to be stopped or continued as well
  stopped,  \* those that a signal has stopped
  news,     \* what the parent of a process has not been told: "", "stopped" or "continued"
  room,     \* the bytes a process waits to write together
  above,    \* the process whose fuel it uses beside its own; 0: the job's
  left,     \* what is left of a process's own fuel; `None` for one that has none of its own
  fuel,     \* what is left of the job's
  buf, sent, got,
  readers, writers

vars == <<nextPid, ready, running, cut, status, parent, child, stopped, news, room, above, left, fuel, buf, sent, got, readers, writers>>
None == OwnFuel + 1

Live(p) == status[p] \in {"ready", "running", "read", "write", "child", "news", "outside", "poll", "sleep", "doze"}
Outside(p) == status[p] \in {"outside", "poll"}
Sleeping == {p \in P : status[p] \in {"sleep", "doze"}}
Min(a, b) == IF a < b THEN a ELSE b

RECURSIVE Sorted(_, _)
Sorted(S, k) == IF k > MaxProcs THEN <<>> ELSE (IF k \in S THEN <<k>> ELSE <<>>) \o Sorted(S, k + 1)
Without(s, p) == SelectSeq(s, LAMBDA q : q # p)
\* Those that may be picked, the next first
May == SelectSeq(ready, LAMBDA q : q \notin stopped)

\* Whose fuel `p` uses, its own first
RECURSIVE Uses(_)
Uses(p) == IF p = 0 THEN {} ELSE {p} \cup Uses(above[p])

Init ==
  /\ nextPid = 2 /\ ready = <<1>> /\ running = 0 /\ cut = 0
  /\ status = [p \in P |-> IF p = 1 THEN "ready" ELSE "none"]
  /\ parent = [p \in P |-> 0] /\ child = [p \in P |-> 0] /\ stopped = {} /\ news = [p \in P |-> ""] /\ room = [p \in P |-> 0]
  /\ above = [p \in P |-> 0] /\ left = [p \in P |-> None] /\ fuel = Fuel
  /\ buf = 0 /\ sent = 0 /\ got = 0 /\ readers = {1} /\ writers = {1}

\* --- What waits at the pipe goes on when it can -------------------------------------------------------------------
\* A state of the schedule as a record, for steps made of several
Now == [ready |-> ready, running |-> running, status |-> status, parent |-> parent, stopped |-> stopped, news |-> news, readers |-> readers, writers |-> writers]
Wake(s, S) == [s EXCEPT !.ready = @ \o Sorted(S, 1), !.status = [q \in P |-> IF q \in S THEN "ready" ELSE @[q]]]
Changed(s, bytes) == Wake(s, {q \in P : \/ (s.status[q] \in {"read", "poll", "doze"} /\ (bytes > 0 \/ s.writers = {}))
                                        \/ (s.status[q] = "write" /\ (Cap - bytes >= room[q] \/ s.readers = {}))})
DropRead(s, p) == LET t == [s EXCEPT !.readers = @ \ {p}] IN IF p \in s.readers /\ t.readers = {} THEN Changed(t, buf) ELSE t
DropWrite(s, p) == LET t == [s EXCEPT !.writers = @ \ {p}] IN IF p \in s.writers /\ t.writers = {} THEN Changed(t, buf) ELSE t

End(s, p) ==
  LET over == [s EXCEPT !.running = IF @ = p THEN 0 ELSE @, !.ready = Without(@, p), !.status[p] = "ended", !.stopped = @ \ {p}, !.news[p] = ""]
      closed == DropWrite(DropRead(over, p), p)
      alone == [closed EXCEPT !.parent = [q \in P |-> IF @[q] = p THEN 0 ELSE @[q]],
                              !.news = [q \in P |-> IF closed.parent[q] = p THEN "" ELSE @[q]],
                              !.status = [q \in P |-> IF closed.parent[q] = p /\ @[q] = "ended" THEN "gone" ELSE @[q]]]
      by == alone.parent[p]
  IN IF by = 0 THEN [alone EXCEPT !.status[p] = IF p = 1 THEN "ended" ELSE "gone"]
     ELSE IF alone.status[by] \in {"child", "news"} /\ child[by] \in {0, p} THEN Wake(alone, {by}) ELSE alone

\* What happened to `p` is news for its parent, which goes on if it waits for that
Tell(s, p, what) ==
  LET by == s.parent[p] IN
  IF by = 0 THEN s
  ELSE LET told == [s EXCEPT !.news[p] = what] IN IF s.status[by] = "news" /\ child[by] \in {0, p} THEN Wake(told, {by}) ELSE told

RECURSIVE EndAll(_, _, _)
EndAll(s, S, k) == IF k = 0 THEN s ELSE EndAll(IF k \in S THEN End(s, k) ELSE s, S, k - 1)

Be(s) ==
  /\ ready' = s.ready /\ running' = s.running /\ status' = s.status /\ parent' = s.parent
  /\ readers' = s.readers /\ writers' = s.writers /\ stopped' = s.stopped /\ news' = s.news

\* --- Steps ----------------------------------------------------------------------------------------------------------
Pick ==
  /\ running = 0 /\ May # <<>>
  /\ running' = Head(May) /\ ready' = Without(ready, Head(May)) /\ status' = [status EXCEPT ![Head(May)] = "running"] /\ cut' = 0
  /\ UNCHANGED <<nextPid, parent, child, stopped, news, room, above, left, fuel, buf, sent, got, readers, writers>>

\* It uses a piece of fuel, and with `pass` its turn is over
Work(pass) ==
  /\ running # 0 /\ fuel > 0
  /\ LET p == running
         after == [q \in P |-> IF q \in Uses(p) /\ left[q] # None THEN left[q] - 1 ELSE left[q]]
         out == {q \in Uses(p) : after[q] = 0}
         \* All that use the outermost of those that are used up
         users == {q \in P : Live(q) /\ \E o \in out : o \in Uses(q) /\ \A x \in out : o \in Uses(x)}
     IN
     /\ fuel' = fuel - 1 /\ left' = after
     /\ IF fuel = 1 THEN UNCHANGED <<ready, running, status, parent, stopped, news, readers, writers>>
        ELSE IF out # {} THEN Be(EndAll(Now, users, MaxProcs))
        ELSE IF pass /\ (May # <<>> \/ Sleeping \ stopped # {} \/ running \in stopped) THEN Be([Now EXCEPT !.running = 0, !.ready = Append(@, p), !.status[p] = "ready"])
        ELSE UNCHANGED <<ready, running, status, parent, stopped, news, readers, writers>>
  /\ UNCHANGED <<nextPid, cut, child, room, above, buf, sent, got>>

\* `ends`: those it gets, of which a `fork` gets all. `own`: with fuel of its own. `later`: its parent cannot stop here
Start(ends, own, later) ==
  /\ running # 0 /\ fuel > 0 /\ nextPid <= MaxProcs
  /\ LET p == running
         c == nextPid
     IN
     /\ nextPid' = c + 1
     /\ parent' = [parent EXCEPT ![c] = p]
     /\ above' = [above EXCEPT ![c] = p]
     /\ left' = [left EXCEPT ![c] = IF own THEN OwnFuel ELSE None]
     /\ readers' = IF p \in readers /\ "read" \in ends THEN readers \cup {c} ELSE readers
     /\ writers' = IF p \in writers /\ "write" \in ends THEN writers \cup {c} ELSE writers
     /\ IF later THEN /\ ready' = Append(ready, c) /\ status' = [status EXCEPT ![c] = "ready"] /\ UNCHANGED running
        ELSE /\ ready' = <<p>> \o ready /\ status' = [status EXCEPT ![c] = "running", ![p] = "ready"] /\ running' = c
  /\ UNCHANGED <<cut, child, stopped, news, room, fuel, buf, sent, got>>

CloseRead == running \in readers /\ Be(DropRead(Now, running)) /\ UNCHANGED <<nextPid, cut, child, room, above, left, fuel, buf, sent, got>>
CloseWrite == running \in writers /\ Be(DropWrite(Now, running)) /\ UNCHANGED <<nextPid, cut, child, room, above, left, fuel, buf, sent, got>>

Write(n) ==
  /\ running \in writers /\ sent + n <= TotalBytes /\ readers # {}
  /\ IF Cap - buf >= Min(n, Atomic)
     THEN LET k == Min(Cap - buf, n) IN
       /\ buf' = buf + k /\ sent' = sent + k /\ Be(Changed(Now, buf + k)) /\ UNCHANGED room
     ELSE
       /\ Be([Now EXCEPT !.running = 0, !.status[running] = "write"]) /\ room' = [room EXCEPT ![running] = Min(n, Atomic)]
       /\ UNCHANGED <<buf, sent>>
  /\ UNCHANGED <<nextPid, cut, child, above, left, fuel, got>>

Read(n) ==
  /\ running \in readers /\ (buf > 0 \/ writers # {})
  /\ IF buf > 0
     THEN LET k == Min(buf, n) IN buf' = buf - k /\ got' = got + k /\ Be(Changed(Now, buf - k))
     ELSE Be([Now EXCEPT !.running = 0, !.status[running] = "read"]) /\ UNCHANGED <<buf, got>>
  /\ UNCHANGED <<nextPid, cut, child, room, above, left, fuel, sent>>

\* With `asks` it hears as well that the child was stopped or goes on
Waits(c, asks) == status' = [status EXCEPT ![running] = IF asks THEN "news" ELSE "child"] /\ child' = [child EXCEPT ![running] = c] /\ running' = 0
Waitpid(c, asks) ==
  /\ running # 0 /\ c # running /\ parent[c] = running /\ status[c] # "gone"
  /\ IF status[c] = "ended" THEN status' = [status EXCEPT ![c] = "gone"] /\ UNCHANGED <<running, child, news>>
     ELSE IF asks /\ news[c] # "" THEN news' = [news EXCEPT ![c] = ""] /\ UNCHANGED <<running, child, status>>
     ELSE Waits(c, asks) /\ UNCHANGED news
  /\ UNCHANGED <<nextPid, cut, ready, parent, stopped, room, above, left, fuel, buf, sent, got, readers, writers>>

\* `waitpid(-1)`: one of the children that ended, in the code the first of them to, or with news; else it waits for any (`child` 0)
WaitAny(asks) ==
  /\ running # 0
  /\ LET kids == {c \in P : c # running /\ parent[c] = running /\ status[c] # "gone"}
         over == {c \in kids : status[c] = "ended"}
         told == {c \in kids : asks /\ news[c] # ""}
     IN /\ kids # {}
        /\ IF over # {} THEN (\E c \in over : status' = [status EXCEPT ![c] = "gone"]) /\ UNCHANGED <<running, child, news>>
           ELSE IF told # {} THEN (\E c \in told : news' = [news EXCEPT ![c] = ""]) /\ UNCHANGED <<running, child, status>>
           ELSE Waits(0, asks) /\ UNCHANGED news
  /\ UNCHANGED <<nextPid, cut, ready, parent, stopped, room, above, left, fuel, buf, sent, got, readers, writers>>

Exit == running # 0 /\ Be(End(Now, running)) /\ UNCHANGED <<nextPid, cut, child, room, above, left, fuel, buf, sent, got>>

\* The process that runs grew: the youngest but the first ends, which may be itself
OutOfMemory ==
  /\ running # 0
  /\ \E y \in P \ {1} : Live(y) /\ (\A q \in P : Live(q) => q <= y) /\ Be(End(Now, y))
  /\ UNCHANGED <<nextPid, cut, child, room, above, left, fuel, buf, sent, got>>

\* The process that runs sends a signal that ends another, or itself: one that waits or is ready, wherever it is
Kill ==
  /\ running # 0
  /\ \E y \in P : Live(y) /\ Be(End(Now, y))
  /\ UNCHANGED <<nextPid, cut, child, room, above, left, fuel, buf, sent, got>>

\* A process, or in a long-running job somebody outside between two steps, stops one that lives, which may be itself
Stop ==
  /\ (running # 0 \/ Steps)
  /\ \E y \in P \ stopped : Live(y) /\ Be(Tell([Now EXCEPT !.stopped = @ \cup {y}], y, "stopped"))
  /\ UNCHANGED <<nextPid, cut, child, room, above, left, fuel, buf, sent, got>>

\* It goes on where it was. Who waits at the pipe asks again
Continue ==
  /\ (running # 0 \/ Steps)
  /\ \E y \in stopped :
       LET on == [Now EXCEPT !.stopped = @ \ {y}] IN
       Be(Tell(IF status[y] \in {"read", "write", "poll", "doze"} THEN Wake(on, {y}) ELSE on, y, "continued"))
  /\ UNCHANGED <<nextPid, cut, child, room, above, left, fuel, buf, sent, got>>

\* It sends a signal that another takes itself: a wait that one is in ends, whatever it is for
Interrupt ==
  /\ running # 0
  /\ \E y \in P : status[y] \in {"read", "write", "child", "news", "outside", "poll", "sleep", "doze"} /\ Be(Wake(Now, {y}))
  /\ UNCHANGED <<nextPid, cut, child, room, above, left, fuel, buf, sent, got>>

\* It waits for something outside the job, and with `poll` for bytes in the pipe as well
WaitOutside(poll) ==
  /\ running # 0 /\ (poll => (running \in readers /\ buf = 0 /\ writers # {}))
  /\ status' = [status EXCEPT ![running] = IF poll THEN "poll" ELSE "outside"] /\ running' = 0
  /\ UNCHANGED <<nextPid, cut, ready, parent, child, stopped, news, room, above, left, fuel, buf, sent, got, readers, writers>>

\* That comes for one or several of them, by PID
Event ==
  /\ running = 0
  /\ \E S \in SUBSET {p \in P : Outside(p)} : S # {} /\ Be(Wake(Now, S))
  /\ UNCHANGED <<nextPid, cut, child, room, above, left, fuel, buf, sent, got>>

\* It waits with a time limit while another can go on or waits so too, and with `doze` for bytes in the pipe as well
Sleep(doze) ==
  /\ running # 0 /\ (May # <<>> \/ Sleeping \ stopped # {}) /\ (doze => (running \in readers /\ buf = 0 /\ writers # {}))
  /\ status' = [status EXCEPT ![running] = IF doze THEN "doze" ELSE "sleep"] /\ running' = 0
  /\ UNCHANGED <<nextPid, cut, ready, parent, child, stopped, news, room, above, left, fuel, buf, sent, got, readers, writers>>

\* Its time limit is over, between two turns
Elapse ==
  /\ running = 0
  /\ \E p \in Sleeping : Be(Wake(Now, {p}))
  /\ UNCHANGED <<nextPid, cut, child, room, above, left, fuel, buf, sent, got>>

\* The step ends within a turn. That of a stopped process is over before
Cut ==
  /\ running # 0 /\ running \notin stopped
  /\ cut' = running /\ running' = 0 /\ ready' = <<running>> \o ready /\ status' = [status EXCEPT ![running] = "ready"]
  /\ UNCHANGED <<nextPid, parent, child, stopped, news, room, above, left, fuel, buf, sent, got, readers, writers>>

\* Those that are stopped count for nothing here: only another could continue them
Done == running = 0 /\ May = <<>> /\ status[1] = "ended" /\ Sleeping \ stopped = {}
Idle == running = 0 /\ May = <<>> /\ \E p \in P \ stopped : Outside(p)
Deadlock == running = 0 /\ May = <<>> /\ status[1] # "ended" /\ ~Idle /\ Sleeping \ stopped = {}
\* TLC reports any other state that has no step
Over == (Done \/ Deadlock \/ fuel = 0) /\ UNCHANGED vars

Next ==
  \/ Pick \/ Work(TRUE) \/ Work(FALSE)
  \/ \E ends \in SUBSET {"read", "write"}, own, later \in BOOLEAN : Start(ends, own, later)
  \/ CloseRead \/ CloseWrite \/ (\E n \in 1..TotalBytes : Write(n) \/ Read(n)) \/ (\E c \in P : Waitpid(c, FALSE)) \/ WaitAny(FALSE) \/ Exit \/ Kill \/ OutOfMemory
  \/ (Steps /\ ((\E poll \in BOOLEAN : WaitOutside(poll)) \/ Event \/ Cut))
  \/ (Signals /\ Interrupt)
  \/ (Limits /\ ((\E doze \in BOOLEAN : Sleep(doze)) \/ Elapse))
  \/ (Stops /\ (Stop \/ Continue \/ (\E c \in P : Waitpid(c, TRUE)) \/ WaitAny(TRUE)))
  \/ Over

Spec == Init /\ [][Next]_vars

\* --- What holds always ----------------------------------------------------------------------------------------------
TypeOK ==
  /\ nextPid \in 2..(MaxProcs + 1) /\ running \in 0..MaxProcs /\ fuel \in 0..Fuel
  /\ status \in [P -> {"none", "ready", "running", "read", "write", "child", "news", "outside", "poll", "sleep", "doze", "ended", "gone"}]
  /\ cut \in 0..MaxProcs /\ parent \in [P -> 0..MaxProcs] /\ left \in [P -> 0..None]
  /\ readers \subseteq P /\ writers \subseteq P /\ stopped \subseteq P /\ news \in [P -> {"", "stopped", "continued"}]

\* Every byte written is read once or still there, and there are never too many
Bytes == sent = got + buf /\ buf <= Cap

\* Nobody waits for what is there already
NoLostWakeup ==
  \A p \in P :
    /\ status[p] \in {"read", "poll", "doze"} => (p \in readers /\ buf = 0 /\ writers # {})
    /\ status[p] = "write" => (p \in writers /\ Cap - buf < room[p] /\ readers # {})
    /\ status[p] \in {"child", "news"} /\ child[p] # 0 => (parent[child[p]] = p /\ Live(child[p]))
    /\ status[p] = "news" => \A c \in P : (parent[c] = p /\ child[p] \in {0, c}) => news[c] = ""
    /\ status[p] \in {"child", "news"} /\ child[p] = 0 => \E c \in P : parent[c] = p /\ Live(c) /\ \A d \in P : parent[d] = p => status[d] # "ended"

\* A process that ended holds nothing, is not stopped, and is remembered only for a parent that may still ask
EndedHoldsNothing ==
  /\ readers \cup writers \cup stopped \subseteq {p \in P : Live(p)}
  /\ \A p \in P : status[p] = "ended" => (p = 1 \/ (parent[p] # 0 /\ Live(parent[p])))

\* The queue has each process that is ready, once
Queue ==
  /\ \A i, j \in 1..Len(ready) : ready[i] = ready[j] => i = j
  /\ {ready[i] : i \in 1..Len(ready)} = {p \in P : status[p] = "ready"}
  /\ {p \in P : status[p] = "running"} = {running} \ {0}

\* Whoever a step stopped within its turn is the first of the next, also behind an event that came between them
CutChangesNothing == cut # 0 => (running = 0 /\ ready # <<>> /\ Head(ready) = cut)

\* What a parent has not been told is how its child is now, and nobody has news without a parent
NewsIsTrue == \A p \in P : news[p] # "" => (parent[p] # 0 /\ Live(p) /\ (news[p] = "stopped" <=> p \in stopped))

\* Nobody begins a turn while it is stopped
StoppedIsNotPicked == [][(running = 0 /\ running' # 0) => running' \notin stopped]_vars

\* Nobody runs with fuel that is used up
WithinFuel == \A p \in P : Live(p) => (fuel = 0 \/ \A q \in Uses(p) : left[q] > 0)
====
