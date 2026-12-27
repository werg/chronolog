---- MODULE ProcExchange ----
\* The answer to one exchange of a job with the outside (docs/PROC_HTTP.md, `/dev/http`): from the device in numbered parts, by way of the process's
\* record (`takeAnswers` in `proc-tree.mjs`) and its inbox, to the pipe that the program reads (`Exchanges.arrive` in `wasi-exchange.ts`).
\*
\*   - A delivery has no fence. The device may send any run of parts again, late, or before one that it follows.
\*   - The record takes no part twice, none after a gap, and none while `Window` of them are unread as far as it knows: that was at the end of the last step.
\*   - A step takes some of the inbox (it is cut to what fits), and the program reads some of what is there. Then the record is made anew from what the
\*     checkpoint has and what the inbox still holds.
\*   - The program may close the descriptor. What comes after that is dropped.
EXTENDS Naturals, Sequences
CONSTANTS Parts, Window
VARIABLES
  n,        \* the parts that the record has seen, and
  taken,    \* how many of these it knows to be read
  inbox,    \* those that wait for a step
  arrived,  \* how many the checkpoint has had
  pipe,     \* those that the program has not read
  read,     \* those that it has
  waiting, closed
vars == <<n, taken, inbox, arrived, pipe, read, waiting, closed>>

From(a, b) == [i \in 1..(b - a) |-> a + i]
Init == /\ n = 0 /\ taken = 0 /\ inbox = <<>> /\ arrived = 0 /\ pipe = <<>> /\ read = <<>>
        /\ waiting = FALSE /\ closed = FALSE

\* The parts after the first `a`, up to `b`. One that is refused, or says nothing new, changes nothing.
Deliver(a, b) == /\ ~closed /\ a <= n /\ b > n /\ b - taken <= Window
                 /\ inbox' = inbox \o From(n, b) /\ n' = b
                 /\ UNCHANGED <<taken, arrived, pipe, read, waiting, closed>>

Step(takes, reads) == LET there == pipe \o SubSeq(inbox, 1, takes) IN
  /\ ~closed /\ (~waiting \/ takes > 0) /\ reads <= Len(there)
  /\ inbox' = SubSeq(inbox, takes + 1, Len(inbox))
  /\ arrived' = arrived + takes
  /\ read' = read \o SubSeq(there, 1, reads)
  /\ pipe' = SubSeq(there, reads + 1, Len(there))
  /\ taken' = Len(read')
  /\ n' = arrived' + Len(inbox')
  /\ waiting' = (pipe' = <<>> /\ arrived' < Parts)
  /\ UNCHANGED closed

Close == /\ ~closed /\ ~waiting /\ closed' = TRUE /\ inbox' = <<>> /\ pipe' = <<>>
         /\ UNCHANGED <<n, taken, arrived, read, waiting>>

Next == \/ \E a \in 0..Parts : \E b \in 1..Parts : Deliver(a, b)
        \/ \E takes \in 0..Len(inbox) : \E reads \in 0..Parts : Step(takes, reads)
        \/ Close

\* Each part once, in order, and none left out
InOrder == \A i \in 1..Len(read) : read[i] = i
RestInOrder == ~closed => \A i \in 1..Len(pipe \o inbox) : (pipe \o inbox)[i] = Len(read) + i
\* The record tells the device where to go on
Counted == ~closed => n = arrived + Len(inbox)
\* No more than the window is there, whatever the device sends
WithinWindow == ~closed => Len(pipe) + Len(inbox) <= Window
\* Nobody waits for what is there, or for what comes no more
NoLostWakeup == waiting => pipe = <<>> /\ arrived < Parts
\* While it waits and nothing is on its way to it, the next part can be delivered
RoomToGoOn == (~closed /\ waiting /\ inbox = <<>>) => n - taken < Window
====
