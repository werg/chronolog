---- MODULE ProcWatch ----
\* What a job hears of changes to the drive that it watches (docs/WASI_PROCESSES.md, "Watching files"): `WatchedDrive` in `wasi-watch-drive.ts`,
\* `watching` in a process's record and `step { wake: 'drive' }` in `proc-tree.mjs`.
\*
\*   - The drive has a number for each change that anybody made. The job's own are told when they are made, others' by the next step that looks.
\*   - A step looks at the drive as it begins. What it writes itself gets there when it is done, and others may write before the next step.
\*   - The record says which drive the last step saw. A device that sees another one wakes the job. Its command may come late, or twice.
\*   - A wake for a drive that the job has seen does nothing.
EXTENDS Naturals, Sequences
CONSTANT Changes
VARIABLES
  drive,    \* who made each change of the drive: "own" or "other"
  seen,     \* how many of them the last step saw
  mine,     \* how many of the first ones after these are the last step's
  queue,    \* others' changes that the program has not read
  told,     \* those that it has
  wakes,    \* commands on their way
  waiting
vars == <<drive, seen, mine, queue, told, wakes, waiting>>

\* Others' changes after the first `from` and up to `to`
Others(from, to) == SelectSeq([i \in 1..(to - from) |-> from + i], LAMBDA i : drive[i] = "other")

Init == /\ drive = <<>> /\ seen = 0 /\ mine = 0 /\ queue = <<>> /\ told = <<>> /\ wakes = 0 /\ waiting = FALSE

Write == /\ Len(drive) < Changes /\ drive' = Append(drive, "other")
         /\ UNCHANGED <<seen, mine, queue, told, wakes, waiting>>

\* The device sees a drive that the job has not seen
Wake == /\ waiting /\ Len(drive) # seen /\ wakes < 2 /\ wakes' = wakes + 1
        /\ UNCHANGED <<drive, seen, mine, queue, told, waiting>>

\* The program reads `reads` of what there is, and writes something or not. It waits only where it has read everything.
Step(reads, writes) == LET there == queue \o Others(seen + mine, Len(drive)) IN
  /\ reads <= Len(there) /\ Len(drive) + writes <= Changes
  /\ told' = told \o SubSeq(there, 1, reads)
  /\ queue' = SubSeq(there, reads + 1, Len(there))
  /\ seen' = Len(drive) /\ mine' = writes
  /\ drive' = IF writes = 0 THEN drive ELSE Append(drive, "own")
  /\ waiting' \in BOOLEAN
  /\ (waiting' => queue' = <<>>)

Go == /\ ~waiting /\ \E reads \in 0..Changes : \E writes \in 0..1 : Step(reads, writes)
      /\ UNCHANGED wakes
Woken == /\ waiting /\ wakes > 0 /\ Len(drive) # seen /\ wakes' = wakes - 1
         /\ \E reads \in 0..Changes : \E writes \in 0..1 : Step(reads, writes)
Ignored == /\ wakes > 0 /\ (~waiting \/ Len(drive) = seen) /\ wakes' = wakes - 1
           /\ UNCHANGED <<drive, seen, mine, queue, told, waiting>>

Next == Write \/ Wake \/ Go \/ Woken \/ Ignored

\* Each change of others once, in order, and no own one. What has not been looked at yet comes with the next look
Heard == told \o queue \o Others(seen + mine, Len(drive)) = Others(0, Len(drive))
\* While others' changes are untold and the job waits, a wake for it can be made or is on its way
NoLostChange == (waiting /\ Len(told) < Len(Others(0, Len(drive)))) => (queue = <<>> /\ Len(drive) # seen)
====
