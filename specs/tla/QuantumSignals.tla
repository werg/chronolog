---- MODULE QuantumSignals ----
\* A job compiled with `polls: 'io+fuel'` (docs/WASI_PROCESSES.md#stopping-a-runaway-program).
\* A step runs the program to its next boundary: the first fuel check at or past its slice, so a
\* step never runs more than Slice work (plus one check). Signals are inputs recorded with the
\* step facts, between steps, and take effect at a boundary: where the program resumes and where
\* it stops. A program with no handler ends there (status 128 + n); one that exports `raise` runs
\* its handler, which here ends the loop ("raise") or ignores the signal ("ignore"); one that takes
\* its signals itself (`sig_next`, "own") keeps them queued. Each step is a function of the
\* checkpoint and the recorded inputs, so a retained, a restored, an executing and a trusting
\* replica take the same steps; the model's only choices are which inputs arrive.
EXTENDS Naturals
CONSTANTS Slice, Limit, MaxSignals
VARIABLES handler, status, work, since, queued, landed, handled
vars == <<handler, status, work, since, queued, landed, handled>>

Handlers == {"none", "raise", "ignore", "own"}

Init ==
  /\ handler \in Handlers
  /\ status = "running" /\ work = 0 /\ since = 0
  /\ queued = 0 /\ landed = Limit + 1 /\ handled = 0

\* Ending by a default action: the process and its inbox are gone.
EndHere == status' = "exited" /\ landed' = work /\ queued' = 0

\* What a boundary does with the queued signals.
Boundary(next) ==
  IF queued > 0 /\ handler = "none" THEN EndHere /\ UNCHANGED handled
  ELSE IF queued > 0 /\ handler = "raise" THEN
    status' = "exited" /\ landed' = work /\ queued' = 0 /\ handled' = handled + 1
  ELSE IF queued > 0 /\ handler = "ignore" THEN
    status' = next /\ queued' = 0 /\ handled' = handled + 1 /\ UNCHANGED landed
  ELSE status' = next /\ UNCHANGED <<queued, landed, handled>>

\* Running work: one fuel unit, never past the slice.
Run ==
  /\ status = "running" /\ work < Limit /\ since < Slice
  /\ work' = work + 1 /\ since' = since + 1
  /\ UNCHANGED <<handler, status, queued, landed, handled>>

\* The first fuel check at the slice: the step ends.
Stop ==
  /\ status = "running" /\ since >= Slice
  /\ Boundary("stopped")
  /\ UNCHANGED <<handler, work, since>>

\* A signal fact: queued for the next step. A finished process refuses it.
Signal ==
  /\ status \in {"stopped"} /\ queued < MaxSignals
  /\ queued' = queued + 1
  /\ UNCHANGED <<handler, status, work, since, landed, handled>>

\* The next step resumes the program where it stopped.
Resume ==
  /\ status = "stopped"
  /\ since' = 0
  /\ Boundary("running")
  /\ UNCHANGED <<handler, work>>

Next == Run \/ Stop \/ Signal \/ Resume

TypeOK ==
  /\ handler \in Handlers /\ status \in {"running", "stopped", "exited"}
  /\ work \in 0..Limit /\ since \in 0..Limit /\ queued \in 0..MaxSignals
  /\ landed \in 0..(Limit + 1) /\ handled \in 0..(MaxSignals * Limit)
\* A runaway is stoppable: a step does at most one slice of work.
BoundedStep == since <= Slice
\* A signal lands at a boundary, a whole number of slices: the same point on every replica.
LandsAtBoundary == landed <= Limit => landed % Slice = 0
\* No signal waits behind running code, unless the program takes its signals itself.
NothingWaitsBehindWork == (status = "running" /\ handler # "own") => queued = 0
\* Only a handler or the default action ends it: the "ignore" and "own" programs keep running.
OnlyHandledEnds == (status = "exited") => handler \in {"none", "raise"}
\* A finished process takes no more signals.
FinishedTakesNone == status = "exited" => queued = 0
====
