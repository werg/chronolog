---- MODULE ProcCheckpointHistory ----
\* The bounded checkpoint window keeps snapshot identities, not process memory copies.
\* A child can outlive eviction of its selected parent's checkpoint.
EXTENDS Naturals
VARIABLES step, retained, selected, child, forkAt, fuel, quanta
vars == <<step, retained, selected, child, forkAt, fuel, quanta>>
Bound == 2
MaxStep == 4
None == MaxStep + 1
Window(s) == {i \in 0..s : i + Bound > s}
Init ==
  /\ step = 0 /\ retained = {0} /\ selected = None
  /\ child = None /\ forkAt = None /\ fuel = 0 /\ quanta = 0
Advance ==
  /\ step < MaxStep
  /\ step' = step + 1
  /\ retained' = Window(step')
  /\ UNCHANGED <<selected, child, forkAt, fuel, quanta>>
Fork(i) ==
  /\ child = None
  /\ i \in retained
  /\ selected' = i
  /\ child' = i
  /\ forkAt' = step
  /\ fuel' = step \* the parent consumed one unit per step
  /\ UNCHANGED <<step, retained, quanta>>
Resume ==
  /\ child # None /\ quanta < 2
  /\ quanta' = quanta + 1
  /\ fuel' = fuel + 1
  /\ UNCHANGED <<step, retained, selected, child, forkAt>>
Next == Advance \/ Resume \/ (\E i \in 0..MaxStep : Fork(i))
BoundedHistory == retained = Window(step)
RecordedAtFork == child # None => child \in Window(forkAt)
ChildSharesSelected == child = selected
NoFuelReplenished == child # None => fuel >= forkAt + quanta
====
