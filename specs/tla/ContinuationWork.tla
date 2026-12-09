---- MODULE ContinuationWork ----
EXTENDS Naturals
CONSTANTS HardCap, SoftAllowance, TaskSlice, MaxTransitions, MaxWork
VARIABLES phase, transitions, used, charged, soft, total, taskTotal,
          taskUsed, acknowledged, instances
vars == <<phase, transitions, used, charged, soft, total, taskTotal,
          taskUsed, acknowledged, instances>>

Init ==
  /\ phase = "idle" /\ transitions = 0
  /\ used = 0 /\ charged = 0 /\ soft = 0 /\ total = 0
  /\ taskTotal = 0 /\ taskUsed = 0 /\ acknowledged = 0
  /\ instances = 0

Begin ==
  /\ phase = "idle" /\ transitions < MaxTransitions
  /\ phase' = "active" /\ transitions' = transitions + 1
  /\ used' = 0 /\ charged' = 0 /\ soft' = 0 /\ instances' = 1
  /\ UNCHANGED <<total, taskTotal, taskUsed, acknowledged>>

Debit(kind) ==
  /\ phase = "active" /\ total < MaxWork
  /\ kind \in {"kernel", "user", "host", "restore"}
  /\ phase' = IF used < HardCap THEN "active" ELSE "failed"
  /\ used' = IF used < HardCap THEN used + 1 ELSE used
  /\ charged' = IF used < HardCap THEN charged + 1 ELSE charged
  /\ total' = IF used < HardCap THEN total + 1 ELSE total
  /\ soft' = IF used < HardCap /\ kind # "restore" THEN soft + 1 ELSE soft
  /\ taskTotal' = IF used < HardCap /\ kind = "user" THEN taskTotal + 1 ELSE taskTotal
  /\ taskUsed' = IF used < HardCap /\ kind = "user" THEN taskUsed + 1 ELSE taskUsed
  /\ UNCHANGED <<transitions, acknowledged, instances>>

SwitchInstance ==
  /\ phase = "active" /\ instances < 3
  /\ instances' = instances + 1
  /\ used' = used
  /\ UNCHANGED <<phase, transitions, charged, soft, total, taskTotal, taskUsed, acknowledged>>

AcknowledgeTaskSlice ==
  /\ phase = "active" /\ taskUsed >= TaskSlice
  /\ acknowledged' = acknowledged + taskUsed
  /\ taskUsed' = 0
  /\ UNCHANGED <<phase, transitions, used, charged, soft, total, taskTotal, instances>>

Finish ==
  /\ phase = "active" /\ (soft >= SoftAllowance \/ total = MaxWork)
  /\ phase' = "idle"
  /\ taskUsed' = taskUsed
  /\ UNCHANGED <<transitions, used, charged, soft, total, taskTotal, acknowledged, instances>>

Next == Begin \/ (\E kind \in {"kernel", "user", "host", "restore"} : Debit(kind))
        \/ SwitchInstance \/ AcknowledgeTaskSlice \/ Finish

TypeOK ==
  /\ phase \in {"idle", "active", "failed"}
  /\ transitions \in 0..MaxTransitions /\ instances \in 0..3
  /\ used \in 0..HardCap /\ charged \in 0..MaxWork
  /\ soft \in 0..MaxWork /\ total \in 0..MaxWork
  /\ taskTotal \in 0..MaxWork /\ taskUsed \in 0..MaxWork /\ acknowledged \in 0..MaxWork
SharedBudget == used = charged
HardWorkBounded == charged <= HardCap
TaskSliceSurvivesMachinePauses == taskTotal = acknowledged + taskUsed
RestoreCannotSpendSoftAllowance == soft <= used
====
