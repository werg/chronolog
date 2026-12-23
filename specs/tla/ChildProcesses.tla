---- MODULE ChildProcesses ----
\* A sliced job (`polls: 'io+fuel'`) and a child it spawns as a process of its own
\* (docs/WASI_PROCESSES.md#child-processes). The job has a lifetime budget Budget. At the spawn the
\* child's budget is its package's (Pkg) when less than what the job has left, else the rest; the
\* job sets it aside while the child runs. Each step is one fuel unit of one process (a slice).
\* The job's `waitpid` waits for the child; the child's end, the job learning its status, the
\* release of the reservation, the job paying what the child used and the job going on are one
\* fact. A job whose budget each step renews (`renews`) sets nothing aside and shares no budget: its
\* child has a budget only where its package has one, and Budget then only bounds the job's own
\* slices. Ctrl-C reaches the foreground chain: the job and, while the job waits for it, the child.
\* A child that used a budget it shared with the job leaves the job none: both end. The model's
\* only choices are which facts arrive (steps, Ctrl-C, SIGKILL), the package budget and `renews`.
EXTENDS Naturals
CONSTANTS Budget, MaxSignals
\* `spent` counts the fuel both used, as no process's ledger does.
VARIABLES renews, pkg, pStatus, pUsed, pQueued, cStatus, cUsed, cBudget, own, reserved, cQueued, cHow, reaped, spent
vars == <<renews, pkg, pStatus, pUsed, pQueued, cStatus, cUsed, cBudget, own, reserved, cQueued, cHow, reaped, spent>>

Init ==
  /\ renews \in BOOLEAN /\ pkg \in {1, Budget + 1}
  /\ pStatus = "running" /\ pUsed = 0 /\ pQueued = 0
  /\ cStatus = "none" /\ cUsed = 0 /\ cBudget = 0 /\ own = FALSE /\ reserved = 0
  /\ cQueued = 0 /\ cHow = "none" /\ reaped = FALSE /\ spent = 0

\* `Alone`: the slices the job ran itself. A renewing job that waited for a long child has as many as before.
Alone == IF reaped THEN pUsed - cUsed ELSE pUsed
Left == Budget - reserved - (IF renews THEN Alone ELSE pUsed)

\* The job runs a slice. A queued signal ends it at the boundary (it has no handler).
ParentRun ==
  /\ pStatus = "running" /\ Left > 0
  /\ IF pQueued > 0 THEN pStatus' = "ended" /\ pQueued' = 0 /\ UNCHANGED pUsed
     ELSE pUsed' = pUsed + 1 /\ spent' = spent + 1 /\ UNCHANGED <<pStatus, pQueued>>
  /\ (pQueued > 0 => UNCHANGED spent)
  /\ UNCHANGED <<renews, pkg, cStatus, cUsed, cBudget, own, reserved, cQueued, cHow, reaped>>

\* posix_spawn: its budget comes out of what the job has left, which the job sets aside, or is its
\* package's alone.
Spawn ==
  /\ pStatus = "running" /\ cStatus = "none" /\ Left > 0
  /\ own' = (renews \/ pkg < Left)
  /\ cBudget' = IF own' THEN pkg ELSE Left
  /\ reserved' = IF renews THEN 0 ELSE cBudget'
  /\ cStatus' = "running"
  /\ UNCHANGED <<renews, pkg, pStatus, pUsed, pQueued, cUsed, cQueued, cHow, reaped, spent>>

\* waitpid on the running child: the job stops until it ends.
Wait ==
  /\ pStatus = "running" /\ cStatus = "running" /\ pQueued = 0
  /\ pStatus' = "waiting"
  /\ UNCHANGED <<renews, pkg, pUsed, pQueued, cStatus, cUsed, cBudget, own, reserved, cQueued, cHow, reaped, spent>>

\* The child ends, and in the same fact the job learns it, gets back the reservation, pays what
\* the child used and goes on (or ends with it, when the child used a budget they shared).
EndChild(how) ==
  /\ cStatus' = "ended" /\ cHow' = how /\ cQueued' = 0 /\ reaped' = TRUE
  /\ reserved' = 0
  /\ pUsed' = pUsed + cUsed'
  /\ pStatus' = IF how = "xcpu" /\ ~own THEN "ended"
                ELSE IF pStatus = "waiting" THEN IF pQueued > 0 THEN "ended" ELSE "running"
                ELSE pStatus
  /\ pQueued' = IF pStatus' = "ended" THEN 0 ELSE pQueued

\* The child runs a slice: a queued signal ends it at the boundary, a used budget with SIGXCPU,
\* or it exits by itself.
ChildRun ==
  /\ cStatus = "running"
  /\ \/ cQueued > 0 /\ UNCHANGED <<cUsed, spent>> /\ EndChild("signal")
     \/ cQueued = 0 /\ cUsed = cBudget /\ UNCHANGED <<cUsed, spent>> /\ EndChild("xcpu")
     \/ cQueued = 0 /\ cUsed < cBudget /\ cUsed' = cUsed + 1 /\ spent' = spent + 1
        /\ UNCHANGED <<pStatus, pUsed, pQueued, cStatus, reserved, cQueued, cHow, reaped>>
     \/ cQueued = 0 /\ cUsed < cBudget /\ cUsed' = cUsed + 1 /\ spent' = spent + 1 /\ EndChild("exit")
  /\ UNCHANGED <<renews, pkg, cBudget, own>>

\* Ctrl-C at the job's terminal: queued for the job and, while it waits for the child, the child.
CtrlC ==
  /\ pStatus \in {"running", "waiting"} /\ pQueued < MaxSignals
  /\ pQueued' = pQueued + 1
  /\ cQueued' = IF pStatus = "waiting" /\ cStatus = "running" THEN cQueued + 1 ELSE cQueued
  /\ UNCHANGED <<renews, pkg, pStatus, pUsed, cStatus, cUsed, cBudget, own, reserved, cHow, reaped, spent>>

\* SIGKILL ends the job and the child it started.
Kill ==
  /\ pStatus # "ended"
  /\ pStatus' = "ended" /\ pQueued' = 0
  /\ IF cStatus = "running"
       THEN cStatus' = "ended" /\ cHow' = "killed" /\ cQueued' = 0
       ELSE UNCHANGED <<cStatus, cHow, cQueued>>
  /\ UNCHANGED <<renews, pkg, pUsed, cUsed, cBudget, own, reserved, reaped, spent>>

Next == ParentRun \/ Spawn \/ Wait \/ ChildRun \/ CtrlC \/ Kill

TypeOK ==
  /\ pStatus \in {"running", "waiting", "ended"} /\ cStatus \in {"none", "running", "ended"}
  /\ pUsed \in 0..(3 * Budget) /\ cUsed \in 0..(Budget + 1) /\ reserved \in 0..(Budget + 1)
  /\ pQueued \in 0..MaxSignals /\ cQueued \in 0..MaxSignals
  /\ cHow \in {"none", "exit", "signal", "xcpu", "killed"} /\ reaped \in BOOLEAN /\ spent \in 0..(3 * Budget)
\* The job and its child together never use more than the job's budget, and the job's ledger
\* counts all of it once it learned how the child ended. Only the latter holds of a job that renews.
WithinBudget == (~renews => spent <= Budget) /\ (reaped => pUsed = spent)
\* While the child runs, the job holds back exactly its budget, and it stays within it.
ReservedCoversChild == cStatus = "running" => ((~renews => reserved = cBudget) /\ cUsed <= cBudget)
\* Once the job learned how the child ended, nothing stays set aside.
Released == reaped => reserved = 0
\* A job never waits for a child that has ended.
NoWaitOnEnded == pStatus = "waiting" => cStatus = "running"
\* Ctrl-C while the job waits for its child reaches the child too.
ChainGetsCtrlC == (pStatus = "waiting" /\ pQueued > 0) => cQueued > 0
\* A child that used a budget it shared with the job leaves the job none: the job ends.
SharedEndsBoth == (cHow = "xcpu" /\ ~own) => pStatus = "ended"
\* A job whose budget renews shares none with its child, and holds none back for it.
RenewsSharesNone == (renews /\ cStatus # "none") => (own /\ reserved = 0)
====
