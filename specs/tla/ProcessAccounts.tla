---- MODULE ProcessAccounts ----
\* Whose writes a step of a job sends (docs/WASI_PROCESSES.md, "Whose writes a step sends"): `mayWrite` in `wasi-proc-v3-quantum.ts` and `waitsFor`
\* in `proc-tree.mjs`.
\*
\*   - A step's writes go out as its signer's. The job's starter begins it; its first process may start a second one, which begins with its account.
\*   - A process that reads what an account typed writes for that account from then on.
\*   - A step runs in any order. Where a process comes to write for another than the signer, the step is made again from where it began without
\*     it; without its parent, where the step itself started it.
\*   - A process left out waits for the account it came to write for. A step of that account, or of the one it writes for now, runs it again.
EXTENDS Naturals, Sequences, FiniteSets
CONSTANTS
  MaxInput,    \* how much can be typed and not read
  Writes,      \* how often a process writes in its life
  TakesTyper   \* FALSE: a mutant in which reading does not change whom a process writes for
VARIABLES
  procs,   \* by number: whether it lives, whom it writes for, whom it waits for, what it has left to write, and who typed what it last read
  input,   \* who typed what waits to be read
  signer,  \* of the step that runs; "none" between steps
  held,    \* what that step leaves out
  before,  \* `procs` and `input` as it began
  staged,  \* its writes so far: whom each is by, and who signs it
  sent     \* all writes that have left
vars == <<procs, input, signer, held, before, staged, sent>>

Accounts == {"ada", "bob"}
Starter == "ada"
None == "none"
Procs == {1, 2}
Unborn == [live |-> FALSE, for |-> Starter, waits |-> None, left |-> 0, heard |-> Starter]

Init == /\ procs = [p \in Procs |-> IF p = 1 THEN [Unborn EXCEPT !.live = TRUE, !.left = Writes] ELSE Unborn]
        /\ input = <<>> /\ signer = None /\ held = {}
        /\ before = [procs |-> procs, input |-> input] /\ staged = {} /\ sent = {}

Type(a) == /\ signer = None /\ Len(input) < MaxInput /\ input' = Append(input, a)
           /\ UNCHANGED <<procs, signer, held, before, staged, sent>>

Begin(s) ==
  /\ signer = None /\ signer' = s
  /\ procs' = [p \in Procs |-> IF procs[p].waits = s \/ procs[p].for = s THEN [procs[p] EXCEPT !.waits = None] ELSE procs[p]]
  /\ held' = {p \in Procs : procs'[p].waits # None}
  /\ before' = [procs |-> procs', input |-> input]
  /\ staged' = {}
  /\ UNCHANGED <<input, sent>>

Runs(p) == signer # None /\ procs[p].live /\ p \notin held

Fork == /\ Runs(1) /\ ~procs[2].live /\ procs[2].left = 0
        /\ procs' = [procs EXCEPT ![2] = [live |-> TRUE, for |-> procs[1].for, waits |-> None, left |-> Writes, heard |-> procs[1].heard]]
        /\ UNCHANGED <<input, signer, held, before, staged, sent>>

Read(p) ==
  /\ Runs(p) /\ input # <<>>
  /\ procs' = [procs EXCEPT ![p].heard = Head(input), ![p].for = IF TakesTyper THEN Head(input) ELSE @]
  /\ input' = Tail(input)
  /\ UNCHANGED <<signer, held, before, staged, sent>>

Write(p) ==
  /\ Runs(p) /\ procs[p].left > 0 /\ procs[p].for = signer
  /\ staged' = staged \cup {[by |-> procs[p].heard, signed |-> signer]}
  /\ procs' = [procs EXCEPT ![p].left = @ - 1]
  /\ UNCHANGED <<input, signer, held, before, sent>>

Stop(p) ==
  /\ Runs(p) /\ procs[p].left > 0 /\ procs[p].for # signer
  /\ LET out == IF before.procs[p].live THEN p ELSE 1 IN
       /\ held' = held \cup {out}
       /\ procs' = [before.procs EXCEPT ![out].waits = procs[p].for]
       /\ before' = [procs |-> procs', input |-> before.input]
  /\ input' = before.input /\ staged' = {}
  /\ UNCHANGED <<signer, sent>>

Commit == /\ signer # None /\ signer' = None /\ sent' = sent \cup staged /\ staged' = {} /\ held' = {}
          /\ UNCHANGED <<procs, input, before>>

Next == \/ \E a \in Accounts : Type(a) \/ Begin(a)
        \/ \E p \in Procs : Read(p) \/ Write(p) \/ Stop(p)
        \/ Fork \/ Commit

\* What leaves was last told to the program by who signs it
SentByWhoTyped == \A w \in sent : w.by = w.signed
\* What a step leaves out is as it was
HeldUntouched == \A p \in held : procs[p] = before.procs[p]
\* What it starts again from has nothing of the step that was dropped
StagedBySigner == \A w \in staged : w.signed = signer
====
