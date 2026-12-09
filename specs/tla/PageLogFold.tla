---- MODULE PageLogFold ----
\* Bounded model of a page-log domain fold on two replicas holding the same settled facts.
\* Each fact's outcome is a deterministic function of the log (`Verdict`). Replica A never
\* faults. Replica B may lack the content a fact's program reads (`held`) and may suffer a host
\* fault (a crashed sandbox, a failed fetch) at any time; it fetches content and recovers later.
\* A fault of B never decides a fact: B's fold stops before the fact (`waiting`), commits nothing
\* of it or after it, and goes on once the fault is gone. Checkpoints B publishes hold only
\* decided facts.
EXTENDS Naturals

CONSTANTS N

Facts == 1..N
Outcomes == {"none", "accepted", "rejected"}
\* What every replica that folds fact i decides (the program's refusal of fact 2, say)
Verdict == [i \in Facts |-> IF i = 2 THEN "rejected" ELSE "accepted"]

VARIABLES
  cursorA,  \* Facts A folded (a prefix of the settled order)
  outA,     \* A's committed outcome per fact
  cursorB,  \* Facts B folded
  outB,     \* B's committed outcome per fact
  held,     \* Facts whose content B holds
  fault,    \* A host fault affects B now
  waiting,  \* The fact B's fold stopped before (0: none)
  cp        \* Facts B's last published checkpoint covers (0: none)

vars == <<cursorA, outA, cursorB, outB, held, fault, waiting, cp>>

Init ==
  /\ cursorA = 0
  /\ outA = [i \in Facts |-> "none"]
  /\ cursorB = 0
  /\ outB = [i \in Facts |-> "none"]
  /\ held \in SUBSET Facts
  /\ fault \in BOOLEAN
  /\ waiting = 0
  /\ cp = 0

FoldA ==
  /\ cursorA < N
  /\ outA' = [outA EXCEPT ![cursorA + 1] = Verdict[cursorA + 1]]
  /\ cursorA' = cursorA + 1
  /\ UNCHANGED <<cursorB, outB, held, fault, waiting, cp>>

\* B decides the next fact only with its content and no host fault
FoldB ==
  /\ cursorB < N
  /\ cursorB + 1 \in held
  /\ ~fault
  /\ outB' = [outB EXCEPT ![cursorB + 1] = Verdict[cursorB + 1]]
  /\ cursorB' = cursorB + 1
  /\ waiting' = 0
  /\ UNCHANGED <<cursorA, outA, held, fault, cp>>

\* Otherwise the fold stops before it: no outcome, the cursor stays, B reports what it waits for
InterruptB ==
  /\ cursorB < N
  /\ (cursorB + 1 \notin held \/ fault)
  /\ waiting' = cursorB + 1
  /\ UNCHANGED <<cursorA, outA, cursorB, outB, held, fault, cp>>

FetchB(i) ==
  /\ i \notin held
  /\ held' = held \cup {i}
  /\ UNCHANGED <<cursorA, outA, cursorB, outB, fault, waiting, cp>>

FaultB(f) ==
  /\ fault' = f
  /\ UNCHANGED <<cursorA, outA, cursorB, outB, held, waiting, cp>>

\* A checkpoint is taken of the folded prefix, never past where the fold stands
PublishCheckpointB ==
  /\ cp' = cursorB
  /\ UNCHANGED <<cursorA, outA, cursorB, outB, held, fault, waiting>>

Next ==
  \/ FoldA
  \/ FoldB
  \/ InterruptB
  \/ \E i \in Facts : FetchB(i)
  \/ \E f \in BOOLEAN : FaultB(f)
  \/ PublishCheckpointB

TypeOK ==
  /\ cursorA \in 0..N
  /\ cursorB \in 0..N
  /\ outA \in [Facts -> Outcomes]
  /\ outB \in [Facts -> Outcomes]
  /\ held \in SUBSET Facts
  /\ fault \in BOOLEAN
  /\ waiting \in 0..N
  /\ cp \in 0..N

\* No fault of B decides a fact: whatever B committed is what every replica decides
NoFaultDecides == \A i \in Facts : outB[i] # "none" => outB[i] = Verdict[i]
\* A fact refused on one replica is never accepted on the other, and the other way round
ReplicaAgreement == \A i \in Facts : (outA[i] # "none" /\ outB[i] # "none") => outA[i] = outB[i]
\* B's fold is a prefix: nothing is folded past the fact it stopped before
PrefixFold == \A i \in Facts : (outB[i] # "none") <=> (i <= cursorB)
WaitingIsNextFact == waiting # 0 => (waiting = cursorB + 1 /\ outB[waiting] = "none")
\* Replicas that folded as far agree on everything (the same state root)
SameCutSameState == cursorA = cursorB => outA = outB
CheckpointDecided == cp <= cursorB /\ \A i \in 1..cp : outB[i] = Verdict[i]
====
