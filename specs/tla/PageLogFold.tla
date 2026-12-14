---- MODULE PageLogFold ----
\* Bounded model of a page-log domain fold on two replicas holding the same settled facts.
\* Each fact's outcome is a deterministic function of the log (`Verdict`). Replica A never
\* faults. Replica B may lack the content a fact's program reads (`heldB`) and may suffer a host
\* fault (a crashed sandbox, a failed fetch) at any time; it fetches content and recovers later.
\* A fault of B never decides a fact: B's fold stops before the fact (`waiting`), commits nothing
\* of it or after it, and goes on once the fault is gone. Checkpoints B publishes hold only
\* decided facts.
\*
\* Content reads are a function of the facts, not of what anyone holds. A fact's program reads
\* only content the fact declares (`kind = "declared"`); reaching for content it does not declare
\* (`"undeclared"`) is its deterministic refusal, decided before any read. The service settles a
\* fact only when it holds the content the fact declares (`pub`), and refuses it otherwise; B
\* fetches content only from the service. So a settled fact's fold never waits on content the
\* service lacks: one writer naming content nobody publishes cannot stall the domain. A fact here is
\* public or private alike: a sealed fact declares its content in clear on its envelope (the
\* content ids the service stores, encrypted manifest roots), signed and equal to the sealed fact's
\* own list, so the service decides settlement and replicas decide reads from the same declaration.
\*
\* Declared content is a tree (root, mid, leaf) that a fact's program reads whole, as a WASI run
\* reads its package. B's interruption names the node it lacks and the tree it belongs to, and B
\* fetches either one node per restart or the whole named tree in one closure answer. A closure
\* answer carries the requested root and whatever else the host chooses; B admits the answer only
\* when each node it carries is the root or linked by a node before it, so a host cannot make B
\* store content nothing B asked for links (`other`, a node someone else published).
EXTENDS Naturals

CONSTANTS N

Facts == 1..N
Kinds == {"plain", "declared", "undeclared"}
Statuses == {"pending", "settled", "refused"}
Outcomes == {"none", "accepted", "rejected", "refused"}
Tree == {"root", "mid", "leaf"}
Nodes == Tree \cup {"other"}
\* What B's interruption names: nothing (no fold stopped), a host fault, only the missing node,
\* or that node and the tree it belongs to
Waits == {"nothing", "fault", "node", "tree"}
\* The tree's links, root to leaf
Links(n) == CASE n = "root" -> {"mid"} [] n = "mid" -> {"leaf"} [] OTHER -> {}
\* The nodes of answer S that B admits: the requested root, then what admitted nodes link
Linked(S) ==
  LET r == S \cap {"root"}
      m == S \cap UNION {Links(n) : n \in r}
  IN r \cup m \cup (S \cap UNION {Links(n) : n \in m})

VARIABLES
  kind,     \* What each fact's program reads: nothing, content it declares, content it does not
  pub,      \* The service holds the content (a writer put it on the log)
  status,   \* Each submitted fact: settled, or refused by the service
  sub,      \* Facts submitted so far, in order
  cursorA,  \* Facts A folded (a prefix of the submitted order)
  outA,     \* A's committed outcome per fact
  cursorB,  \* Facts B folded
  outB,     \* B's committed outcome per fact
  heldB,    \* The content nodes B holds
  fault,    \* A host fault affects B now
  waiting,  \* The fact B's fold stopped before (0: none)
  named,    \* What B's interruption names
  cp        \* Facts B's last published checkpoint covers (0: none)

vars == <<kind, pub, status, sub, cursorA, outA, cursorB, outB, heldB, fault, waiting, named, cp>>

\* The fold opens the fact's content only when the fact declares it
Reads(i) == kind[i] = "declared"
\* What every replica decides for a submitted fact (the program also refuses fact 2, say)
Verdict(i) ==
  CASE status[i] = "refused" -> "refused"
    [] kind[i] = "undeclared" -> "rejected"
    [] i = 2 -> "rejected"
    [] OTHER -> "accepted"

Init ==
  /\ kind \in [Facts -> Kinds]
  /\ pub \in BOOLEAN
  /\ status = [i \in Facts |-> "pending"]
  /\ sub = 0
  /\ cursorA = 0
  /\ outA = [i \in Facts |-> "none"]
  /\ cursorB = 0
  /\ outB = [i \in Facts |-> "none"]
  /\ heldB \in {{}, Tree}
  /\ fault \in BOOLEAN
  /\ waiting = 0
  /\ named = "nothing"
  /\ cp = 0

\* A writer puts the content on the log
Publish ==
  /\ ~pub
  /\ pub' = TRUE
  /\ UNCHANGED <<kind, status, sub, cursorA, outA, cursorB, outB, heldB, fault, waiting, named, cp>>

\* The service settles the next fact only holding the content it declares
Submit ==
  /\ sub < N
  /\ status' = [status EXCEPT ![sub + 1] = IF Reads(sub + 1) /\ ~pub THEN "refused" ELSE "settled"]
  /\ sub' = sub + 1
  /\ UNCHANGED <<kind, pub, cursorA, outA, cursorB, outB, heldB, fault, waiting, named, cp>>

\* A fetches what a fact reads from the service
FoldA ==
  /\ cursorA < sub
  /\ (status[cursorA + 1] = "refused" \/ ~Reads(cursorA + 1) \/ pub)
  /\ outA' = [outA EXCEPT ![cursorA + 1] = Verdict(cursorA + 1)]
  /\ cursorA' = cursorA + 1
  /\ UNCHANGED <<kind, pub, status, sub, cursorB, outB, heldB, fault, waiting, named, cp>>

\* B decides the next fact only with the content it reads and no host fault
CanFoldB(i) == ~fault /\ (status[i] = "refused" \/ ~Reads(i) \/ Tree \subseteq heldB)

FoldB ==
  /\ cursorB < sub
  /\ CanFoldB(cursorB + 1)
  /\ outB' = [outB EXCEPT ![cursorB + 1] = Verdict(cursorB + 1)]
  /\ cursorB' = cursorB + 1
  /\ waiting' = 0
  /\ named' = "nothing"
  /\ UNCHANGED <<kind, pub, status, sub, cursorA, outA, heldB, fault, cp>>

\* Otherwise the fold stops before it: no outcome, the cursor stays, B reports what it waits for:
\* the fault, or the node it lacks and the tree that node belongs to
InterruptB ==
  /\ cursorB < sub
  /\ ~CanFoldB(cursorB + 1)
  /\ waiting' = cursorB + 1
  /\ named' = IF fault THEN "fault" ELSE "tree"
  /\ UNCHANGED <<kind, pub, status, sub, cursorA, outA, cursorB, outB, heldB, fault, cp>>

\* B fetches one node it lacks from the service, which must hold it
FetchB(n) ==
  /\ n \in Tree \ heldB
  /\ pub
  /\ ~fault
  /\ heldB' = heldB \cup {n}
  /\ UNCHANGED <<kind, pub, status, sub, cursorA, outA, cursorB, outB, fault, waiting, named, cp>>

\* B asks for the tree its interruption named; the host answers with any nodes it holds (it
\* cannot forge one: a node is its hash). B admits a whole answer whose nodes the root links,
\* and refuses any other answer, admitting none of it.
FetchTreeB(S) ==
  /\ named = "tree"
  /\ ~fault
  /\ S \subseteq (IF pub THEN Tree ELSE {}) \cup {"other"}
  /\ heldB' = IF S \subseteq Linked(S) THEN heldB \cup S ELSE heldB
  /\ UNCHANGED <<kind, pub, status, sub, cursorA, outA, cursorB, outB, fault, waiting, named, cp>>

FaultB(f) ==
  /\ fault' = f
  /\ UNCHANGED <<kind, pub, status, sub, cursorA, outA, cursorB, outB, heldB, waiting, named, cp>>

\* A checkpoint is taken of the folded prefix, never past where the fold stands
PublishCheckpointB ==
  /\ cp' = cursorB
  /\ UNCHANGED <<kind, pub, status, sub, cursorA, outA, cursorB, outB, heldB, fault, waiting, named>>

Next ==
  \/ Publish
  \/ Submit
  \/ FoldA
  \/ FoldB
  \/ InterruptB
  \/ \E n \in Tree : FetchB(n)
  \/ \E S \in SUBSET Nodes : FetchTreeB(S)
  \/ \E f \in BOOLEAN : FaultB(f)
  \/ PublishCheckpointB

TypeOK ==
  /\ kind \in [Facts -> Kinds]
  /\ pub \in BOOLEAN
  /\ status \in [Facts -> Statuses]
  /\ sub \in 0..N
  /\ cursorA \in 0..N
  /\ cursorB \in 0..N
  /\ outA \in [Facts -> Outcomes]
  /\ outB \in [Facts -> Outcomes]
  /\ heldB \subseteq Nodes
  /\ fault \in BOOLEAN
  /\ waiting \in 0..N
  /\ named \in Waits
  /\ cp \in 0..N

\* No fault of B, and nothing B happens to hold, decides a fact: what B committed is what every replica decides
NoFaultDecides == \A i \in Facts : outB[i] # "none" => outB[i] = Verdict(i)
\* A fact refused on one replica is never accepted on the other, and the other way round
ReplicaAgreement == \A i \in Facts : (outA[i] # "none" /\ outB[i] # "none") => outA[i] = outB[i]
\* B's fold is a prefix: nothing is folded past the fact it stopped before
PrefixFold == \A i \in Facts : (outB[i] # "none") <=> (i <= cursorB)
WaitingIsNextFact == waiting # 0 => (waiting = cursorB + 1 /\ outB[waiting] = "none")
\* Replicas that folded as far agree on everything (the same state root)
SameCutSameState == cursorA = cursorB => outA = outB
CheckpointDecided == cp <= cursorB /\ \A i \in 1..cp : outB[i] = Verdict(i)
\* The service holds the content of every settled fact that reads any
SettledContentHeld == \A i \in Facts : (status[i] = "settled" /\ Reads(i)) => pub
\* A settled fact's fold never waits on content the service lacks: when no fault holds B back
\* from the next fact, what it lacks it can fetch
NoWaitOnUnpublished == (cursorB < sub /\ ~fault /\ ~CanFoldB(cursorB + 1)) => pub
\* The fault-free replica is never blocked on a settled fact
FaultFreeNeverBlocks == cursorA < sub => (status[cursorA + 1] = "refused" \/ ~Reads(cursorA + 1) \/ pub)
\* B holds only content it asked for or that content links: no answer stores anything else
HeldOnlyLinked == heldB \subseteq Tree
\* A fold stopped for content names the tree it reads, so one closure answer can bring all of it
WaitNamesTree == (waiting # 0 /\ named # "fault") => named = "tree"
\* When B waits on a named tree, the honest answer (the whole tree) is one B admits, so one
\* answer brings everything the fact reads
HonestAnswerAdmitted == named = "tree" => Linked(Tree) = Tree
====
