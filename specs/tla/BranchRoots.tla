---- MODULE BranchRoots ----
\* Bounded model of C1 (a log beginning with programs below programs) and
\* C2 (a single branch hash for a topic and all topics below it, with canonical pruning).
\*
\* Each rule constant is TRUE in BranchRoots.cfg and set to FALSE in a dedicated
\* mutant configuration to prove non-vacuity of every invariant:
\*   BranchRoots.cfg          -> all invariants hold
\*   BranchRoots-twice.cfg    -> CheckBeginOnce = FALSE     -> violates BegunOnce
\*   BranchRoots-deep.cfg     -> CheckLayerLimit = FALSE    -> violates LayersBounded
\*   BranchRoots-leak.cfg     -> HierarchicalBranch = FALSE -> violates BranchIsolated
\*   BranchRoots-noprune.cfg  -> PruneEmptyDirs = FALSE     -> violates CanonicalBranch
\*   BranchRoots-orphan.cfg   -> CascadeEnd = FALSE         -> violates ParentBeforeChild
EXTENDS Naturals, FiniteSets

CONSTANTS
  MaxLayers,
  CheckBeginOnce,
  CheckLayerLimit,
  HierarchicalBranch,
  PruneEmptyDirs,
  CascadeEnd

VARIABLES
  started,    \* Whether genesis start has run
  row,        \* At each topic: "free", "on", or "ended"
  val,        \* Topic state value (0 = empty, 1 = non-empty state)
  layer,      \* Depth of each begun program (1..MaxLayers+1, 0 if none)
  begunCount, \* How many times each topic has been begun (genesis + runtime)
  dirs,       \* Intermediate directory nodes currently present in the state tree
  isolated    \* Whether every outside mutation preserved `book`'s branch hash

vars == <<started, row, val, layer, begunCount, dirs, isolated>>

Topics == {
  "rules", "frozen", "book", "book/acc", "book/sub/data",
  "book/thing", "book/thing/part", "book/thing/part/deep"
}
SubTopics == {"book", "book/thing", "book/thing/part", "book/thing/part/deep"}
BookTopics == {"book", "book/acc", "book/sub/data", "book/thing", "book/thing/part", "book/thing/part/deep"}
Dirs == {"book", "book/sub", "book/thing", "book/thing/part"}

Parent(t) ==
  CASE t = "book"                 -> "rules"
    [] t = "frozen"               -> "rules"
    [] t = "book/acc"             -> "book"
    [] t = "book/sub/data"        -> "book"
    [] t = "book/thing"           -> "book"
    [] t = "book/thing/part"      -> "book/thing"
    [] t = "book/thing/part/deep" -> "book/thing/part"
    [] OTHER                      -> "none"

Ancestors(t) ==
  CASE t = "book/acc"             -> {"book"}
    [] t = "book/sub/data"        -> {"book", "book/sub"}
    [] t = "book/thing"           -> {"book"}
    [] t = "book/thing/part"      -> {"book", "book/thing"}
    [] t = "book/thing/part/deep" -> {"book", "book/thing", "book/thing/part"}
    [] OTHER                      -> {}

Descendants(t) ==
  CASE t = "book/thing"      -> {"book/thing/part", "book/thing/part/deep"}
    [] t = "book/thing/part" -> {"book/thing/part/deep"}
    [] OTHER                 -> {}

NonEmpty(r, v) == { t \in Topics : r[t] # "free" \/ v[t] # 0 }
ExpectedDirs(r, v) == { d \in Dirs : \E t \in NonEmpty(r, v) : d \in Ancestors(t) }

\* Branch hash for `book`: with C2 (HierarchicalBranch = TRUE), hashes ONLY topics at/below `book`.
\* Without C2 (HierarchicalBranch = FALSE), flat domain root includes `rules` and `frozen`.
BranchHash(r, v) ==
  IF HierarchicalBranch
  THEN [t \in BookTopics |-> IF r[t] = "free" /\ v[t] = 0 THEN <<"empty", 0>> ELSE <<r[t], v[t]>>]
  ELSE [t \in Topics     |-> IF r[t] = "free" /\ v[t] = 0 THEN <<"empty", 0>> ELSE <<r[t], v[t]>>]

Init ==
  /\ started = FALSE
  /\ row = [t \in Topics |-> "free"]
  /\ val = [t \in Topics |-> 0]
  /\ layer = [t \in Topics |-> 0]
  /\ begunCount = [t \in Topics |-> 0]
  /\ dirs = {}
  /\ isolated = TRUE

\* C1: Genesis `start` begins `rules` (layer 1), `book` (layer 2), and optionally `book/thing` (layer 3),
\* with initial state in `book/acc`.
StartGenesis(withThing) ==
  /\ ~started
  /\ started' = TRUE
  /\ row' = [t \in Topics |->
       IF t \in {"rules", "book"} \/ (withThing /\ t = "book/thing") THEN "on" ELSE "free"]
  /\ val' = [t \in Topics |->
       IF t = "book/acc" THEN 1 ELSE IF withThing /\ t = "book/thing" THEN 1 ELSE 0]
  /\ layer' = [t \in Topics |->
       IF t = "rules" THEN 1
       ELSE IF t = "book" THEN 2
       ELSE IF withThing /\ t = "book/thing" THEN 3
       ELSE 0]
  /\ begunCount' = [t \in Topics |->
       IF t \in {"rules", "book"} \/ (withThing /\ t = "book/thing") THEN 1 ELSE 0]
  /\ dirs' = ExpectedDirs(row', val')
  /\ UNCHANGED <<isolated>>

\* Runtime `begins`: a running parent begins a child topic.
BeginBelow(t) ==
  /\ started
  /\ t \in {"book/thing", "book/thing/part", "book/thing/part/deep"}
  /\ row[Parent(t)] = "on"
  /\ (CheckLayerLimit => layer[Parent(t)] < MaxLayers)
  /\ (CheckBeginOnce => (row[t] = "free" /\ val[t] = 0))
  /\ begunCount[t] < 2
  /\ row' = [row EXCEPT ![t] = "on"]
  /\ val' = [val EXCEPT ![t] = 1]
  /\ layer' = [layer EXCEPT ![t] = layer[Parent(t)] + 1]
  /\ begunCount' = [begunCount EXCEPT ![t] = @ + 1]
  /\ dirs' = IF PruneEmptyDirs THEN ExpectedDirs(row', val') ELSE (dirs \cup Ancestors(t))
  /\ UNCHANGED <<started, isolated>>

\* Mutate a topic outside `book` (`rules` or `frozen`): must never change `BranchHash`.
MutateOutside(t, v) ==
  /\ started
  /\ t \in {"rules", "frozen"}
  /\ v \in 0..1
  /\ val[t] # v
  /\ val' = [val EXCEPT ![t] = v]
  /\ isolated' = (isolated /\ BranchHash(row, val') = BranchHash(row, val))
  /\ UNCHANGED <<started, row, layer, begunCount, dirs>>

\* Mutate a plain or sub-program topic inside `book` (writing or clearing its value).
MutateInside(t, v) ==
  /\ started
  /\ t \in {"book/acc", "book/sub/data", "book/thing", "book/thing/part"}
  /\ (t \in {"book/acc", "book/sub/data"} \/ row[t] = "on")
  /\ v \in 0..1
  /\ val[t] # v
  /\ val' = [val EXCEPT ![t] = v]
  /\ dirs' = IF PruneEmptyDirs THEN ExpectedDirs(row, val')
             ELSE IF v > 0 THEN (dirs \cup Ancestors(t)) ELSE dirs
  /\ UNCHANGED <<started, row, layer, begunCount, isolated>>

\* End a running sub-program: takes along running descendants (when CascadeEnd = TRUE),
\* and keeps its row as "ended" so its name can never be begun again.
EndBelow(t) ==
  /\ started
  /\ t \in {"book/thing", "book/thing/part"}
  /\ row[t] = "on"
  /\ LET endedSet == {t} \cup (IF CascadeEnd THEN { u \in Descendants(t) : row[u] = "on" } ELSE {})
     IN /\ row' = [u \in Topics |-> IF u \in endedSet THEN "ended" ELSE row[u]]
        /\ val' = [u \in Topics |-> IF u \in endedSet THEN 0 ELSE val[u]]
        /\ dirs' = IF PruneEmptyDirs THEN ExpectedDirs(row', val') ELSE dirs
  /\ UNCHANGED <<started, layer, begunCount, isolated>>

Next ==
  \/ \E w \in BOOLEAN : StartGenesis(w)
  \/ \E t \in {"book/thing", "book/thing/part", "book/thing/part/deep"} : BeginBelow(t)
  \/ \E t \in {"book/thing", "book/thing/part"} : EndBelow(t)
  \/ \E t \in {"rules", "frozen"}, v \in 0..1 : MutateOutside(t, v)
  \/ \E t \in {"book/acc", "book/sub/data", "book/thing", "book/thing/part"}, v \in 0..1 : MutateInside(t, v)

\* Invariants:
\* (1) Mutations outside `book` never change `book`'s branch hash (C2).
BranchIsolated == isolated
\* (2) Layer depth never exceeds MaxLayers (C1).
LayersBounded == \A t \in Topics : layer[t] <= MaxLayers
\* (3) Every running sub-program has a running parent of smaller layer (C1).
ParentBeforeChild == \A t \in SubTopics :
  row[t] = "on" => (row[Parent(t)] = "on" /\ layer[t] = layer[Parent(t)] + 1)
\* (4) No topic is begun more than once, across genesis and runtime (C1).
BegunOnce == \A t \in Topics : begunCount[t] <= 1
\* (5) Directory nodes in the tree are canonical (empty directories pruned, C2).
CanonicalBranch == dirs = ExpectedDirs(row, val)
====
