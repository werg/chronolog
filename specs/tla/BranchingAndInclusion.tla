---- MODULE BranchingAndInclusion ----
\* Formal TLA+ specification of Chronolog Branching, Source-Prefix Coverage vs. Applied-Effect Keys,
\* and Atomic History Inclusion (docs/FORKS.md, CRDT_CONTRACT.md §1).

EXTENDS Naturals, FiniteSets

CONSTANTS
  SourceOps     \* e.g. {1, 2, 3}

VARIABLES
  originPrefix,     \* Immutable source prefix copied into child at branch creation
  childStateCount,  \* Number of effects applied in child (tracks exact effect multiset)
  appliedCount,     \* Function [SourceOps -> 0..2] count of times each source op was applied in child
  allowedSources,   \* Destination $admission.logTargets allowed source ops
  importerCanAct    \* Whether destination importer currently holds writer role

vars == <<originPrefix, childStateCount, appliedCount, allowedSources, importerCanAct>>

TypeOK ==
  /\ originPrefix \subseteq SourceOps
  /\ childStateCount \in 0..10
  /\ appliedCount \in [SourceOps -> 0..2]
  /\ allowedSources \subseteq SourceOps
  /\ importerCanAct \in BOOLEAN

Init ==
  /\ originPrefix = {1}
  /\ childStateCount = 1
  /\ appliedCount = [op \in SourceOps |-> IF op = 1 THEN 1 ELSE 0]
  /\ allowedSources = {2}
  /\ importerCanAct = TRUE

\* Late earlier parent op arrives: NEVER alters originPrefix or double-applies covered ops
ReceiveRawParentOp(op) ==
  /\ op \in SourceOps
  /\ op \in allowedSources
  /\ op \notin originPrefix          \* Explicit prefix coverage blocks re-applying source prefix!
  /\ appliedCount[op] = 0            \* Applied-effect map blocks double application!
  /\ appliedCount' = [appliedCount EXCEPT ![op] = @ + 1]
  /\ childStateCount' = childStateCount + 1
  /\ UNCHANGED <<originPrefix, allowedSources, importerCanAct>>

\* Historical cherry-pick (importedFrom): checks applied-effect map so raw follow + import never double-apply
CherryPick(op) ==
  /\ importerCanAct
  /\ op \in SourceOps
  /\ op \in allowedSources
  /\ appliedCount[op] = 0
  /\ appliedCount' = [appliedCount EXCEPT ![op] = @ + 1]
  /\ childStateCount' = childStateCount + 1
  /\ UNCHANGED <<originPrefix, allowedSources, importerCanAct>>

\* Atomic historyInclusion over subset S:
\* - Preflights all ops against PRE-inclusion allowedSources & importerCanAct
\* - Removes importer inside inclusion without retroactively revoking the enclosing op!
\* - Any failure rolls back the entire batch atomically (UNCHANGED)
AtomicHistoryInclusionSuccess(S, revokeImporter) ==
  /\ importerCanAct
  /\ S \subseteq SourceOps
  /\ S # {}
  /\ S \subseteq allowedSources
  /\ \A op \in S : appliedCount[op] = 0
  /\ appliedCount' = [op \in SourceOps |-> IF op \in S THEN appliedCount[op] + 1 ELSE appliedCount[op]]
  /\ childStateCount' = childStateCount + Cardinality(S)
  /\ importerCanAct' = IF revokeImporter THEN FALSE ELSE importerCanAct
  /\ UNCHANGED <<originPrefix, allowedSources>>

\* The first operation can execute but the second is disallowed or already applied.
\* Any staged update must disappear along with the rejected batch.
AtomicHistoryInclusionFailure(first, second) ==
  /\ importerCanAct
  /\ first \in allowedSources /\ appliedCount[first] = 0
  /\ (second \notin allowedSources \/ appliedCount[second] > 0)
  /\ childStateCount' = childStateCount
  /\ UNCHANGED <<originPrefix, appliedCount, allowedSources, importerCanAct>>

\* Admin grants a new source op for future operations (never retroactively within same inclusion)
GrantSource(op) ==
  /\ op \in SourceOps
  /\ allowedSources' = allowedSources \cup {op}
  /\ UNCHANGED <<originPrefix, childStateCount, appliedCount, importerCanAct>>

Next ==
  \/ \E op \in SourceOps : ReceiveRawParentOp(op) \/ CherryPick(op) \/ GrantSource(op)
  \/ \E S \in SUBSET SourceOps, rev \in BOOLEAN : AtomicHistoryInclusionSuccess(S, rev)
  \/ \E i, j \in SourceOps : AtomicHistoryInclusionFailure(i, j)

\* ---- Invariants ----

\* 1. No source operation effect is EVER applied more than once across prefix, follow, cherry-pick, or inclusion.
InvNoDoubleApplication ==
  \A op \in SourceOps : appliedCount[op] <= 1

\* 2. Branch origin prefix is immutable against late parent arrivals.
InvOriginPrefixImmutable ==
  originPrefix = {1}

\* 3. Child state count always matches exact cardinality of applied effects (no partial rollback leakage).
InvEffectCountExact ==
  childStateCount = Cardinality({op \in SourceOps : appliedCount[op] = 1})

====
