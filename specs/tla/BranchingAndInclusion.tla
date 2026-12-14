---- MODULE BranchingAndInclusion ----
\* Bounded model of a page-log copy and the parent facts that reach it later (docs/FORKS.md,
\* `ForkOriginMetadata` and `ForkBase` in packages/peer-session/src/log-session-types.ts, the
\* fork-family command imports of packages/verify/src/fork-family-imports.property.test.ts).
\*
\* The child names its base in its genesis: the parent's facts it folded into its initial
\* bindings. Here that is fact 1, authored before the child's genesis time G. The parent keeps
\* authoring (facts 2 and 3, each with a target: its own `log`, its `lineage`, its `family`, or
\* another family). A parent fact reaches the child from the service or over a peer link, in any
\* order and any number of times. The child admits it exactly when its target covers the child
\* (`lineage` or `family`), it is not dated before the child's genesis (`BEFORE_GENESIS`) and the
\* child holds no entry of that id yet (`DUPLICATE_FACT`). An admitted fact keeps its original id.
\*
\* Not modelled: a fact of the base tail dated at or after G (a tail fact within the parent's
\* future skew). The child's admission has no guard against such a fact; this model checks only
\* bases dated before the child's genesis. The v2 atomic `historyInclusion` and its `$admission`
\* source allowlist have no page-log counterpart and are gone.

EXTENDS Naturals, FiniteSets

CONSTANTS
  Facts,  \* {1, 2, 3}: a fact's number is its author time
  G       \* the child's genesis time

Kinds == {"log", "lineage", "family", "other"}
Covers(k) == k \in {"lineage", "family"}

VARIABLES
  authored,  \* parent facts authored so far
  target,    \* [Facts -> Kinds \cup {"none"}]: each authored fact's target
  base,      \* the base the child's genesis names (fixed at its creation)
  entries,   \* [Facts -> 0..2]: entries of each fact id in the child
  count      \* entries the child's fold applied

vars == <<authored, target, base, entries, count>>

TypeOK ==
  /\ authored \subseteq Facts
  /\ target \in [Facts -> Kinds \cup {"none"}]
  /\ base \subseteq Facts
  /\ entries \in [Facts -> 0..2]
  /\ count \in 0..10

Init ==
  /\ authored = {1}
  /\ target = [f \in Facts |-> IF f = 1 THEN "family" ELSE "none"]
  /\ base = {1}
  /\ entries = [f \in Facts |-> 0]
  /\ count = 0

\* The parent authors a fact after the copy was made
Author(f, k) ==
  /\ f \notin authored
  /\ authored' = authored \cup {f}
  /\ target' = [target EXCEPT ![f] = k]
  /\ UNCHANGED <<base, entries, count>>

\* A parent fact reaches the child (service or peer link: the same check)
Admit(f) ==
  /\ f \in authored
  /\ Covers(target[f])
  /\ f >= G
  /\ entries[f] = 0
  /\ entries' = [entries EXCEPT ![f] = @ + 1]
  /\ count' = count + 1
  /\ UNCHANGED <<authored, target, base>>

Next ==
  \/ \E f \in Facts, k \in Kinds : Author(f, k)
  \/ \E f \in Facts : Admit(f)

\* ---- Invariants ----

\* 1. A fact id makes at most one entry in the child, however often and by whatever path it arrives.
InvOneEntryPerFact ==
  \A f \in Facts : entries[f] <= 1

\* 2. The base the child's genesis names never changes as later parent facts arrive.
InvBaseImmutable ==
  base = {1}

\* 3. No base fact (dated before the child's genesis) is applied again as an entry.
InvNoBaseReapplied ==
  \A f \in base : entries[f] = 0

\* 4. Only a fact whose target covers the child enters it.
InvTargetCovers ==
  \A f \in Facts : entries[f] > 0 => Covers(target[f])

\* 5. The fold applied exactly the admitted entries.
InvEntriesCounted ==
  count = Cardinality({f \in Facts : entries[f] = 1})

====
