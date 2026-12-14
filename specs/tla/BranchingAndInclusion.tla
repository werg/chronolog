---- MODULE BranchingAndInclusion ----
\* Bounded model of a page-log copy and the parent facts that reach it later (docs/FORKS.md,
\* `ForkOriginMetadata` and `ForkBase` in packages/peer-session/src/log-session-types.ts, the
\* fork-family command imports of packages/peer-session/src/family-imports.test.ts and
\* packages/verify/src/fork-family-imports.property.test.ts).
\*
\* The parent authors facts, each with a target (its own `log`, its `lineage`, its `family`, or
\* another family) and an author time from the service clock up to `Skew` ahead of it (a parent
\* clock ahead of the service's; the same millisecond is skew 0). The service clock moves on. At
\* any point the copy is made: its genesis names its base, the parent facts its creator folded into
\* the copy's initial bindings (here every fact authored so far, wherever it is dated), and a
\* creation time. A creator may date a genesis anywhere up to the service's freshness bound; every
\* replica takes it only if it is dated after every base fact (`FORK_BASE_AFTER_GENESIS`,
\* `assertForkBaseBeforeGenesis`), and `createLog` dates a copy past its base's newest fact.
\*
\* A parent fact reaches the copy by a family import, from the service or over a peer link, in any
\* order and any number of times. The copy admits it exactly when its target covers the copy
\* (`lineage` or `family`), it is not dated before the copy's genesis (`BEFORE_GENESIS`) and the
\* copy holds no entry of that id yet (`DUPLICATE_FACT`). An admitted fact keeps its original id.
\* So a base fact, the copy's same millisecond or future-dated ones included, is applied once: from
\* the base, never again as an entry. Only `Create` sets the base. The v2 atomic
\* `historyInclusion` and its `$admission` source allowlist have no page-log counterpart and are gone.

EXTENDS Naturals, FiniteSets

CONSTANTS
  Facts,    \* {1, 2, 3}: fact ids
  MaxNow,   \* the service clock's last value in this bound
  Skew      \* how far ahead of the service clock a fact may be dated

Kinds == {"log", "lineage", "family", "other"}
Covers(k) == k \in {"lineage", "family"}
Times == 0..(MaxNow + Skew + 1)

VARIABLES
  now,       \* the service clock
  authored,  \* parent facts authored so far
  time,      \* [Facts -> Times]: each authored fact's author time
  target,    \* [Facts -> Kinds \cup {"none"}]: each authored fact's target
  created,   \* whether the copy exists
  G,         \* the copy's genesis time (0 before it exists)
  base,      \* the base the copy's genesis names (set once, at its creation)
  entries,   \* [Facts -> 0..2]: entries of each fact id in the copy
  count      \* entries the copy's fold applied

vars == <<now, authored, time, target, created, G, base, entries, count>>

TypeOK ==
  /\ now \in 1..MaxNow
  /\ authored \subseteq Facts
  /\ time \in [Facts -> Times]
  /\ target \in [Facts -> Kinds \cup {"none"}]
  /\ created \in BOOLEAN
  /\ G \in Times
  /\ base \subseteq Facts
  /\ entries \in [Facts -> 0..2]
  /\ count \in 0..10

Init ==
  /\ now = 1
  /\ authored = {}
  /\ time = [f \in Facts |-> 0]
  /\ target = [f \in Facts |-> "none"]
  /\ created = FALSE
  /\ G = 0
  /\ base = {}
  /\ entries = [f \in Facts |-> 0]
  /\ count = 0

\* The service clock moves on
Tick ==
  /\ now < MaxNow
  /\ now' = now + 1
  /\ UNCHANGED <<authored, time, target, created, G, base, entries, count>>

\* The parent authors a fact, before or after the copy is made, dated at most Skew ahead
Author(f, k, t) ==
  /\ f \notin authored
  /\ t \in now..(now + Skew)
  /\ authored' = authored \cup {f}
  /\ time' = [time EXCEPT ![f] = t]
  /\ target' = [target EXCEPT ![f] = k]
  /\ UNCHANGED <<now, created, G, base, entries, count>>

\* Every replica's genesis check: a copy is dated after every fact of its base
DatedAfterBase(b, g) == \A f \in b : time[f] < g

\* The copy is made from the parent's current view, its genesis dated at g
Create(g) ==
  /\ ~created
  /\ g \in 1..(now + Skew + 1)
  /\ DatedAfterBase(authored, g)
  /\ created' = TRUE
  /\ G' = g
  /\ base' = authored
  /\ UNCHANGED <<now, authored, time, target, entries, count>>

\* A parent fact reaches the copy (import, service or peer link: the same check)
Admit(f) ==
  /\ created
  /\ f \in authored
  /\ Covers(target[f])
  /\ time[f] >= G
  /\ entries[f] = 0
  /\ entries' = [entries EXCEPT ![f] = @ + 1]
  /\ count' = count + 1
  /\ UNCHANGED <<now, authored, time, target, created, G, base>>

Next ==
  \/ Tick
  \/ \E f \in Facts, k \in Kinds, t \in Times : Author(f, k, t)
  \/ \E g \in Times : Create(g)
  \/ \E f \in Facts : Admit(f)

\* ---- Invariants ----

\* 1. A fact id makes at most one entry in the copy, however often and by whatever path it arrives.
InvOneEntryPerFact ==
  \A f \in Facts : entries[f] <= 1

\* 2. Every fact is applied once at most in the copy: from its base, or as one entry. A base fact
\*    dated at or after the copy's creation time is never applied again.
InvAppliedOnce ==
  \A f \in Facts : (IF f \in base THEN 1 ELSE 0) + entries[f] <= 1

\* 3. Only a fact whose target covers the copy enters it.
InvTargetCovers ==
  \A f \in Facts : entries[f] > 0 => Covers(target[f])

\* 4. The fold applied exactly the admitted entries.
InvEntriesCounted ==
  count = Cardinality({f \in Facts : entries[f] = 1})

\* 5. The base names only facts the parent authored, and nothing before the copy exists.
InvBaseHeld ==
  /\ base \subseteq authored
  /\ ~created => base = {}

====
