---- MODULE BranchingAndInclusion ----
\* Bounded model of a page-log copy and the parent facts that reach it later (docs/FORKS.md,
\* `ForkOriginMetadata` and `ForkBase` in packages/peer-session/src/log-session-types.ts, the
\* fork-family imports of packages/peer-session/src/log-session-foreign.ts `importFamilyFacts`,
\* `DomainFoldState.imported` in packages/kernel/src/domain-fold.ts, and
\* packages/peer-session/src/family-imports.test.ts and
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
\* The copy's signer closes windows as the copy is used: once it signed a statement past a time,
\* a fact dated before it that reaches the copy as itself is refused as late (docs/FINALITY.md).
\* A parent fact reaches the copy in any order and any number of times:
\* - as itself (service or peer link): only a `lineage` fact, the copy being in its lineage, not
\*   dated before the copy's genesis (`BEFORE_GENESIS`), in an open window, once (`DUPLICATE_FACT`).
\*   A `family` command enters as itself only its home log (`FAMILY_NOT_HOME`): here the parent.
\* - as an import (`importFamilyFacts`): a `family` command not dated before the copy's genesis, in
\*   an import a copy device signs now. Its place is the import's, after every window the copy's
\*   signer closed, so an import is never late, however long ago the command was written. Any number
\*   of imports may carry one command; the fold applies the first and refuses the others
\*   (`FAMILY_IMPORT_DUPLICATE`), remembering which it took (`folded`). A checkpoint carries that set,
\*   so a replica reopened or booted from one decides later imports alike.
\* So a base fact, the copy's same millisecond or future-dated ones included, is applied once: from
\* the base, never again. Only `Create` sets the base. The v2 atomic `historyInclusion` and its
\* `$admission` source allowlist have no page-log counterpart and are gone.

EXTENDS Naturals, FiniteSets

CONSTANTS
  Facts,    \* {1, 2, 3}: fact ids
  MaxNow,   \* the service clock's last value in this bound
  Skew      \* how far ahead of the service clock a fact may be dated

Kinds == {"log", "lineage", "family", "other"}
\* A parent fact the copy takes as itself: its target covers the copy and the copy is its home
AsItself(k) == k = "lineage"
\* A parent fact the copy takes as an import: a family command written in another log of the family
Importable(k) == k = "family"
Times == 0..(MaxNow + Skew + 1)

VARIABLES
  now,       \* the service clock
  authored,  \* parent facts authored so far
  time,      \* [Facts -> Times]: each authored fact's author time
  target,    \* [Facts -> Kinds \cup {"none"}]: each authored fact's target
  created,   \* whether the copy exists
  G,         \* the copy's genesis time (0 before it exists)
  base,      \* the base the copy's genesis names (set once, at its creation)
  closed,    \* the copy's signer closed every window before this time
  entries,   \* [Facts -> 0..2]: entries of each fact id in the copy as itself
  imports,   \* [Facts -> 0..2]: imports in the copy carrying each fact
  applied,   \* [Facts -> 0..2]: how often the copy's fold applied each fact
  folded     \* the facts the copy's fold took as imports (`DomainFoldState.imported`)

vars == <<now, authored, time, target, created, G, base, closed, entries, imports, applied, folded>>

TypeOK ==
  /\ now \in 1..MaxNow
  /\ authored \subseteq Facts
  /\ time \in [Facts -> Times]
  /\ target \in [Facts -> Kinds \cup {"none"}]
  /\ created \in BOOLEAN
  /\ G \in Times
  /\ base \subseteq Facts
  /\ closed \in 0..MaxNow
  /\ entries \in [Facts -> 0..2]
  /\ imports \in [Facts -> 0..2]
  /\ applied \in [Facts -> 0..2]
  /\ folded \subseteq Facts

Init ==
  /\ now = 1
  /\ authored = {}
  /\ time = [f \in Facts |-> 0]
  /\ target = [f \in Facts |-> "none"]
  /\ created = FALSE
  /\ G = 0
  /\ base = {}
  /\ closed = 0
  /\ entries = [f \in Facts |-> 0]
  /\ imports = [f \in Facts |-> 0]
  /\ applied = [f \in Facts |-> 0]
  /\ folded = {}

\* The service clock moves on
Tick ==
  /\ now < MaxNow
  /\ now' = now + 1
  /\ UNCHANGED <<authored, time, target, created, G, base, closed, entries, imports, applied, folded>>

\* The parent authors a fact, before or after the copy is made, dated at most Skew ahead
Author(f, k, t) ==
  /\ f \notin authored
  /\ t \in now..(now + Skew)
  /\ authored' = authored \cup {f}
  /\ time' = [time EXCEPT ![f] = t]
  /\ target' = [target EXCEPT ![f] = k]
  /\ UNCHANGED <<now, created, G, base, closed, entries, imports, applied, folded>>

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
  /\ UNCHANGED <<now, authored, time, target, closed, entries, imports, applied, folded>>

\* The copy is used: its signer signs a statement now, closing every window before it
Close ==
  /\ created
  /\ closed < now
  /\ closed' = now
  /\ UNCHANGED <<now, authored, time, target, created, G, base, entries, imports, applied, folded>>

\* A parent fact reaches the copy as itself (service or peer link: the same check)
Admit(f) ==
  /\ created
  /\ f \in authored
  /\ AsItself(target[f])
  /\ time[f] >= G
  /\ time[f] >= closed
  /\ entries[f] = 0
  /\ entries' = [entries EXCEPT ![f] = @ + 1]
  /\ applied' = [applied EXCEPT ![f] = @ + 1]
  /\ UNCHANGED <<now, authored, time, target, created, G, base, closed, imports, folded>>

\* Where an import of f is folded: the importing device's clock, past every statement it holds
ImportPlace(f) == now

\* A copy device imports a parent family command: one more import of it, at the import's place
Import(f) ==
  /\ created
  /\ f \in authored
  /\ Importable(target[f])
  /\ G <= time[f]
  /\ ImportPlace(f) >= closed
  /\ imports[f] < 2
  /\ imports' = [imports EXCEPT ![f] = @ + 1]
  \* The fold applies the first import of a command and refuses every later one
  /\ applied' = IF f \in folded THEN applied ELSE [applied EXCEPT ![f] = @ + 1]
  /\ folded' = folded \cup {f}
  /\ UNCHANGED <<now, authored, time, target, created, G, base, closed, entries>>

\* What a checkpoint of the copy's fold carries of the imports it took
Carried(s) == s

\* A replica reopens from a checkpoint of the copy (or a cold one boots from it): later imports are
\* decided against what the checkpoint carries
Reopen ==
  /\ created
  /\ folded' = Carried(folded)
  /\ UNCHANGED <<now, authored, time, target, created, G, base, closed, entries, imports, applied>>

Next ==
  \/ Tick
  \/ \E f \in Facts, k \in Kinds, t \in Times : Author(f, k, t)
  \/ \E g \in Times : Create(g)
  \/ Close
  \/ \E f \in Facts : Admit(f)
  \/ \E f \in Facts : Import(f)
  \/ Reopen

\* ---- Invariants ----

\* 1. A fact id makes at most one entry as itself in the copy, however often it arrives.
InvOneEntryPerFact ==
  \A f \in Facts : entries[f] <= 1

\* 2. Every fact is applied once at most in the copy: from its base, as itself or by its first
\*    import. A base fact dated at or after the copy's creation time is never applied again.
InvAppliedOnce ==
  \A f \in Facts : (IF f \in base THEN 1 ELSE 0) + applied[f] <= 1

\* 3. Only a fact whose target makes the copy its home enters as itself; only a family command
\*    is imported.
InvTargetCovers ==
  \A f \in Facts :
    /\ entries[f] > 0 => AsItself(target[f])
    /\ imports[f] > 0 => Importable(target[f])

\* 4. The fold applied every fact the copy took, as itself or imported.
InvTakenApplied ==
  \A f \in Facts : entries[f] + imports[f] > 0 => applied[f] = 1

\* 5. A family command the copy does not hold from its base can always be imported, whatever
\*    windows the copy's signer closed since it was written: a write final on the parent (at
\*    least one window old) is never lost to the copy.
InvFamilyNeverLate ==
  \A f \in authored :
    (created /\ Importable(target[f]) /\ time[f] >= G) => ImportPlace(f) >= closed

\* 6. The base names only facts the parent authored, and nothing before the copy exists.
InvBaseHeld ==
  /\ base \subseteq authored
  /\ ~created => base = {}

====
