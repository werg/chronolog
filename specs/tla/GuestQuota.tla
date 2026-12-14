---- MODULE GuestQuota ----
\* Bounded model of guest limits decided in the fold (packages/peer-session/src/log-guest-quota.ts,
\* docs/FINALITY.md). One guest account may have L facts counted per window of author time. Facts
\* are counted in authored order (author time, then id): a fact counts when fewer than L earlier
\* facts of its window count. The service stores a fact only when it counts among the facts the
\* service holds and its window is not sealed yet (the service anchors alone: a fact it did not list
\* by its window's deadline is refused as late), and it holds at most 2L of a window. Replicas pull
\* stored facts from the service in any order, and also receive any authored fact over a peer link:
\* one the service refused, one it never saw, or one it stored. Each replica refuses a fact it holds
\* that the service did not store by the sealed time, and counts the rest itself. Its final cut is
\* the latest sealed time through which it holds everything the service stored.
\* The model covers one account (one subject); the implementation counts a key, its account and
\* the log's guests together with the same rule. Re-authoring a refused write is a new fact in a
\* later window and is covered by the implementation tests, not here.
EXTENDS Naturals, FiniteSets

CONSTANTS L, Tmax

Replicas == {1, 2}
Facts == {1, 2, 3}
\* Fact 2 is authored first; facts 1 and 3 share a millisecond (ordered by id); all share a window
AT == [f \in Facts |-> IF f = 2 THEN 1 ELSE 2]
Win(f) == 0

VARIABLES
  sealed,   \* The service anchored (and refuses facts at or before) this time
  svc,      \* Facts the service stored
  subAt,    \* When each fact reached the service (0: not yet), in arrival order
  held      \* Facts each replica holds

vars == <<sealed, svc, subAt, held>>

Before(g, f) == AT[g] < AT[f] \/ (AT[g] = AT[f] /\ g < f)
Counted(S) == {f \in S : Cardinality({g \in S : Before(g, f) /\ Win(g) = Win(f)}) < L}

Init ==
  /\ sealed = 0
  /\ svc = {}
  /\ subAt = [f \in Facts |-> 0]
  /\ held = [r \in Replicas |-> {}]

Arrived == Cardinality({f \in Facts : subAt[f] # 0})

\* A guest's fact reaches the service, which stores it or refuses it for good (late or quota)
Submit(f) ==
  /\ subAt[f] = 0
  /\ subAt' = [subAt EXCEPT ![f] = Arrived + 1]
  /\ svc' = IF /\ AT[f] > sealed
               /\ f \in Counted(svc \cup {f})
               /\ Cardinality({g \in svc : Win(g) = Win(f)}) < 2 * L
            THEN svc \cup {f} ELSE svc
  /\ UNCHANGED <<sealed, held>>

\* The service signs its window closed through the next time
Seal ==
  /\ sealed < Tmax
  /\ sealed' = sealed + 1
  /\ UNCHANGED <<svc, subAt, held>>

Pull(r, f) ==
  /\ f \in svc \ held[r]
  /\ held' = [held EXCEPT ![r] = held[r] \cup {f}]
  /\ UNCHANGED <<sealed, svc, subAt>>

\* Any authored fact, handed over a peer link
Link(r, f) ==
  /\ f \notin held[r]
  /\ held' = [held EXCEPT ![r] = held[r] \cup {f}]
  /\ UNCHANGED <<sealed, svc, subAt>>

Next ==
  \/ \E f \in Facts : Submit(f)
  \/ Seal
  \/ \E r \in Replicas, f \in Facts : Pull(r, f) \/ Link(r, f)

\* What a replica folds
Vetoed(r) == {f \in held[r] : AT[f] <= sealed /\ f \notin svc}
Considered(r) == held[r] \ Vetoed(r)
Folded(r) == Counted(Considered(r))
CutOK(r, t) == \A f \in svc : AT[f] <= t => f \in held[r]
Cut(r) == CHOOSE t \in 0..sealed : CutOK(r, t) /\ (t = sealed \/ ~CutOK(r, t + 1))
FinalFolded(r) == {f \in Folded(r) : AT[f] <= Cut(r)}

TypeOK ==
  /\ sealed \in 0..Tmax
  /\ svc \subseteq Facts
  /\ \A f \in Facts : subAt[f] \in 0..Cardinality(Facts)
  /\ \A r \in Replicas : held[r] \subseteq Facts

\* No replica folds more than L of a window's facts, wherever they came from
LimitHolds == \A r \in Replicas : \A f \in Folded(r) : Cardinality({g \in Folded(r) : Win(g) = Win(f)}) <= L
\* Every replica's final prefix is the service log's counted facts: replicas agree with each other
\* and with the service, whatever reached them over links
FinalIsServiceLog == \A r \in Replicas : FinalFolded(r) = {f \in Counted(svc) : AT[f] <= Cut(r)}
\* The service stores only facts that count, unless an earlier-authored fact reached it afterwards
ServiceCounts == \A f \in svc : f \in Counted(svc) \/ \E g \in svc : Before(g, f) /\ subAt[g] > subAt[f]
====
