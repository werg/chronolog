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
\*
\* An owner may admit the guest as a member, by an authority fact dated after every fact the service
\* has seen from it. A fact dated before the admission is a guest's write; one dated at or after it
\* is a member's, which the limits do not count. The service judges a fact's standing under the
\* authority through the fact's own author time, as replicas fold it: a guest write still on its way
\* when its author is admitted keeps its standing and is never refused for want of it. (A ban or a
\* closed topic since may still refuse it at the service; neither is modelled here.)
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
  held,     \* Facts each replica holds
  admit,    \* Author time of the fact admitting the guest as a member (0: not admitted)
  lost      \* Facts the service refused for want of standing

vars == <<sealed, svc, subAt, held, admit, lost>>

\* The admission in the authority through a fact's author time: none when it is dated after the fact
AuthorityFor(f) == IF admit # 0 /\ admit <= AT[f] THEN admit ELSE 0
\* Standing under that authority: the grants open the topic to guests, so an author not admitted
\* there writes as a guest; an admitted one writes as a member from its admission on
StandingUnder(a, f) == a = 0 \/ a <= AT[f]
Guest(f) == AuthorityFor(f) = 0
\* The authority the service judges a fact's standing under at intake: the same as replicas'
IntakeAuthority(f) == AuthorityFor(f)

Before(g, f) == AT[g] < AT[f] \/ (AT[g] = AT[f] /\ g < f)
\* A member's facts always count; a guest's count while fewer than L earlier guest facts of its window do
Counted(S) == {f \in S : ~Guest(f) \/ Cardinality({g \in S : Guest(g) /\ Before(g, f) /\ Win(g) = Win(f)}) < L}

Init ==
  /\ sealed = 0
  /\ svc = {}
  /\ subAt = [f \in Facts |-> 0]
  /\ held = [r \in Replicas |-> {}]
  /\ admit = 0
  /\ lost = {}

Arrived == Cardinality({f \in Facts : subAt[f] # 0})

\* A fact reaches the service, which stores it or refuses it for good (late, quota, or no standing)
Submit(f) ==
  /\ subAt[f] = 0
  /\ subAt' = [subAt EXCEPT ![f] = Arrived + 1]
  /\ svc' = IF /\ StandingUnder(IntakeAuthority(f), f)
               /\ AT[f] > sealed
               /\ f \in Counted(svc \cup {f})
               /\ Guest(f) => Cardinality({g \in svc : Guest(g) /\ Win(g) = Win(f)}) < 2 * L
            THEN svc \cup {f} ELSE svc
  /\ lost' = IF StandingUnder(IntakeAuthority(f), f) THEN lost ELSE lost \cup {f}
  /\ UNCHANGED <<sealed, held, admit>>

\* The owner admits the guest: an authority fact dated after every fact the service has seen from it
\* and not before the sealed time; facts dated at or after it are a member's
Admit(t) ==
  /\ admit = 0
  /\ t > sealed
  /\ \A f \in Facts : subAt[f] # 0 => AT[f] < t
  /\ admit' = t
  /\ UNCHANGED <<sealed, svc, subAt, held, lost>>

\* The service signs its window closed through the next time
Seal ==
  /\ sealed < Tmax
  /\ sealed' = sealed + 1
  /\ UNCHANGED <<svc, subAt, held, admit, lost>>

Pull(r, f) ==
  /\ f \in svc \ held[r]
  /\ held' = [held EXCEPT ![r] = held[r] \cup {f}]
  /\ UNCHANGED <<sealed, svc, subAt, admit, lost>>

\* Any authored fact, handed over a peer link
Link(r, f) ==
  /\ f \notin held[r]
  /\ held' = [held EXCEPT ![r] = held[r] \cup {f}]
  /\ UNCHANGED <<sealed, svc, subAt, admit, lost>>

Next ==
  \/ \E f \in Facts : Submit(f)
  \/ Seal
  \/ \E t \in 1..(Tmax + 1) : Admit(t)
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
  /\ admit \in 0..(Tmax + 1)
  /\ lost \subseteq Facts

\* No replica folds more than L of a window's guest facts, wherever they came from
LimitHolds == \A r \in Replicas : \A f \in Folded(r) : Guest(f) => Cardinality({g \in Folded(r) : Guest(g) /\ Win(g) = Win(f)}) <= L
\* Every replica's final prefix is the service log's counted facts: replicas agree with each other
\* and with the service, whatever reached them over links
FinalIsServiceLog == \A r \in Replicas : FinalFolded(r) = {f \in Counted(svc) : AT[f] <= Cut(r)}
\* The service stores only facts that count, unless an earlier-authored fact reached it afterwards
ServiceCounts == \A f \in svc : f \in Counted(svc) \/ \E g \in svc : Before(g, f) /\ subAt[g] > subAt[f]
\* A write never silently disappears: the service refuses a fact only as late or past the limits,
\* never for want of a standing its author held at the fact's time (a guest admitted after writing)
NoLostWrite == lost = {}
====
