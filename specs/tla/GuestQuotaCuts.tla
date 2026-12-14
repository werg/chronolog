---- MODULE GuestQuotaCuts ----
\* Bounded model of guest limits over public domains whose cuts advance independently: the closed
\* window rule of packages/peer-session/src/log-session.ts (#decidePublic) and docs/FINALITY.md.
\* One guest account may have L facts counted per window, in authored order (author time, then id),
\* over the facts of every public domain. Each domain has its own signer: it lists the facts it saw
\* while their time was open and seals its cut forward on its own; a fact of its domain at or
\* before its cut that it did not list is refused as late. Replicas get any authored fact over peer
\* links, in any order, and hold every signer's statements. A replica's cut in a domain is the
\* latest sealed time through which it holds every listed fact; the shared cut is the least of
\* the domains'. The count over every held fact not refused as late is provisional; a quota
\* refusal is committed only at or before the shared cut, and a fact past it stays undecided.
\* `rec` records each replica's committed decisions as it shows them (`Record` may run at any
\* moment), so a decision that later changes is caught.
EXTENDS Naturals, FiniteSets

CONSTANTS L, Tmax

Replicas == {1, 2}
Domains == {1, 2}
\* F (fact 1) in domain 1 at time 2; G (fact 2) in domain 2, authored earlier at time 1; H (fact 3)
\* in domain 2 in F's millisecond (ordered after it by id)
Facts == {1, 2, 3}
AT == [f \in Facts |-> IF f = 2 THEN 1 ELSE 2]
Dom == [f \in Facts |-> IF f = 1 THEN 1 ELSE 2]
Decisions == {"none", "accepted", "quota", "late"}

VARIABLES
  dcut,  \* Each domain's sealed cut (its signer's statements)
  sig,   \* The facts each domain's signer listed
  held,  \* The facts each replica holds
  rec    \* The committed decisions each replica has shown

vars == <<dcut, sig, held, rec>>

Init ==
  /\ dcut = [d \in Domains |-> 0]
  /\ sig = [d \in Domains |-> {}]
  /\ held = [r \in Replicas |-> {}]
  /\ rec = [r \in Replicas |-> [f \in Facts |-> "none"]]

Min(a, b) == IF a < b THEN a ELSE b
Before(g, f) == AT[g] < AT[f] \/ (AT[g] = AT[f] /\ g < f)
\* The order a replica counts in
Earlier(r, g, f) == Before(g, f)
Counted(r, S) == {f \in S : Cardinality({g \in S : Earlier(r, g, f)}) < L}

Late == {f \in Facts : AT[f] <= dcut[Dom[f]] /\ f \notin sig[Dom[f]]}
HoldsThrough(r, d, t) == \A f \in sig[d] : AT[f] <= t => f \in held[r]
DomainCut(r, d) == CHOOSE t \in 0..dcut[d] : HoldsThrough(r, d, t) /\ (t = dcut[d] \/ ~HoldsThrough(r, d, t + 1))
SharedCut(r) == Min(DomainCut(r, 1), DomainCut(r, 2))

\* The trial without exclusions decides late facts only; the count runs over what it did not refuse
Trial(r) == held[r] \ Late
Provisional(r) == Trial(r) \ Counted(r, Trial(r))
Window(r) == SharedCut(r)
Committed(r) == {f \in Provisional(r) : AT[f] <= Window(r)}

Dec(r, f) ==
  IF f \notin held[r] THEN "none"
  ELSE IF f \in Late THEN "late"
  ELSE IF f \in Committed(r) THEN "quota"
  ELSE IF AT[f] <= Window(r) THEN "accepted"
  ELSE "none"

\* A signer lists a fact of its domain while its time is open
List(d, f) ==
  /\ Dom[f] = d
  /\ f \notin sig[d]
  /\ AT[f] > dcut[d]
  /\ sig' = [sig EXCEPT ![d] = sig[d] \cup {f}]
  /\ UNCHANGED <<dcut, held, rec>>

Seal(d) ==
  /\ dcut[d] < Tmax
  /\ dcut' = [dcut EXCEPT ![d] = dcut[d] + 1]
  /\ UNCHANGED <<sig, held, rec>>

\* Any authored fact, handed over a peer link
Take(r, f) ==
  /\ f \notin held[r]
  /\ held' = [held EXCEPT ![r] = held[r] \cup {f}]
  /\ UNCHANGED <<dcut, sig, rec>>

Shown(r) == [f \in Facts |-> IF Dec(r, f) = "none" THEN rec[r][f] ELSE Dec(r, f)]
Record(r) ==
  /\ rec[r] # Shown(r)
  /\ rec' = [rec EXCEPT ![r] = Shown(r)]
  /\ UNCHANGED <<dcut, sig, held>>

Next ==
  \/ \E d \in Domains : \E f \in Facts : List(d, f)
  \/ \E d \in Domains : Seal(d)
  \/ \E r \in Replicas : \E f \in Facts : Take(r, f)
  \/ \E r \in Replicas : Record(r)

TypeOK ==
  /\ dcut \in [Domains -> 0..Tmax]
  /\ \A d \in Domains : sig[d] \subseteq Facts
  /\ \A r \in Replicas : held[r] \subseteq Facts
  /\ \A r \in Replicas : \A f \in Facts : rec[r][f] \in Decisions

\* (1) A committed decision, once shown, never changes
NoFlip == \A r \in Replicas : \A f \in Facts : rec[r][f] # "none" => Dec(r, f) = rec[r][f]
\* (2) Only facts at or before the shared cut are committed accepted or quota
CommittedInCut == \A r \in Replicas : \A f \in Facts : Dec(r, f) \in {"accepted", "quota"} => AT[f] <= SharedCut(r)
\* (3) Replicas fed the facts in different orders show the same committed decisions
Agreement == \A f \in Facts : (rec[1][f] # "none" /\ rec[2][f] # "none") => rec[1][f] = rec[2][f]
\* The limit holds over what a replica commits as accepted
LimitHolds == \A r \in Replicas : Cardinality({f \in Facts : Dec(r, f) = "accepted"}) <= L
====
