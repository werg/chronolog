---- MODULE PeerFactDelivery ----
\* Bounded model of a page log's facts and anchor statements reaching members over peer links as
\* well as from the service, with no notary and no watermark (docs/FINALITY.md). Writers sign facts
\* in any order; the service stores them in the order they reach it. One settlement signer keeps a
\* chain of anchor statements: each lists facts it holds and closes the windows of the facts up to
\* its cut (cuts never move back). A fact is accepted if the signer listed it no later than the
\* first statement whose cut reaches it, and refused (late) otherwise.
\*
\* A member holds facts it pulled from the service or a peer gave it, and a prefix of the signer's
\* chain, also from either source. A peer can send a forged fact or statement; the member's
\* signature check refuses both. Fact 2 is private: only members that read its key group are sent
\* it, by the service or by a peer. A member is final through the furthest cut of the statements it
\* holds, held back to just before any accepted fact it reads but does not hold: peers carry facts
\* and statements, and finality comes only from the statements.
\*
\* A pull fetches every stored fact after the member's pull cursor (storage order) and moves the
\* cursor to the end; facts from peers leave the cursor alone, so a pull still fetches what no peer
\* gave.
EXTENDS Naturals

CONSTANTS N, K

Facts == 1..N
Members == {1, 2}
\* Member 2 does not read the private fact's key group
Reads(m, i) == i # 2 \/ m # 2

VARIABLES
  authored,  \* Facts their writers signed
  stored,    \* The service's storage order: a sequence of distinct authored facts
  nst,       \* Statements the signer signed
  lst,       \* The facts statement k lists
  cut,       \* The cut of statement k: it closes the windows of facts 1..cut[k]
  held,      \* Facts each member holds (checked against their authors' signatures)
  seen,      \* How many of the signer's statements each member holds (a prefix of the chain)
  forged,    \* A member holds a forged fact or statement
  pcur       \* Each member's pull cursor (a position in storage order)

vars == <<authored, stored, nst, lst, cut, held, seen, forged, pcur>>

Max(a, b) == IF a > b THEN a ELSE b
Min(a, b) == IF a < b THEN a ELSE b
Len(s) == CHOOSE n \in 0..N : DOMAIN s = 1..n
StoredSet == {stored[p] : p \in DOMAIN stored}
Listed(k) == UNION {lst[j] : j \in 1..k}
CutAt(k) == IF k = 0 THEN 0 ELSE cut[k]

\* The deadline statement of fact i in the first k statements (0: none yet)
Deadline(i, k) == IF \E j \in 1..k : cut[j] >= i THEN CHOOSE j \in 1..k : cut[j] >= i /\ \A l \in 1..k : cut[l] >= i => j <= l ELSE 0
Decided(i, k) == Deadline(i, k) > 0
Accepted(i, k) == Decided(i, k) /\ \E j \in 1..Deadline(i, k) : i \in lst[j]

\* A member's final cut and final facts, from what it holds alone
Blocked(m, c) == \E i \in 1..c : Reads(m, i) /\ Accepted(i, seen[m]) /\ i \notin held[m]
FinalCut(m) == CHOOSE c \in 0..CutAt(seen[m]) : ~Blocked(m, c) /\ \A d \in c + 1..CutAt(seen[m]) : Blocked(m, d)
Final(m) == {i \in 1..FinalCut(m) : Reads(m, i) /\ Accepted(i, seen[m])}

Init ==
  /\ authored = {}
  /\ stored = <<>>
  /\ nst = 0
  /\ lst = [k \in 1..K |-> {}]
  /\ cut = [k \in 1..K |-> 0]
  /\ held = [m \in Members |-> {}]
  /\ seen = [m \in Members |-> 0]
  /\ forged = [m \in Members |-> FALSE]
  /\ pcur = [m \in Members |-> 0]

Author(i) ==
  /\ i \notin authored
  /\ authored' = authored \cup {i}
  /\ UNCHANGED <<stored, nst, lst, cut, held, seen, forged, pcur>>

\* A writer's fact reaches the service, which appends it to its storage order
Store(i) ==
  /\ i \in authored \ StoredSet
  /\ stored' = [p \in 1..Len(stored) + 1 |-> IF p <= Len(stored) THEN stored[p] ELSE i]
  /\ UNCHANGED <<authored, nst, lst, cut, held, seen, forged, pcur>>

\* The signer lists facts it holds and moves its cut (also past facts it never listed: those are late)
Sign(L, c) ==
  /\ nst < K
  /\ L \subseteq authored \ Listed(nst)
  /\ c >= CutAt(nst)
  /\ L # {} \/ c > CutAt(nst)
  /\ nst' = nst + 1
  /\ lst' = [lst EXCEPT ![nst + 1] = L]
  /\ cut' = [cut EXCEPT ![nst + 1] = c]
  /\ UNCHANGED <<authored, stored, held, seen, forged, pcur>>

\* The service gives a member every stored fact after its cursor that it reads, and the statements
Pull(m) ==
  /\ held' = [held EXCEPT ![m] = held[m] \cup {stored[p] : p \in {q \in DOMAIN stored : q > pcur[m] /\ Reads(m, stored[q])}}]
  /\ pcur' = [pcur EXCEPT ![m] = Len(stored)]
  /\ seen' = [seen EXCEPT ![m] = Max(seen[m], nst)]
  /\ UNCHANGED <<authored, stored, nst, lst, cut, forged>>

\* A linked member passes on a fact it holds, to a peer that reads it
PeerFact(m, n, i) ==
  /\ m # n
  /\ i \in held[m]
  /\ Reads(n, i)
  /\ held' = [held EXCEPT ![n] = held[n] \cup {i}]
  /\ UNCHANGED <<authored, stored, nst, lst, cut, seen, forged, pcur>>

\* A linked member passes on the statements it holds (a chain: the receiver keeps the longer prefix)
PeerAnchors(m, n) ==
  /\ m # n
  /\ seen[m] > seen[n]
  /\ seen' = [seen EXCEPT ![n] = seen[m]]
  /\ UNCHANGED <<authored, stored, nst, lst, cut, held, forged, pcur>>

\* A peer sends a fact no writer signed, or a statement the signer never signed: the signature
\* check refuses it
Forge(n) ==
  /\ forged' = forged
  /\ UNCHANGED <<authored, stored, nst, lst, cut, held, seen, pcur>>

Next ==
  \/ \E i \in Facts : Author(i) \/ Store(i)
  \/ \E L \in SUBSET Facts, c \in 0..N : Sign(L, c)
  \/ \E m \in Members : Pull(m)
  \/ \E m \in Members, n \in Members, i \in Facts : PeerFact(m, n, i)
  \/ \E m \in Members, n \in Members : PeerAnchors(m, n)
  \/ \E n \in Members : Forge(n)

TypeOK ==
  /\ authored \subseteq Facts
  /\ StoredSet \subseteq authored
  /\ nst \in 0..K
  /\ \A m \in Members : held[m] \subseteq Facts /\ seen[m] \in 0..nst /\ forged[m] \in BOOLEAN /\ pcur[m] \in 0..Len(stored)

\* Members hold only facts their writers signed, never a forged fact or statement
OnlySigned == \A m \in Members : held[m] \subseteq authored /\ ~forged[m]
\* A private fact never reaches a member outside its key group
PrivateOnlyToReaders == \A m \in Members : \A i \in held[m] : Reads(m, i)
\* A pull cursor never passes a stored fact the member reads but does not hold
PullComplete == \A m \in Members : \A p \in 1..pcur[m] : Reads(m, stored[p]) => stored[p] \in held[m]
\* What a member treats as final it holds, and its final cut is complete: every fact the chain
\* accepts at or before it, the member holds
FinalHeld == \A m \in Members : \A i \in 1..FinalCut(m) : (Reads(m, i) /\ Accepted(i, nst)) => i \in Final(m) /\ i \in held[m]
\* Finality comes from the signer's statements alone: at or before a member's final cut, the
\* member's decision is the one the whole chain gives
FinalFromStatements == \A m \in Members : \A i \in 1..FinalCut(m) : Reads(m, i) => Decided(i, nst) /\ (i \in Final(m) <=> Accepted(i, nst))
\* The members agree on every fact both read at or before both their final cuts
FinalAgreement == \A m \in Members, n \in Members : \A i \in 1..Min(FinalCut(m), FinalCut(n)) :
  (Reads(m, i) /\ Reads(n, i)) => (i \in Final(m) <=> i \in Final(n))
====
