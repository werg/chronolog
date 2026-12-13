---- MODULE PeerFactDelivery ----
\* Bounded model of a page log's facts reaching members over peer links as well as from the
\* service. The notary receipts facts in order (a fact's receipt time is its position) and
\* advances the domain watermark behind them. Each member holds receipted facts it pulled from
\* the service or a peer gave it; a peer can also send a forged entry, which the member's check
\* against the notary key refuses. Fact 2 is private: only members that read its key group are
\* sent it, by the service or by a peer. A member settles the facts it holds at or below the
\* watermark it last pulled from the service: peers carry facts, never finality.
\*
\* A pull fetches every fact after the member's pull cursor and moves the cursor to the notary's
\* count; facts from peers leave the cursor alone, so a pull still fetches what no peer gave.
EXTENDS Naturals

CONSTANTS N

Facts == 1..N
Members == {1, 2, 3}
\* Member 3 does not read the private fact's key group
Reads(m, i) == i # 2 \/ m # 3

VARIABLES
  notarized, \* Facts the notary receipted (1..notarized)
  wm,        \* The service's watermark: facts at or below it are settled
  held,      \* Receipted facts each member holds (checked against the notary key)
  forged,    \* A member holds a forged entry
  pcur,      \* Each member's pull cursor (the notary count at its last pull)
  mwm        \* The watermark each member last pulled

vars == <<notarized, wm, held, forged, pcur, mwm>>

Max(a, b) == IF a > b THEN a ELSE b
Settled(m) == {i \in held[m] : i <= mwm[m]}

Init ==
  /\ notarized = 0
  /\ wm = 0
  /\ held = [m \in Members |-> {}]
  /\ forged = [m \in Members |-> FALSE]
  /\ pcur = [m \in Members |-> 0]
  /\ mwm = [m \in Members |-> 0]

Notarize ==
  /\ notarized < N
  /\ notarized' = notarized + 1
  /\ UNCHANGED <<wm, held, forged, pcur, mwm>>

Advance ==
  /\ wm < notarized
  /\ wm' = wm + 1
  /\ UNCHANGED <<notarized, held, forged, pcur, mwm>>

\* The service gives a member every fact after its cursor that it reads, and the watermark
Pull(m) ==
  /\ held' = [held EXCEPT ![m] = held[m] \cup {i \in Facts : pcur[m] < i /\ i <= notarized /\ Reads(m, i)}]
  /\ pcur' = [pcur EXCEPT ![m] = notarized]
  /\ mwm' = [mwm EXCEPT ![m] = wm]
  /\ UNCHANGED <<notarized, wm, forged>>

\* A linked member passes on a receipted fact it holds, to a peer that reads it
PeerSend(m, n, i) ==
  /\ m # n
  /\ i \in held[m]
  /\ Reads(n, i)
  /\ held' = [held EXCEPT ![n] = held[n] \cup {i}]
  /\ UNCHANGED <<notarized, wm, forged, pcur, mwm>>

\* A peer sends an entry the notary never receipted: the receipt check refuses it
Forge(n) ==
  /\ forged' = forged
  /\ UNCHANGED <<notarized, wm, held, pcur, mwm>>

Next ==
  \/ Notarize
  \/ Advance
  \/ \E m \in Members : Pull(m)
  \/ \E m \in Members, n \in Members, i \in Facts : PeerSend(m, n, i)
  \/ \E n \in Members : Forge(n)

TypeOK ==
  /\ notarized \in 0..N
  /\ wm \in 0..N
  /\ \A m \in Members : held[m] \subseteq Facts
  /\ \A m \in Members : forged[m] \in BOOLEAN
  /\ \A m \in Members : pcur[m] \in 0..N
  /\ \A m \in Members : mwm[m] \in 0..N

\* Members hold only facts the notary receipted, never a forged entry
OnlyReceipted == \A m \in Members : held[m] \subseteq 1..notarized /\ ~forged[m]
\* A private fact never reaches a member outside its key group
PrivateOnlyToReaders == \A m \in Members : \A i \in held[m] : Reads(m, i)
\* No member settles past the service's watermark
SettledBelowServiceWatermark == \A m \in Members : mwm[m] <= wm
\* What a member settled is complete: it holds every fact it reads at or below its watermark
SettledComplete == \A m \in Members : \A i \in 1..mwm[m] : Reads(m, i) => i \in held[m]
\* Members that pulled the same watermark settled the same facts (where both read them)
SettledAgreement == \A m \in Members, n \in Members :
  mwm[m] = mwm[n] => \A i \in Facts : (Reads(m, i) /\ Reads(n, i)) => (i \in Settled(m) <=> i \in Settled(n))
====
