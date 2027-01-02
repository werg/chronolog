---- MODULE GroupKept ----
\* The life of a drawn group over its epochs, as the program `groups` folds it (rust/private/groups-program/src/epoch.rs): who can ever read, whom a dishonest seat can hold up how often, and that the hidden word stays what it was.
\* Five seats of which any two can read and three compute: n = 5, c = 1, d = 2, k = 2. So two stand by. Of everybody in `People`, those in `Bad` work together, **keep every share they ever had**, and say anything. Who takes an empty seat anybody may be: how likely it is a
\* bad one is another matter (rust/private/draw).
\* Who is out of a try does nothing any more, and **the first three of the others compute**: who stood by steps in with the share they have. Somebody from the queue comes only with new shares, each day or as soon as nobody stands by any more.
\* That nobody came then is allowed here too, and so are the groups for one run, which fill no seats at all.
\*
\* Shares of one polynomial fit together, and say nothing with those of another. `poly` is the one in force. A resharing makes a new one.
\* Not in here: that fewer than k shares say nothing, also over resharings (rust/private/shares), and the dealing of the owners. An honest seat erases what it had. That a bad one does is asked of nobody.
\*
\* Without one of these an invariant fails:
\*   -handed      Reshares FALSE      a seat is given to another without new shares                          OnlyByOneEpoch
\*   -weaker      SameK FALSE         after a redo fewer can read                                            OnlyByOneEpoch
\*   -kept        PairOut FALSE       of two who contradict each other both stay                             StopsOnce
\*   -back        OutStays FALSE      who is out computes again in the next try                               StopsOnce
\*   -one         Voices 1            what one seat says is settled                                          NobodyFramed
\*   -few         Holders 2           new shares from as many as can read                                    WordStays
\*   -endless     Counts FALSE        there is always another replacement                                    FewReplaced
\* And with the rules as they are:
\*   -spares      a second try ends with who stood by, in the first epoch                                 OnlyDealtAnew
\*   -reaches     a group comes to another epoch with somebody new in it                                     NobodyNew
EXTENDS Naturals, FiniteSets

CONSTANTS People, Bad, MostReplaced, Days, Reshares, SameK, PairOut, OutStays, Voices, Holders, Counts

VARIABLES
  sits,      \* who has which seat. In a resharing: who will
  before,    \* who had it before the resharing
  out,       \* the seats that do nothing any more. They are empty until somebody else comes
  phase,     \* "running", "renewing" or "failed"
  poly,      \* which shares are in force
  reads,     \* how many shares of each polynomial it takes
  have,      \* <<q, p>>: a bad one had the share of seat p of polynomial q
  many,      \* in some epoch two bad ones had a seat. Then they read, and that is the risk that is shown
  replaced,
  gone,      \* who had a seat and gave it up. They don't come back
  stopped,   \* <<b, i>>: this bad one stopped the group for the i-th time
  named,     \* who is said to have cheated alone
  right,     \* the shares are still of the same word
  days       \* so often it was dealt anew without anybody going

vars == <<sits, before, out, phase, poly, reads, have, many, replaced, gone, stopped, named, right, days>>

Places == 1..5
K == 2
Polys == 0..(Days + MostReplaced + 2)
BadSeats(s) == {p \in Places : s[p] \in Bad}
Got(q, s) == {<<q, p>> : p \in BadSeats(s)}
\* As long as no more than one of an epoch is bad, `Voices` seats that say the same have an honest one among them if they are two
Settles(honest) == Cardinality(BadSeats(sits)) + honest >= Voices

Init ==
  /\ sits \in [Places -> People] /\ \A p \in 1..4 : sits[p] < sits[p + 1]
  /\ before = sits /\ out = {} /\ phase = "running" /\ poly = 0 /\ reads = [q \in Polys |-> K]
  /\ have = Got(0, sits) /\ many = (Cardinality(BadSeats(sits)) >= K)
  /\ replaced = 0 /\ gone = {} /\ stopped = {} /\ named = {} /\ right = TRUE /\ days = 0

Free == {x \in People : x \notin gone /\ \A p \in Places : sits[p] # x}
Left(o) == Cardinality(Places \ o)
\* So many of the others compute. They are the first ones
Computing == {p \in Places \ out : Cardinality({q \in Places \ out : q < p}) < 3}
\* Others get the seats `e`, which are some of those that are out, and the shares are dealt anew
Fill(o, e) ==
  /\ Counts => replaced + Cardinality(e) <= MostReplaced
  /\ replaced + Cardinality(e) <= MostReplaced + 3
  /\ replaced' = replaced + Cardinality(e)
  /\ gone' = gone \cup {sits[p] : p \in e}
  /\ out' = o \ e
  /\ \E new \in [e -> Free] :
       /\ \A a, b \in e : a # b => new[a] # new[b]
       /\ LET s == [p \in Places |-> IF p \in e THEN new[p] ELSE sits[p]] IN
          /\ sits' = s
          /\ IF Reshares THEN before' = sits /\ phase' = "renewing" /\ UNCHANGED <<have, many>>
             ELSE have' = have \cup Got(poly, s) /\ many' = (many \/ Cardinality(BadSeats(s)) >= K) /\ UNCHANGED <<before, phase>>
\* These do nothing any more, and the next try begins
PutOut(those) ==
  LET o == out \cup those IN
  \/ /\ out' = (IF OutStays THEN o ELSE {}) /\ phase' = IF Left(o) < 3 THEN "failed" ELSE "running"
     /\ UNCHANGED <<sits, before, have, many, replaced, gone>>
  \/ Left(o) = 3 /\ \E e \in SUBSET o \ {{}} : Fill(o, e)

Times(b) == Cardinality({x \in stopped : x[1] = b})
\* A bad seat spoils something and contradicts an honest one. Nobody else knows which of them lies, and two honest ones see that they do
Dispute(p, q) ==
  /\ phase = "running" /\ {p, q} \subseteq Computing /\ sits[p] \in Bad /\ sits[q] \notin Bad /\ Times(sits[p]) < 2
  /\ stopped' = stopped \cup {<<sits[p], Times(sits[p]) + 1>>}
  /\ IF PairOut THEN PutOut({p, q}) ELSE UNCHANGED <<sits, before, out, phase, have, many, replaced, gone>>
  /\ UNCHANGED <<poly, reads, named, right, days>>
\* Somebody is said to have cheated alone. Honest ones say it only of who did. Who is out has a voice too
Name(p) ==
  /\ phase = "running" /\ p \notin out
  /\ Settles(IF sits[p] \in Bad THEN Cardinality(Places \ BadSeats(sits)) ELSE 0)
  /\ named' = named \cup {sits[p]} /\ PutOut({p})
  /\ UNCHANGED <<poly, reads, stopped, right, days>>
Day ==
  /\ phase = "running" /\ days < Days /\ Reshares
  /\ days' = days + 1
  /\ \E e \in SUBSET out : Fill(out, e)
  /\ UNCHANGED <<poly, reads, stopped, named, right>>
\* Holders who aren't out and still have their seat deal. A bad one may deal another number than its share. With three of them the lines show that, and then honest ones don't take it: it is made of others, or without that one's lie
Take(from, lies) ==
  /\ phase = "renewing" /\ poly + 1 \in Polys
  /\ from \subseteq {p \in Places \ out : sits[p] = before[p]} /\ Cardinality(from) >= Holders
  /\ lies => \E p \in from : before[p] \in Bad
  /\ lies => Cardinality(from) < 3
  /\ right' = (right /\ ~lies)
  /\ poly' = poly + 1 /\ phase' = "running" /\ before' = sits
  /\ reads' = IF SameK THEN reads ELSE [reads EXCEPT ![poly + 1] = K - 1]
  /\ have' = have \cup Got(poly + 1, sits) /\ many' = (many \/ Cardinality(BadSeats(sits)) >= K)
  /\ UNCHANGED <<sits, out, replaced, gone, stopped, named, days>>

Next ==
  \/ Day
  \/ \E p \in Places : Name(p) \/ \E q \in Places : Dispute(p, q)
  \/ \E from \in SUBSET Places : \E lies \in BOOLEAN : Take(from, lies)

TypeOK ==
  /\ \A p \in Places : sits[p] \in People /\ before[p] \in People
  /\ phase \in {"running", "renewing", "failed"} /\ out \subseteq Places /\ poly \in Polys /\ many \in BOOLEAN /\ right \in BOOLEAN /\ days \in 0..Days
  /\ gone \subseteq People /\ named \subseteq People /\ replaced \in 0..(MostReplaced + 3)

Reads == \E q \in Polys : Cardinality({p \in Places : <<q, p>> \in have}) >= reads[q]
\* Whoever keeps all they ever had reads only if they held enough of one epoch.
OnlyByOneEpoch == Reads => many
\* One who spoils a run is out after that, so it costs them their seat each time.
StopsOnce == \A b \in Bad : Times(b) <= 1
NobodyFramed == ~many => named \subseteq Bad
WordStays == ~many => right
FewReplaced == replaced <= MostReplaced
NobodyNew == ~(poly > 0 /\ replaced > 0)
OnlyDealtAnew == ~(poly = 0 /\ phase = "running" /\ out # {})
====
