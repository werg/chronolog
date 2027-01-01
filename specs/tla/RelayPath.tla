---- MODULE RelayPath ----
\* A request on its way through a chain of relays to a service (packages/relay): who gets to see what, and how often it is done.
\* The relays are 1 to Relays, the service with its gateway is Relays + 1. One ask, which the client seals once, and a second
\* time at most.
\*
\* Every relay is corrupt: it keeps each envelope, passes it on when and as often as it likes, or never, and may say at any time
\* that it failed. What it can't do is read or change one, or speak for the gateway. Time is the gateway's. The client's clock
\* is right or Ahead of it. A date behind is the easier case: it never comes true later.
\*
\* Not in here: keys and how they are compared, sizes, when things happen, and relays that work together.
\*
\* Without one of these an invariant fails:
\*   -fallback   FallsBack TRUE        the client goes round a relay that is down                         NoShorterPath
\*   -open       Nested FALSE          one sealing for the whole way, with the way written on it          NobodyKnowsBoth
\*   -onerelay   Relays 1              one relay has both ends before it: that is so, and a chain's use   NobodyKnowsBoth
\*   -repeat     Remembers FALSE       the gateway keeps no list                                          DoneOnce
\*   -forgets    Hold 0                it forgets an envelope while it would still take it                DoneOnce
\*   -soon       Hold 2                it forgets what it would not take any more, and says it did nothing NoStaysNo
\*   -undated    Dated FALSE           it takes any date, and has to forget at some time                  DoneOnce
\*   -early      RemembersRefused      it doesn't remember what it refused as dated ahead                 DoneOnce
\*   -resends    Resends TRUE          the client sends anew because a relay says that it failed          DoneOnce
EXTENDS Naturals, FiniteSets

CONSTANTS Relays, Window, Hold, Ahead, MaxTime, FallsBack, Nested, Remembers, Dated, RemembersRefused, Resends

VARIABLES
  now,        \* the gateway's clock
  made,       \* how many envelopes the client has sealed
  date,       \* the date in each
  held,       \* <<m, p>>: relay p holds envelope m
  contacted,  \* whom the client has sent something to from its own address
  down,       \* relays that don't answer the client
  failed,     \* a relay said that it failed
  refused,    \* envelopes of which the gateway told the client, sealed, that it did nothing
  listed,     \* <<m, t>>: the gateway remembers envelope m until t
  done        \* how often the service did what stands in each

vars == <<now, made, date, held, contacted, down, failed, refused, listed, done>>

Envelopes == 1..2
Service == Relays + 1
Parties == 1..Service
Max(a, b) == IF a > b THEN a ELSE b

Init ==
  /\ now = 0 /\ made = 0 /\ date = [m \in Envelopes |-> 0]
  /\ held = {} /\ contacted = {} /\ down = {} /\ failed = FALSE
  /\ refused = {} /\ listed = {} /\ done = [m \in Envelopes |-> 0]

\* The client hands envelope m, dated d, to the first relay, and to nobody else.
Hand(m, d) ==
  /\ made' = m /\ date' = [date EXCEPT ![m] = d]
  /\ contacted' = contacted \cup {1}
  /\ held' = IF 1 \in down THEN held ELSE held \cup {<<m, 1>>}
  /\ UNCHANGED <<now, down, failed, refused, listed, done>>

Ask(off) == made = 0 /\ Hand(1, now + off)
\* The gateway's sealed word that it did nothing, with its clock.
AskWithItsClock == made = 1 /\ 1 \in refused /\ Hand(2, now)
AskAgain == Resends /\ made = 1 /\ failed /\ Hand(2, now)
GoRound ==
  /\ FallsBack /\ made > 0 /\ 1 \in down /\ 2 \notin contacted
  /\ contacted' = contacted \cup {2} /\ held' = held \cup {<<made, 2>>}
  /\ UNCHANGED <<now, made, date, down, failed, refused, listed, done>>

Fail(p) == p \notin down /\ down' = down \cup {p} /\ UNCHANGED <<now, made, date, held, contacted, failed, refused, listed, done>>
SayFailed == made > 0 /\ ~failed /\ failed' = TRUE /\ UNCHANGED <<now, made, date, held, contacted, down, refused, listed, done>>
Pass(m, p) ==
  /\ p < Relays /\ <<m, p>> \in held /\ <<m, p + 1>> \notin held
  /\ held' = held \cup {<<m, p + 1>>}
  /\ UNCHANGED <<now, made, date, contacted, down, failed, refused, listed, done>>

Takes(d) == ~Dated \/ (now <= d + Window /\ d <= now + Window)
OnList(m) == \E e \in listed : e[1] = m
List(m) == listed \cup {<<m, Max(now, date[m]) + Hold>>}

\* The last relay brings envelope m, for the first time or again. One on the list changes nothing.
Do(m) ==
  /\ <<m, Relays>> \in held /\ ~OnList(m) /\ Takes(date[m]) /\ done[m] < 2
  /\ done' = [done EXCEPT ![m] = @ + 1]
  /\ listed' = IF Remembers THEN List(m) ELSE listed
  /\ UNCHANGED <<now, made, date, held, contacted, down, failed, refused>>
Refuse(m) ==
  /\ <<m, Relays>> \in held /\ ~OnList(m) /\ ~Takes(date[m])
  /\ refused' = refused \cup {m}
  /\ listed' = IF Remembers /\ RemembersRefused /\ date[m] > now THEN List(m) ELSE listed
  /\ UNCHANGED <<now, made, date, held, contacted, down, failed, done>>

Forget(e) == e[2] <= now /\ listed' = listed \ {e} /\ UNCHANGED <<now, made, date, held, contacted, down, failed, refused, done>>
Tick == now < MaxTime /\ now' = now + 1 /\ UNCHANGED <<made, date, held, contacted, down, failed, refused, listed, done>>

Next ==
  \/ \E off \in {0, Ahead} : Ask(off)
  \/ AskWithItsClock \/ AskAgain \/ GoRound \/ SayFailed \/ Tick
  \/ \E p \in 1..Relays : Fail(p) \/ \E m \in Envelopes : Pass(m, p)
  \/ \E m \in Envelopes : Do(m) \/ Refuse(m)
  \/ \E e \in listed : Forget(e)

TypeOK ==
  /\ now \in 0..MaxTime /\ made \in 0..2 /\ date \in [Envelopes -> 0..(MaxTime + Ahead)]
  /\ held \subseteq (Envelopes \X (1..Relays)) /\ contacted \subseteq Parties /\ down \subseteq (1..Relays)
  /\ failed \in BOOLEAN /\ refused \subseteq Envelopes /\ done \in [Envelopes -> 0..2]

KnowsPerson(p) == p \in contacted
\* A relay reads the next address on its own layer. That is the service's for the last one alone.
KnowsService(p) == p = Service \/ ((p = Relays \/ ~Nested) /\ \E m \in Envelopes : <<m, p>> \in held)

\* The client's address goes to the first relay of the path that was set, whatever fails.
NoShorterPath == contacted \subseteq {1}
NobodyKnowsBoth == \A p \in Parties : ~(KnowsPerson(p) /\ KnowsService(p))
\* Whatever the relays repeat, and when, the service does the ask once at most.
DoneOnce == done[1] + done[2] <= 1
\* The gateway's sealed "I did nothing" stays true. The client builds on it when it asks a second time.
NoStaysNo == \A m \in refused : done[m] = 0
====
