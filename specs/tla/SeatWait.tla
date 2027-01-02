---- MODULE SeatWait ----
\* Who goes when a seat of a drawn group gave up waiting for another one (`accused` in packages/derivations/src/split/naming.ts, docs/PRIVATE_COMPUTE_PHASE2-4.md §6.5).
\*
\* A round ends for a seat when it has everybody's message, and only then does it say its own of the next one. So a liar that is late at one honest seat makes that one late at all others, and it can time it so that another honest seat gives up
\* on it just then. **No clock is in here:** a seat may give up at any moment after it asked, also when what it waits for is on its way. So no timing of the liar's helps it.
\*
\* Whoever is asked for a message that it can't give yet names one that it waits for itself. A seat that gives up says whom it waited for, and whom that one named. Liars say and name whom they like, or nobody. If `Enough` say the same, whom
\* they waited for goes, with the one who was named. Otherwise one of those who said so goes as well.
\*
\* What is taken as given: an honest seat hears an honest one in time. So it has asked before it gives up and has the answer, and lacks no message that an honest one sent long ago. Of three seats one lies, and one liar is as many as they bear.
\*
\* Without one of these an invariant fails:
\*   -unnamed  Names FALSE   only who waited and who was waited for go                          ALiarGoes
\*   -few      Enough 1      what one says is believed, and it stays                            ALiarGoes
\*   -unasked  Asks FALSE    a seat gives up before it asked, and says that it heard nothing    ALiarGoes
\* And with the rules as they are:
\*   -reaches  an honest seat does give up on an honest one, so that the others don't hold for want of that      NeverHonest
EXTENDS Naturals, FiniteSets

CONSTANTS Seats, Bad, Rounds, Enough, Names, Asks

VARIABLES
  round,  \* whose messages an honest seat gathers
  got,    \* the liars of which it has one for this round
  heard,  \* heard[s][p]: whom p named when s asked it for its message of this round. 0: not asked
  vain    \* who gave up: whom it waited for, whom that one named (0 nobody), and in which round. Of a liar what it says

vars == <<round, got, heard, vain>>

Honest == Seats \ Bad
Nothing == <<0, 0, 0>>

Init ==
  /\ round = [s \in Honest |-> 0] /\ got = [s \in Honest |-> {}]
  /\ heard = [s \in Honest |-> [p \in Honest |-> 0]] /\ vain = [s \in Seats |-> Nothing]

\* Honest ones that didn't say their message of this round yet
Late(s) == {p \in Honest : round[p] < round[s]}
Missing(s) == (Bad \ got[s]) \cup Late(s)
Goes(s) == vain[s] = Nothing /\ round[s] < Rounds

Arrives(s, b) ==
  /\ Goes(s) /\ b \notin got[s] /\ got' = [got EXCEPT ![s] = @ \cup {b}]
  /\ UNCHANGED <<round, heard, vain>>
Steps(s) ==
  /\ Goes(s) /\ Missing(s) = {}
  /\ round' = [round EXCEPT ![s] = @ + 1] /\ got' = [got EXCEPT ![s] = {}] /\ heard' = [heard EXCEPT ![s] = [p \in Honest |-> 0]]
  /\ UNCHANGED vain
\* One that stopped was asked before, or its stop is the earlier one and counts
Hears(s, p) ==
  /\ Goes(s) /\ p \in Late(s) /\ vain[p] = Nothing
  /\ \E z \in Missing(p) : heard' = [heard EXCEPT ![s][p] = z]
  /\ UNCHANGED <<round, got, vain>>
\* On an honest one, which may have said its message meanwhile
GivesUp(s, p) ==
  /\ Goes(s) /\ p # s
  /\ IF Asks THEN heard[s][p] # 0 ELSE p \in Late(s)
  /\ vain' = [vain EXCEPT ![s] = <<p, heard[s][p], round[s]>>]
  /\ UNCHANGED <<round, got, heard>>
OnLiar(s, b) ==
  /\ Goes(s) /\ b \notin got[s]
  /\ \E z \in (Seats \ {b}) \cup {0} : vain' = [vain EXCEPT ![s] = <<b, z, round[s]>>]
  /\ UNCHANGED <<round, got, heard>>
Lies(b) ==
  /\ vain[b] = Nothing
  /\ \E p \in Seats \ {b} : \E z \in (Seats \ {p}) \cup {0} : \E r \in 0..Rounds : vain' = [vain EXCEPT ![b] = <<p, z, r>>]
  /\ UNCHANGED <<round, got, heard>>

Next ==
  \/ \E s \in Honest : Steps(s) \/ \E b \in Bad : Arrives(s, b) \/ OnLiar(s, b)
  \/ \E s \in Honest : \E p \in Honest : Hears(s, p) \/ GivesUp(s, p)
  \/ \E b \in Bad : Lies(b)

\* The earliest stop counts. Who stopped later has all messages up to there, and says so
Said == {s \in Seats : vain[s] # Nothing /\ \A q \in Seats : vain[q] # Nothing => vain[s][3] <= vain[q][3]}
Alike(s) == {q \in Said : vain[q][1] = vain[s][1] /\ vain[q][2] = vain[s][2]}
Two(s) == {vain[s][1]} \cup (IF Names /\ vain[s][2] # 0 THEN {vain[s][2]} ELSE {})
\* Whichever of them is looked at first
Out == IF \E s \in Said : Cardinality(Alike(s)) >= Enough
       THEN {Two(s) : s \in {q \in Said : Cardinality(Alike(q)) >= Enough}}
       ELSE {Two(s) \cup {s} : s \in Said}

TypeOK ==
  /\ \A s \in Honest : round[s] \in 0..Rounds /\ got[s] \subseteq Bad /\ \A p \in Honest : heard[s][p] \in Seats \cup {0}
  /\ \A s \in Seats : vain[s][1] \in Seats \cup {0} /\ vain[s][2] \in Seats \cup {0} /\ vain[s][3] \in 0..Rounds
\* Who is in a round has all messages of the last one
NeverTwoApart == \A s, p \in Honest : round[s] <= round[p] + 1
ALiarGoes == \A o \in Out : o \cap Bad # {}
NeverHonest == \A s \in Honest : vain[s][1] \notin Honest
====
