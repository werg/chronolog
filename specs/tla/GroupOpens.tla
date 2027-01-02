---- MODULE GroupOpens ----
\* What an asker reads of a run among three named seats, from any two of their outputs (packages/derivations/src/split/output.ts), and that nobody can keep an output back once two agreed on it. The life of the run is GroupLife.
\* Seat p has parts p and p + 1 of the output (after 3 comes 1) and lacks the one after. A part is right (1) or another (2), and a name names just one of them: that is SHA-256, and it isn't in here, and nor is that a name says
\* nothing of its part to whoever lacks the blind.
\*
\* After the engine's check both others tell a seat what the part that it lacks is called. It goes on only if they say the same, and seals its two parts with that name. It says done once it heard of all three outputs, and gives
\* its own once two said done. The asker takes two outputs if the part that both have is the same and each one's other part is called what the other one was told.
\*
\* `Bad` say, seal and give anything at any time.
\*
\* Without one of these an invariant fails:
\*   -told     BothTell FALSE      a seat believes one of the two                                    Right
\*   -names    ChecksNames FALSE   the asker doesn't look at the names: what plain shares would give      Right
\*   -common   ChecksCommon FALSE  the asker doesn't compare the part that both have                     Right
\*   -hasty    HearsAll FALSE      a seat says done before it heard of all three outputs                 Enough
\* And with the rules as they are:
\*   -two      two of the three are bad: what a person is told before they ask                       Right
\*   -reaches  two outputs do open, so that the others don't hold for want of any                    NeverTwo
EXTENDS Naturals, FiniteSets

CONSTANTS Bad, BothTell, ChecksNames, ChecksCommon, HearsAll

VARIABLES
  told,     \* told[q][r]: what r told q that the part is called which q lacks. 0: nothing yet. A bad one seals what it likes, so what it is told isn't kept
  sealed,   \* <<its own part, the next one's, the name of the one that it lacks>>, or zeros
  done,     \* who said so in the log
  given     \* whose output the asker has

vars == <<told, sealed, done, given>>

Places == {1, 2, 3}
After(p) == IF p = 3 THEN 1 ELSE p + 1
IsBad(p) == p \in Bad
None == <<0, 0, 0>>
Sealed(p) == sealed[p] # None

Init ==
  /\ told = [q \in Places |-> [r \in Places |-> 0]] /\ sealed = [p \in Places |-> None]
  /\ done = {} /\ given = {}

Tell(r, q, x) ==
  /\ r # q /\ ~IsBad(q) /\ told[q][r] = 0 /\ (IsBad(r) \/ x = 1)
  /\ told' = [told EXCEPT ![q][r] = x]
  /\ UNCHANGED <<sealed, done, given>>
Seal(p) ==
  /\ ~IsBad(p) /\ ~Sealed(p)
  /\ \A r \in Places : r # p => told[p][r] # 0
  /\ BothTell => \A r \in Places : \A s \in Places : (r # p /\ s # p) => told[p][r] = told[p][s]
  /\ \E r \in Places : r # p /\ sealed' = [sealed EXCEPT ![p] = <<1, 1, told[p][r]>>]
  /\ UNCHANGED <<told, done, given>>
BadSeals(p, x, y, z) ==
  /\ IsBad(p) /\ ~Sealed(p)
  /\ sealed' = [sealed EXCEPT ![p] = <<x, y, z>>]
  /\ UNCHANGED <<told, done, given>>
Say(p) ==
  /\ p \notin done
  /\ IsBad(p) \/ (Sealed(p) /\ (HearsAll => \A q \in Places : Sealed(q)))
  /\ done' = done \cup {p}
  /\ UNCHANGED <<told, sealed, given>>
Agreed == Cardinality(done) >= 2
Give(p) ==
  /\ Sealed(p) /\ p \notin given /\ (Agreed \/ IsBad(p))
  /\ given' = given \cup {p}
  /\ UNCHANGED <<told, sealed, done>>

Next ==
  \/ \E p \in Places : Seal(p) \/ Say(p) \/ Give(p)
  \/ \E p \in Places : \E q \in Places : \E x \in {1, 2} : Tell(p, q, x)
  \/ \E p \in Places : \E x \in {1, 2} : \E y \in {1, 2} : \E z \in {1, 2} : BadSeals(p, x, y, z)

TypeOK ==
  /\ \A q \in Places : \A r \in Places : told[q][r] \in {0, 1, 2}
  /\ \A p \in Places : \A i \in {1, 2, 3} : sealed[p][i] \in {0, 1, 2}
  /\ done \subseteq Places /\ given \subseteq Places

\* The outputs of a and of the seat after it
Fits(a) ==
  LET b == After(a) IN
  /\ a \in given /\ b \in given
  /\ ChecksCommon => sealed[a][2] = sealed[b][1]
  /\ ChecksNames => (sealed[a][3] = sealed[b][2] /\ sealed[b][3] = sealed[a][1])
\* Whatever opens is the right output: the first one's own part, and both of the second one
Right == \A a \in Places : Fits(a) => (sealed[a][1] = 1 /\ sealed[After(a)][1] = 1 /\ sealed[After(a)][2] = 1)
\* Once two agreed, the outputs of the honest ones are there to be given, and open, whatever the bad one does
Enough == Agreed =>
  /\ \A p \in Places : ~IsBad(p) => Sealed(p)
  /\ (\A p \in Places : ~IsBad(p) => p \in given) => \E a \in Places : Fits(a)
NeverTwo == ~(Cardinality(given) = 2 /\ \E a \in Places : Fits(a))
====
