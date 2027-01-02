---- MODULE GroupReveals ----
\* The end of a run in a drawn group (packages/derivations/src/split/drawn.ts, and `word` and `give` of the program `groups`): 2T + 1 seats compute, and after the engine's check each shows the others its share of the output under the
\* asker's pad. How the run got there is the engine's, and who sits there GroupKept's.
\*
\* An output is the right one (1) or another (2). Right shares lie on one polynomial of degree T, and two different ones have at most T points in common. So where some seats show something else, all shares fit together only if at most T of
\* them are still right. That much of the mathematics is in here, in `Opens`.
\*
\* `Bad` show each seat something else if they like, say anything in the log, and change their word. They work with the asker, so they know an output as soon as the honest ones show their shares: before the log has anything.
\*
\* Without one of these an invariant fails:
\*   -some     AllFit FALSE        a seat opens with the first T + 1 shares                            Right
\*   -few      Voices 2            as many voices as there are bad ones settle it                      Right
\*   -early    AfterLog FALSE      a seat gives its output before the log has settled one             Settled
\*   -again    OneDealing FALSE    the owner may deal once more, as named seats' owners do             OneOutput
\* And with the rules as they are:
\*   -three    three of the five are bad: what the risk of a group is about                            Right
\*   -reaches  an output does get to the asker, so that the others don't hold for want of one          NeverGiven
EXTENDS Naturals, FiniteSets

CONSTANTS T, Bad, AllFit, Voices, AfterLog, OneDealing

VARIABLES
  deal,     \* which dealing the log has
  opened,   \* opened[p]: what p has on its disk, 3 if it stopped. 0: not yet
  word,     \* what p says in the log. 0: nothing
  settled,  \* what the log has settled
  given,    \* what the asker has from the log
  known     \* of which dealings the asker and the bad ones know the output

vars == <<deal, opened, word, settled, given, known>>

Seats == 1..(2 * T + 1)
Honest == Seats \ Bad

Init ==
  /\ deal = 1 /\ settled = 0 /\ given = {} /\ known = {}
  /\ opened = [p \in Seats |-> 0] /\ word = [p \in Seats |-> 0]

\* What may open where the seats of `other` show something else, and all others their right share
Opens(other) ==
  IF other = {} THEN {1}
  ELSE IF ~AllFit THEN {1, 2}
  ELSE IF Cardinality(Seats \ other) <= T THEN {2} ELSE {3}
Open(p, other) ==
  /\ p \in Honest /\ opened[p] = 0
  /\ \E x \in Opens(other) : opened' = [opened EXCEPT ![p] = x]
  /\ known' = known \cup {deal}
  /\ UNCHANGED <<deal, word, settled, given>>
Say(p, x) ==
  /\ settled = 0 /\ word[p] # x
  /\ p \in Bad \/ opened[p] = x
  /\ word' = [word EXCEPT ![p] = x]
  /\ settled' = IF Cardinality({q \in Seats : word[q] = x} \cup {p}) >= Voices THEN x ELSE 0
  /\ UNCHANGED <<deal, opened, given, known>>
\* The program takes no other file than the one that was settled, so a bad seat can't give another
Give(p) ==
  /\ p \in Honest /\ opened[p] \in {1, 2}
  /\ AfterLog => settled = opened[p]
  /\ given' = given \cup {opened[p]}
  /\ UNCHANGED <<deal, opened, word, settled, known>>
DealAgain ==
  /\ ~OneDealing /\ deal = 1 /\ settled = 0
  /\ deal' = 2 /\ opened' = [p \in Seats |-> 0] /\ word' = [p \in Seats |-> 0]
  /\ UNCHANGED <<settled, given, known>>

Next ==
  \/ \E p \in Seats : Give(p)
  \/ \E p \in Seats : \E other \in SUBSET Bad : Open(p, other)
  \/ \E p \in Seats : \E x \in {1, 2} : Say(p, x)
  \/ DealAgain

TypeOK ==
  /\ deal \in {1, 2} /\ settled \in {0, 1, 2} /\ given \subseteq {1, 2} /\ known \subseteq {1, 2}
  /\ \A p \in Seats : opened[p] \in {0, 1, 2, 3} /\ word[p] \in {0, 1, 2}

Right == settled \in {0, 1} /\ 2 \notin given
\* Nobody can keep back what was settled: an honest seat has it, and one is enough
Enough == settled # 0 => \E p \in Honest : opened[p] = settled
Settled == given # {} => given = {settled}
OneOutput == Cardinality(known) <= 1
NeverGiven == given = {}
====
