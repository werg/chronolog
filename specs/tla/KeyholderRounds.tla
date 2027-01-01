---- MODULE KeyholderRounds ----
\* A round of contributions that nobody reads (docs/HOMOMORPHIC.md, sections 5.5, 5.7, 8.3 to 8.5, 9 and 12.4), for n = 4
\* and f = 1: who posts what in which order, from the first opening to the numbers that come out. It starts where
\* KeyholderCeremony ends: the honest members of a subset hold the same seed. The cryptography is assumed and not shown:
\* Prio3 hides what is checked under one key with one honest aggregator, and leaves out what is invalid if whoever made it
\* did not know the check key.
\*
\* Two openings of one round become final, 1 before 2, and each asks for one number. Opening 2 is like the first, or
\* names other inputs, or asks for single contributions, which this round never opens. There are one or two honest contributions
\* and the row of a malicious contributor who works with the corrupt seat:
\*   "none"     no row, or one that is not whole          "invalid"  a proof that fails
\*   "valid"    an honest one                             "copy"     an honest contribution of somebody else's
\*   "tuned"    an invalid one that passes under the check key, made by somebody who knows it
\*   "lacking"  its content is not to be had              "split"    the members of a subset get different things from it
\*
\* Of whatever seats say there is the right value, "good", and one that the corrupt seat chooses, "bad". It stands
\* behind "bad" wherever something is counted, and behind "good" either everywhere or nowhere (`helps`). Posts only ever
\* make a step possible and never force it, so this covers a seat that says it here and not there. For the same
\* reason the program may take in and judge openings in any order here, where the log has one.
\*
\* Headers and results have no steps of their own: each follows from settled posts and is settled by the same rule. That a
\* round ends, and that a sum could be too large, are left out: both only add reasons to refuse before anything is given.
\*
\* Without one of these an invariant fails:
\*   -one         Quorum 1     f posts settle a value                                                     OneValue
\*   -many        Quorum 3     2f + 1 posts are needed: one silent seat stops everything                  Progress
\*   -own         OwnWork      a seat backs only what it computed or saw itself                           OneValue
\*   -early       CoinsWait    a seat posts its coins only when it saw the inputs final                   CountsRight
\*   -ahead       CoinsAfterFirst  and only when the program took in the round's first opening. With its own `HeSeen` is
\*                             too early: others may make another opening the first, with inputs written since   CountsRight
\*   -live        FixedInputs  inputs are read as they stood with the first opening, and not as they are now    CountsRight
\*   -again       OneKey       the check key is the round's. With one for each opening a contribution is checked
\*                             under two, and its proof hides under one only                              CheckedOnce
\*   -copy        BindsPath    a contribution opens under the path of its own row alone                   CountsRight
\*   -undeclared  Declares     the program writes a row only if its content is there                      Progress
\*   -split       SubsetKeys   a contributor encrypts to the subset and not to each of its seats          Progress
\*   -stop        LeavesOut    an invalid input is left out, and does not stop the round                  Progress
\*   -other       SameInputs   an opening with other inputs than the first is refused                     OneSet
\*   -few         HoldsLeast   nothing comes out with fewer than `minContributions`                       NotAlone
\*   -single      HoldsEach    single contributions come out only if the round says so                    NoSingles
\*   -budget      Reserves     an opening's numbers are taken off when it is taken, and not with its result     WithinNumbers
\*   -unasked     WaitsTaken   a seat gives shares only for an opening that is taken: those of one honest seat are enough
\*                             to open it                                                                 WithinNumbers
EXTENDS Naturals, FiniteSets

CONSTANTS
  Byz,     \* corrupt seats, at most one
  Room,    \* `numbers` of the round
  Least,   \* `minContributions`
  Quorum, OwnWork, CoinsWait, CoinsAfterFirst, FixedInputs, OneKey, BindsPath, Declares, SubsetKeys, LeavesOut,
  SameInputs, HoldsLeast, HoldsEach, Reserves, WaitsTaken

VARIABLES
  helps,     \* whether the corrupt seat says also what is right
  honest,    \* how many honest contributions there are
  second,    \* what opening 2 is: "same", "other" or "single"
  row,       \* the malicious contributor's row as it is now
  final,     \* how many openings are final in the domain that is served
  read,      \* that row in the state in which each opening became final, "unread" before
  seen,      \* the openings of which each honest seat posted `HeSeen`
  first,     \* the opening that the program took in first, 0 for none
  coins,     \* the check keys for which each honest seat posted its coins
  verified,  \* the check keys under which each honest seat posted its verifier shares
  header,    \* the malicious row as the settled header judges it, "unread" before
  taken,     \* openings that the program has taken
  refused,   \* openings that it has refused
  given      \* openings for which each honest seat posted its shares

vars == <<helps, honest, second, row, final, read, seen, first, coins, verified, header, taken, refused, given>>

Seats == 0..3
Ranks == 0..3
Honest == Seats \ Byz
Members(r) == Seats \ {r}
Openings == {1, 2}
\* The round has one check key, 0. In the mutant each opening has its own.
KeyOf(j) == IF OneKey THEN 0 ELSE j
Keys == {KeyOf(j) : j \in Openings}
\* What the malicious contributor can have written without knowing a check key.
Rows ==
  {"none", "valid", "invalid", "copy"}
    \cup (IF Declares THEN {} ELSE {"lacking"}) \cup (IF SubsetKeys THEN {} ELSE {"split"})

Init ==
  /\ helps \in BOOLEAN /\ honest \in {1, 2} /\ second \in {"same", "other", "single"}
  /\ row \in Rows /\ final = 0 /\ read = [j \in Openings |-> "unread"]
  /\ seen = [s \in Honest |-> {}] /\ first = 0
  /\ coins = [s \in Honest |-> {}] /\ verified = [s \in Honest |-> {}]
  /\ header = "unread" /\ taken = {} /\ refused = {}
  /\ given = [s \in Honest |-> {}]

\* At least Quorum seats of M stand behind v, when the honest seats S have posted.
HonestBacks(v) == v = "good" \/ ~OwnWork
Settled(S, M, v) ==
  (IF HonestBacks(v) THEN Cardinality(S \cap M) ELSE 0)
    + (IF v = "bad" \/ helps THEN Cardinality(Byz \cap M) ELSE 0) >= Quorum
BySubset(S, v) == \A r \in Ranks : Settled(S, Members(r), v)

Saw(j) == {s \in Honest : j \in seen[s]}
Coined(k) == {s \in Honest : k \in coins[s]}
Checked(k) == {s \in Honest : k \in verified[s]}
Gave(j) == {s \in Honest : j \in given[s]}

Seen(j) == Settled(Saw(j), Seats, "good")
KeySettled(k) == BySubset(Coined(k), "good")
\* Whoever works with the corrupt seats has a secret of every subset: their own, and those that honest seats posted.
Known(S) == \A r \in Ranks : Members(r) \cap Byz # {} \/ Members(r) \cap S # {}
KeyKnown == \E k \in Keys : Known(Coined(k))
\* An opening can be read by them, whether its result is ever settled or not.
Out(j) == Known(Gave(j))
Result(j) == j \in taken /\ BySubset(Gave(j), "good")

Input == IF FixedInputs THEN read[first] ELSE row
Counts(c) == c = "valid" \/ c = "tuned" \/ (c = "copy" /\ ~BindsPath)
Counted == honest + (IF Counts(header) THEN 1 ELSE 0)

\* An opening becomes final in the domain that is served, and with it all that was written before.
CanClose == final < 2
Close ==
  /\ CanClose
  /\ final' = final + 1 /\ read' = [read EXCEPT ![final + 1] = row]
  /\ UNCHANGED <<helps, honest, second, row, seen, first, coins, verified, header, taken, refused, given>>

\* Who knows the check key writes an invalid contribution that passes.
Tune ==
  /\ KeyKnown /\ row # "tuned"
  /\ row' = "tuned"
  /\ UNCHANGED <<helps, honest, second, final, read, seen, first, coins, verified, header, taken, refused, given>>

CanSee(s, j) == j <= final /\ j \notin seen[s]
See(s, j) ==
  /\ CanSee(s, j)
  /\ seen' = [seen EXCEPT ![s] = @ \cup {j}]
  /\ UNCHANGED <<helps, honest, second, row, final, read, first, coins, verified, header, taken, refused, given>>

\* The program takes in the round's first opening. That closes the round.
CanTakeIn(j) == first = 0 /\ Seen(j) /\ j <= final
TakeIn(j) ==
  /\ CanTakeIn(j)
  /\ first' = j
  /\ UNCHANGED <<helps, honest, second, row, final, read, seen, coins, verified, header, taken, refused, given>>

CanCoin(s, k) ==
  /\ k \notin coins[s]
  /\ CoinsWait =>
       \E j \in seen[s] :
         /\ KeyOf(j) = k
         /\ CoinsAfterFirst => (first # 0 /\ Seen(j) /\ (OneKey => j = first))
Coin(s, k) ==
  /\ CanCoin(s, k)
  /\ coins' = [coins EXCEPT ![s] = @ \cup {k}]
  /\ UNCHANGED <<helps, honest, second, row, final, read, seen, first, verified, header, taken, refused, given>>

\* A seat checks the inputs of the first opening, once it saw that one final itself and has all their content.
CanVerify(s, k) ==
  /\ k \notin verified[s] /\ k \in coins[s] /\ KeySettled(k)
  /\ first # 0 /\ first \in seen[s] /\ Input # "lacking"
Verify(s, k) ==
  /\ CanVerify(s, k)
  /\ verified' = [verified EXCEPT ![s] = @ \cup {k}]
  /\ UNCHANGED <<helps, honest, second, row, final, read, seen, first, coins, header, taken, refused, given>>

\* Everybody can say who counts once every subset's verifier shares are settled. Those of members who got different
\* things are never equal.
CanCount ==
  /\ header = "unread" /\ first # 0 /\ KeySettled(KeyOf(first)) /\ BySubset(Checked(KeyOf(first)), "good")
  /\ Input # "split" /\ Input # "lacking" /\ (LeavesOut \/ Input # "invalid")
Count ==
  /\ CanCount
  /\ header' = Input
  /\ UNCHANGED <<helps, honest, second, row, final, read, seen, first, coins, verified, taken, refused, given>>

\* What section 9.4 refuses an opening for, apart from `numbers`.
Alike(j) == j = first \/ second # "other"
Single(j) == j = 2 /\ second = "single"
Allowed(j) ==
  /\ SameInputs => Alike(j)
  /\ HoldsEach => ~Single(j)
  /\ HoldsLeast => Counted >= Least
Fits == Cardinality(IF Reserves THEN taken ELSE {j \in Openings : Result(j)}) < Room
CanJudge(j) == j \notin taken \cup refused /\ header # "unread" /\ (j = first \/ Seen(j))
Judge(j) ==
  /\ CanJudge(j)
  /\ IF Allowed(j) /\ Fits
     THEN taken' = taken \cup {j} /\ UNCHANGED refused
     ELSE refused' = refused \cup {j} /\ UNCHANGED taken
  /\ UNCHANGED <<helps, honest, second, row, final, read, seen, first, coins, verified, header, given>>

CanGive(s, j) ==
  /\ j \in seen[s] \ given[s] /\ first \in seen[s] /\ header # "unread"
  /\ WaitsTaken => j \in taken
Give(s, j) ==
  /\ CanGive(s, j)
  /\ given' = [given EXCEPT ![s] = @ \cup {j}]
  /\ UNCHANGED <<helps, honest, second, row, final, read, seen, first, coins, verified, header, taken, refused>>

Next ==
  \/ Close
  \/ Tune
  \/ Count
  \/ \E j \in Openings : TakeIn(j) \/ Judge(j)
  \/ \E s \in Honest, j \in Openings : See(s, j) \/ Give(s, j)
  \/ \E s \in Honest, k \in Keys : Coin(s, k) \/ Verify(s, k)

TypeOK ==
  /\ helps \in BOOLEAN /\ honest \in {1, 2} /\ second \in {"same", "other", "single"}
  /\ row \in Rows \cup {"tuned"} /\ final \in 0..2 /\ read \in [Openings -> Rows \cup {"tuned", "unread"}]
  /\ seen \in [Honest -> SUBSET Openings] /\ first \in 0..2
  /\ coins \in [Honest -> SUBSET Keys] /\ verified \in [Honest -> SUBSET Keys]
  /\ header \in Rows \cup {"tuned", "unread"}
  /\ taken \subseteq Openings /\ refused \subseteq Openings /\ taken \cap refused = {}
  /\ given \in [Honest -> SUBSET Openings]

\* Nothing but the right value ever settles: of openings, of each subset's coins, verifier shares and output shares, and
\* of headers and results, which all honest seats may have posted once there is a header.
OneValue ==
  /\ \A j \in Openings :
       ~Settled(Saw(j), Seats, "bad") /\ \A r \in Ranks : ~Settled(Gave(j), Members(r), "bad")
  /\ \A k \in Keys, r \in Ranks :
       ~Settled(Coined(k), Members(r), "bad") /\ ~Settled(Checked(k), Members(r), "bad")
  /\ header # "unread" => ~Settled(Honest, Seats, "bad")

\* Nobody knows the check key before it is settled which inputs it is for.
KeyAfterInputs == KeyKnown => first # 0
\* What is added up is every valid contribution, as it stood when the first opening became final, and nothing else.
CountsRight == header # "unread" => (header = read[first] /\ (Counts(header) <=> header = "valid"))

\* What gets out of the honest seats' hands about contributions, whatever the corrupt one posts.
\* A contribution is checked under one key.
CheckedOnce == \A s \in Honest : Cardinality(verified[s]) <= 1
\* Two sums over different inputs would show the difference.
OneSet == \A j \in Openings : Out(j) => Alike(j)
\* A sum over too few shows them.
NotAlone == \A j \in Openings : Out(j) => Counted >= Least
NoSingles == \A j \in Openings : Out(j) => ~Single(j)
WithinNumbers == Cardinality({j \in Openings : Out(j)}) <= Room
RefusedStaysShut == \A j \in refused : ~Out(j) /\ ~Result(j)

\* Liveness as an invariant, as in KeyholderLabels: every step only adds, so every run ends. Where the honest seats and
\* the program have nothing left to do, whatever the corrupt seat and the malicious contributor did or left out, each
\* opening is answered, and as many as may come to their result.
Goes ==
  \/ CanClose \/ CanCount
  \/ \E j \in Openings : CanTakeIn(j) \/ CanJudge(j)
  \/ \E s \in Honest, j \in Openings : CanSee(s, j) \/ CanGive(s, j)
  \/ \E s \in Honest, k \in Keys : CanCoin(s, k) \/ CanVerify(s, k)
Good == {j \in Openings : Allowed(j)}
Progress ==
  ~Goes =>
    /\ header # "unread"
    /\ \A j \in Openings : j \in refused \/ Result(j)
    /\ Cardinality({j \in Openings : Result(j)}) = IF Cardinality(Good) < Room THEN Cardinality(Good) ELSE Room
====
