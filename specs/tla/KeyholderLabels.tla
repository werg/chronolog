---- MODULE KeyholderLabels ----
\* Labelled keys of the keyholders (docs/HOMOMORPHIC.md, sections 5.5, 6.1 to 6.3 and 7.3), for n = 4 and f = 1: how a public
\* key comes to count, and how its secret is shown. It starts where KeyholderCeremony ends: the honest members of a subset
\* hold the same seed. One that has not got it yet is as one that has not posted yet.
\*
\* One machine for both kinds. A named label (KeyholderLabels.cfg) has one window, its condition; it was asked for, and
\* its key counts once the sum is confirmed. A day of a domain (KeyholderLabels-windows.cfg) has Windows of them, each
\* with seeds of its own, which are opened if somebody wants them. A seat's parts lie under its root, and an author adds
\* up parts that AuthorNeeds members' roots have.
\*
\* Of each thing there is the value that the seed gives, "good", and one that the corrupt seats choose, "bad". `says`
\* are the values that they stand behind, both if they like, wherever something is counted. Posts only add to a count and
\* each subset is counted by itself. So whatever they could post lies between saying nothing, as a seat that is away
\* does, and saying everything everywhere. That is even more than the program lets them: of a seat's posts on one
\* subject it counts the first.
\*
\* Without one of these an invariant fails:
\*   -one       Quorum 1       f posts settle a value                                        OneValue
\*   -many      Quorum 3       2f + 1 posts are needed: one silent seat stops everything     Progress
\*   -own       OwnWork        a seat backs only what it computed itself                     NoChosenKey
\*   -root      AuthorNeeds 1  an author takes a part under f roots                          NoChosenKey
\*   -early     RevealWaits    a seat shows a seed only once it saw the condition hold       NotEarly
\*   -unwanted  OnlyIfWanted   a window that nobody wants stays shut                         OnlyWanted
\*   -circle    GoesByClosed   keyholders go by the first of the two cuts of section 7.3, and not by the second, for
\*                             which every window before has to be open: then each waits for the other    Progress
EXTENDS Naturals, FiniteSets

CONSTANTS Byz, Windows, Confirms, Quorum, AuthorNeeds, OwnWork, RevealWaits, OnlyIfWanted, GoesByClosed

VARIABLES
  says,       \* values that the corrupt seats stand behind
  posted,     \* honest seats that posted the digests of their parts, or their root of the day
  confirmed,  \* honest seats that confirmed the sum (named labels)
  wanted,     \* windows that somebody wants open
  closed,     \* the newest window through whose end each honest seat saw the domain closed, 0 for none
  seeds       \* the windows whose seeds each honest seat has shown

vars == <<says, posted, confirmed, wanted, closed, seeds>>

Seats == 0..3
Ranks == 0..3
Honest == Seats \ Byz
Members(r) == Seats \ {r}
Values == {"good", "bad"}
All == 1..Windows

Init ==
  /\ says = {} /\ posted = {} /\ confirmed = {}
  /\ wanted = IF Confirms THEN All ELSE {}
  /\ closed = [s \in Honest |-> 0] /\ seeds = [s \in Honest |-> {}]

\* How many seats of M stand behind v, when the honest seats S have posted.
HonestBacks(v) == v = "good" \/ (~OwnWork /\ v \in says)
Count(S, M, v) ==
  (IF HonestBacks(v) THEN Cardinality(S \cap M) ELSE 0) + (IF v \in says THEN Cardinality(Byz \cap M) ELSE 0)
\* The rule of f + 1.
Settled(S, r, v) == Count(S, Members(r), v) >= Quorum

\* What an author encrypts to: "good" if every part is the subset's own, "bad" if any is not.
PartTaken(r, v) == Count(posted, Members(r), v) >= AuthorNeeds
AuthorTakes(v) ==
  IF Confirms
  THEN /\ \A r \in Ranks : \E u \in Values : Settled(posted, r, u)
       /\ Count(confirmed, Seats, v) >= AuthorNeeds
  ELSE /\ \A r \in Ranks : \E u \in Values : PartTaken(r, u)
       /\ IF v = "good" THEN \A r \in Ranks : PartTaken(r, v) ELSE \E r \in Ranks : PartTaken(r, v)

Showers(w) == {s \in Honest : w \in seeds[s]}
\* The program counts window w as open. It has no row for one that nobody wanted.
Opened(w) == (OnlyIfWanted => w \in wanted) /\ \A r \in Ranks : Settled(Showers(w), r, "good")
\* Anybody who works with the corrupt seats can read window w. They know the seeds of their own subsets.
Readable(w) == \A r \in Ranks : Members(r) \cap Byz # {} \/ Showers(w) \cap Members(r) # {}

Say(v) ==
  /\ Byz # {} /\ v \notin says
  /\ says' = says \cup {v}
  /\ UNCHANGED <<posted, confirmed, wanted, closed, seeds>>

\* Any member may want a window, at any time.
Want(w) ==
  /\ w \notin wanted
  /\ wanted' = wanted \cup {w}
  /\ UNCHANGED <<says, posted, confirmed, closed, seeds>>

CanPost(s) == s \notin posted
Post(s) == CanPost(s) /\ posted' = posted \cup {s} /\ UNCHANGED <<says, confirmed, wanted, closed, seeds>>

CanConfirm(s) == Confirms /\ s \notin confirmed /\ \A r \in Ranks : Settled(posted, r, "good")
Confirm(s) == CanConfirm(s) /\ confirmed' = confirmed \cup {s} /\ UNCHANGED <<says, posted, wanted, closed, seeds>>

CanSee(s) == closed[s] < Windows /\ (GoesByClosed \/ closed[s] + 1 \notin wanted \/ Opened(closed[s] + 1))
See(s) == CanSee(s) /\ closed' = [closed EXCEPT ![s] = @ + 1] /\ UNCHANGED <<says, posted, confirmed, wanted, seeds>>

CanReveal(s, w) ==
  /\ w \notin seeds[s]
  /\ OnlyIfWanted => w \in wanted
  /\ RevealWaits => w <= closed[s]
Reveal(s, w) ==
  CanReveal(s, w) /\ seeds' = [seeds EXCEPT ![s] = @ \cup {w}] /\ UNCHANGED <<says, posted, confirmed, wanted, closed>>

Next ==
  \/ \E v \in Values : Say(v)
  \/ \E w \in All : Want(w)
  \/ \E s \in Honest : Post(s) \/ Confirm(s) \/ See(s) \/ \E w \in All : Reveal(s, w)

TypeOK ==
  /\ says \subseteq Values /\ posted \subseteq Honest /\ confirmed \subseteq Honest /\ wanted \subseteq All
  /\ closed \in [Honest -> 0..Windows] /\ seeds \in [Honest -> SUBSET All]

\* At most one value settles for a subset, and it is the honest one: of parts and of seeds.
OneValue ==
  \A r \in Ranks : ~Settled(posted, r, "bad") /\ \A w \in All : ~Settled(Showers(w), r, "bad")
\* No author encrypts to a key with a part that the adversary chose.
NoChosenKey == ~AuthorTakes("bad")
\* No window opens, and nobody can read it, before an honest seat saw its domain closed through its end.
NotEarly == \A w \in All : (Opened(w) \/ Readable(w)) => \E s \in Honest : closed[s] >= w
\* What nobody wants stays shut.
OnlyWanted == \A w \in All : (Opened(w) \/ Readable(w)) => w \in wanted

\* Liveness as an invariant: every step only adds, so every run ends, and where the honest seats have nothing left
\* to do, whatever the corrupt ones did or left out, the key counts and everything that is wanted is open.
Goes == \E s \in Honest : CanPost(s) \/ CanConfirm(s) \/ CanSee(s) \/ \E w \in All : CanReveal(s, w)
Progress == ~Goes => (AuthorTakes("good") /\ \A w \in wanted : Opened(w))
====
