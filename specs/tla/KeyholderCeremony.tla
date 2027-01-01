---- MODULE KeyholderCeremony ----
\* How the keyholders of an epoch get their seeds (docs/HOMOMORPHIC.md, sections 5.2 to 5.4), for n = 4 and f = 1.
\*
\* Seats are 0..3. Subset r is everybody but seat r, and its dealers are r+1, r+2, r+3 in turn, which is what
\* section 5.2 gives for n = 4. All is the same under a rotation of the seats, so one choice of the corrupt seat is enough.
\*
\* The log is one order that everybody sees: seats act on closed entries alone. Waiting for a dealer ends when
\* PassNeeds seats say so (`HePass`). An honest seat does when it has waited by its own clock and there is no answer,
\* so here: while the dealer is corrupt or away, as whoever is there answers in time. A corrupt seat says it whenever
\* it likes. Of the passes only an honest first one is kept (`late`, `lateOn`): the one that makes them enough does all
\* the rest, whoever posts it. Turns are as long as they like, so a seat may come to deal several subsets at once, as
\* it does from the start where n is larger.
\*
\* A deal is named by its dealer and the subsets in it, which is as good as a number: a seat has one turn for each
\* subset. Its box to seat j has the seeds of those that j is in. A box that does not open and one with a seed
\* that is not the committed one are the same to who gets it: that seed is "wrong".
\*
\* A corrupt seat may deal any boxes or none, in one deal or several, check or not, complain of any box, rightly or not,
\* as often as it is heard, open or stay silent, and pass over anybody. An honest seat may go away at any moment, and come
\* back or not.
\*
\* Each rule is TRUE in KeyholderCeremony.cfg. Without it an invariant fails:
\*   -commit     ChecksCommit   a seat holds each seed against its commitment                       HoldersAgree
\*   -unchecked  ChecksOpening  the program opens the box itself before it convicts                 ConvictedFaulty
\*   -standing   JudgesWholeBox every seed of a box is judged by the commitments of its own deal, also where its
\*                              subset was voided since                                             ConvictedFaulty
\*   -silence    SilenceIsNoGuilt  nobody is convicted where no opening comes                       ConvictedFaulty
\*   -onepass    PassNeeds      f + 1 passes, here 2 (1 in the mutant)                              NobodyRobbed
\*   -date       OwnClock       an honest seat passes over a dealer only after it waited itself, and does not go by
\*                              dates that others wrote                                             NobodyRobbed
\*   -public     Voids          a subset whose seed was shown is dealt again                        Stands
\*   -half       VoidsWholeBox  and so is every other subset of that box which still stands         Stands
\*   -pending    QuietReady     the epoch is not ready while a complaint is open                    Stands
\*   -late       ReadyIsFinal   a complaint counts only before ready                                Stands
\*   -lack       LacksOwn       a seat is handed seeds only of subsets that it is in                Stands
\*   -stale      CoversCurrent  a check lapses when one of its commitments is replaced              SomeHonestHolds
\*   -few        ReadyNeeds     n - f standing checks, here 3 (2 in the mutant)                     SomeHonestHolds
\*   -ignore     Ignores        what a convicted seat posts is ignored                              GetsReady
\*   -nobox      OnlyOwnBox     a complaint counts only of a box that was addressed to who complains (without it:
\*                              of any deal, and it is about all subsets of that deal)              GetsReady
\*   -hand       HandsOn        who holds a seed hands it to a member that lacks it                 EveryoneHolds
\* KeyholderCeremony-away.cfg has nobody corrupt and one seat away.
EXTENDS Naturals, FiniteSets

CONSTANTS
  Byz,        \* corrupt seats, at most one
  MaxAway,    \* how many honest seats ever go away
  ReadyNeeds, PassNeeds,
  ChecksCommit, ChecksOpening, JudgesWholeBox, SilenceIsNoGuilt, OwnClock, Voids, VoidsWholeBox,
  QuietReady, ReadyIsFinal, LacksOwn, CoversCurrent, Ignores, OnlyOwnBox, HandsOn

VARIABLES
  turn,       \* for each subset whose turn it is to deal: 1..3, or 4 when nobody is left
  deal,       \* for each subset the subsets of the deal that it stands by, {} if it is not dealt
  wrong,      \* honest members whose box had a wrong seed of it, and who have not got the right one since
  shown,      \* subsets whose present seed is public, or known to a corrupt seat that is not in them
  checked,    \* seats whose check stands
  complaints, \* open ones: <<dealer, subsets of the deal, who complains, whether the box has a wrong seed>>
  late,       \* subsets for whose dealer an honest seat waited in vain
  lateOn,     \* complaints for whose opening one did
  robbed,     \* ghost: honest dealers that were passed over and had never been away
  convicted,
  ready,
  away,       \* honest seats that are away now
  ever        \* honest seats that ever were

vars == <<turn, deal, wrong, shown, checked, complaints, late, lateOn, robbed, convicted, ready, away, ever>>

F == 1
Seats == 0..3
Ranks == 0..3
Honest == Seats \ Byz
Present == Honest \ away
Members(r) == Seats \ {r}
RanksOf(s) == Ranks \ {s}
DealerAt(r, k) == (r + k) % 4
Dealer(r) == DealerAt(r, turn[r])
Heard(s) == Ignores => s \notin convicted
Dealt(r) == deal[r] # {}

Init ==
  /\ turn = [r \in Ranks |-> 1]
  /\ deal = [r \in Ranks |-> {}]
  /\ wrong = [r \in Ranks |-> {}]
  /\ shown = {} /\ checked = {} /\ complaints = {} /\ late = {} /\ lateOn = {} /\ robbed = {} /\ convicted = {}
  /\ ready = FALSE /\ away = {} /\ ever = {}

\* The next dealer, past those who are convicted.
NextTurn(r, guilty) ==
  LET left == {k \in 1..3 : k > turn[r] /\ DealerAt(r, k) \notin guilty}
  IN IF left = {} THEN 4 ELSE CHOOSE k \in left : \A m \in left : k <= m

\* ==== 1. Deal ====

MayDeal(s) == {r \in Ranks : turn[r] <= 3 /\ ~Dealt(r) /\ Dealer(r) = s}

\* An honest dealer deals all that it may.
CanDeal(s) == s \in Present /\ MayDeal(s) # {}
Deal(s) ==
  /\ CanDeal(s)
  /\ deal' = [r \in Ranks |-> IF r \in MayDeal(s) THEN MayDeal(s) ELSE deal[r]]
  /\ late' = late \ MayDeal(s)
  /\ UNCHANGED <<turn, wrong, shown, checked, complaints, lateOn, robbed, convicted, ready, away, ever>>

ByzDeal(s, R, W) ==
  /\ s \in Byz /\ Heard(s)
  /\ \A r \in R : W[r] \subseteq Members(r)
  /\ deal' = [r \in Ranks |-> IF r \in R THEN R ELSE deal[r]]
  /\ wrong' = [r \in Ranks |-> IF r \in R THEN W[r] ELSE wrong[r]]
  /\ late' = late \ R
  /\ UNCHANGED <<turn, shown, checked, complaints, lateOn, robbed, convicted, ready, away, ever>>

\* An honest seat is ready to pass over dealer d, and how many passes there are with one more.
Waited(d) == OwnClock => d \notin Present
With(one) == IF one THEN 2 ELSE 1
HonestPasses(d, one) == Waited(d) /\ With(one) >= PassNeeds /\ Cardinality(Present \ {d}) >= With(one)
ByzPasses(one) == With(one) >= PassNeeds /\ \E b \in Byz : Heard(b)
Rob(d) == robbed' = robbed \cup ({d} \cap (Honest \ ever))

Awaited(r) == turn[r] <= 3 /\ ~Dealt(r)
CanWait(r) == Awaited(r) /\ r \notin late /\ PassNeeds > 1 /\ Waited(Dealer(r)) /\ Present \ {Dealer(r)} # {}
Wait(r) ==
  /\ CanWait(r)
  /\ late' = late \cup {r}
  /\ UNCHANGED <<turn, deal, wrong, shown, checked, complaints, lateOn, robbed, convicted, ready, away, ever>>
\* The pass that makes them enough gives the turn to the next dealer. Until then a late deal counts.
CanPass(r) == Awaited(r) /\ HonestPasses(Dealer(r), r \in late)
Pass(r) ==
  /\ CanPass(r) \/ (Awaited(r) /\ ByzPasses(r \in late))
  /\ turn' = [turn EXCEPT ![r] = NextTurn(r, convicted)]
  /\ late' = late \ {r}
  /\ Rob(Dealer(r))
  /\ UNCHANGED <<deal, wrong, shown, checked, complaints, lateOn, convicted, ready, away, ever>>

\* ==== 2. Check ====

AllDealt(s) == \A r \in RanksOf(s) : Dealt(r)
CanCheck(s) ==
  /\ ~ready /\ s \in Present /\ s \notin checked /\ AllDealt(s)
  /\ ChecksCommit => \A r \in RanksOf(s) : s \notin wrong[r]
ByzCanCheck(s) == ~ready /\ s \in Byz /\ Heard(s) /\ s \notin checked /\ AllDealt(s)
Check(s) ==
  /\ CanCheck(s) \/ ByzCanCheck(s)
  /\ checked' = checked \cup {s}
  /\ UNCHANGED <<turn, deal, wrong, shown, complaints, late, lateOn, robbed, convicted, ready, away, ever>>

\* ==== 3. Complain ====

\* The complaint that s can make of the box that came with subset r. It speaks of a deal that still stands for r. An
\* honest seat makes one only if a seed that stands is wrong, so what is noted here stays true of the whole box.
Of(r, s) == <<Dealer(r), deal[r], s, \E q \in deal[r] : deal[q] = deal[r] /\ s \in wrong[q]>>
InTime == ReadyIsFinal => ~ready
CanComplain(r, s) ==
  /\ InTime /\ ChecksCommit /\ s \in Present /\ Dealt(r) /\ s \in wrong[r]
  /\ Of(r, s) \notin complaints
ByzCanComplain(r, s) ==
  /\ InTime /\ s \in Byz /\ Heard(s) /\ Dealt(r) /\ s # Dealer(r)
  /\ Of(r, s) \notin complaints
  /\ OnlyOwnBox => s \in Members(r)

\* ==== 4. Open ====

\* The subsets that the box of complaint c has seeds of. There is no such box if there are none.
Box(c) == c[2] \ {c[3]}
\* Those that a complaint is about and that still stand as they were dealt there.
Stand(c) == {r \in (IF OnlyOwnBox THEN Box(c) ELSE c[2]) : deal[r] = c[2] /\ Dealer(r) = c[1]}
Wrong(c) == IF JudgesWholeBox THEN c[4] ELSE \E r \in Stand(c) : c[3] \in wrong[r]

\* What the program does once complaint c is decided: who is guilty, and whether the seeds are public now. Nobody waits
\* for a convicted dealer: its turns pass, and what stands of its boxes that somebody complained of is voided too. A
\* complaint of which nothing stands any more falls away.
Decide(c, guilty, opened) ==
  LET all == convicted \cup guilty
      own == IF VoidsWholeBox THEN Stand(c) ELSE {r \in Stand(c) : \A q \in Stand(c) : q <= r}
      gone == IF Voids THEN own \cup UNION {Stand(d) : d \in {e \in complaints \ {c} : e[1] \in guilty}} ELSE {}
      next == {r \in Ranks : r \in gone \/ (Awaited(r) /\ Dealer(r) \in all)}
      left == {d \in complaints \ {c} : Box(d) = {} \/ Stand(d) \ gone # {}}
  IN /\ convicted' = all
     /\ complaints' = left
     /\ late' = late \ next
     /\ lateOn' = lateOn \cap left
     /\ turn' = [r \in Ranks |-> IF r \in next THEN NextTurn(r, all) ELSE turn[r]]
     /\ deal' = [r \in Ranks |-> IF r \in gone THEN {} ELSE deal[r]]
     /\ wrong' = [r \in Ranks |-> IF r \in gone THEN {} ELSE wrong[r]]
     /\ shown' = (shown \cup (IF opened THEN Stand(c) ELSE {})) \ gone
     /\ checked' = {s \in checked \ guilty : CoversCurrent => gone \ {s} = {}}
     /\ UNCHANGED <<ready, away, ever>>

\* A complaint about the box of a dealer that is convicted already is decided at once: what stands of the box is voided.
Complain(r, s) ==
  /\ CanComplain(r, s) \/ ByzCanComplain(r, s)
  /\ IF Dealer(r) \in convicted
     THEN Decide(Of(r, s), {}, FALSE) /\ UNCHANGED robbed
     ELSE /\ complaints' = complaints \cup {Of(r, s)}
          /\ UNCHANGED <<turn, deal, wrong, shown, checked, late, lateOn, robbed, convicted, ready, away, ever>>

\* The dealer posts the box and its coins. Coins that do not give the box are as good as a wrong box.
CanOpen(c) == Box(c) # {} /\ c[1] \in Present
ByzCanOpen(c) == Box(c) # {} /\ c[1] \in Byz /\ Heard(c[1])
Open(c) ==
  /\ CanOpen(c) \/ ByzCanOpen(c)
  /\ Decide(c, {IF ChecksOpening /\ Wrong(c) THEN c[1] ELSE c[3]}, TRUE)
  /\ UNCHANGED robbed

\* No opening comes. Nobody can open a box that there never was.
NoBox(c) == Box(c) = {} /\ Present \ {c[1]} # {}
CanWaitOn(c) == c \notin lateOn /\ PassNeeds > 1 /\ (NoBox(c) \/ (Waited(c[1]) /\ Present \ {c[1]} # {}))
WaitOn(c) ==
  /\ CanWaitOn(c)
  /\ lateOn' = lateOn \cup {c}
  /\ UNCHANGED <<turn, deal, wrong, shown, checked, complaints, late, robbed, convicted, ready, away, ever>>
CanPassOn(c) ==
  \/ HonestPasses(c[1], c \in lateOn)
  \/ NoBox(c) /\ With(c \in lateOn) >= PassNeeds /\ Cardinality(Present \ {c[1]}) >= With(c \in lateOn)
PassOn(c) ==
  /\ CanPassOn(c) \/ ByzPasses(c \in lateOn)
  /\ Decide(c, IF SilenceIsNoGuilt THEN {} ELSE {c[1]}, FALSE)
  /\ Rob(c[1])

\* ==== 5. Ready, and 6. hand on ====

CanReady ==
  /\ ~ready /\ (\A r \in Ranks : Dealt(r)) /\ Cardinality(checked) >= ReadyNeeds
  /\ QuietReady => complaints = {}
Ready ==
  /\ CanReady
  /\ ready' = TRUE
  /\ UNCHANGED <<turn, deal, wrong, shown, checked, complaints, late, lateOn, robbed, convicted, away, ever>>

CanHand(r, from, to) ==
  /\ HandsOn /\ ready /\ Dealt(r) /\ to \in wrong[r] /\ to \in Present
  /\ from \in (Present \cap Members(r)) \ wrong[r]
Hand(r, from, to) ==
  /\ CanHand(r, from, to)
  /\ wrong' = [wrong EXCEPT ![r] = @ \ {to}]
  /\ UNCHANGED <<turn, deal, shown, checked, complaints, late, lateOn, robbed, convicted, ready, away, ever>>
\* A corrupt seat says that it lacks a seed of a subset that it isn't in. Of its own ones it learns nothing new, and
\* what it hands to others is held against the commitment.
ByzLack(r, s) ==
  /\ HandsOn /\ ~LacksOwn /\ ready /\ s \in Byz /\ s \notin Members(r)
  /\ Present \ wrong[r] # {}
  /\ shown' = shown \cup {r}
  /\ UNCHANGED <<turn, deal, wrong, checked, complaints, late, lateOn, robbed, convicted, ready, away, ever>>

Leave(s) ==
  /\ s \in Honest \ ever /\ Cardinality(ever) < MaxAway
  /\ away' = away \cup {s} /\ ever' = ever \cup {s}
  /\ UNCHANGED <<turn, deal, wrong, shown, checked, complaints, late, lateOn, robbed, convicted, ready>>
Return(s) ==
  /\ s \in away
  /\ away' = away \ {s}
  /\ UNCHANGED <<turn, deal, wrong, shown, checked, complaints, late, lateOn, robbed, convicted, ready, ever>>

Next ==
  \/ \E r \in Ranks : Wait(r) \/ Pass(r)
  \/ \E s \in Byz : \E R \in (SUBSET MayDeal(s)) \ {{}} : \E W \in [R -> SUBSET Honest] : ByzDeal(s, R, W)
  \/ \E s \in Seats : Deal(s) \/ Check(s) \/ Leave(s) \/ Return(s)
  \/ \E r \in Ranks, s \in Seats : Complain(r, s) \/ ByzLack(r, s)
  \/ \E c \in complaints : Open(c) \/ WaitOn(c) \/ PassOn(c)
  \/ Ready
  \/ \E r \in Ranks, a \in Seats, b \in Seats : Hand(r, a, b)

\* ==== What must hold ====

\* What happens without the help of a corrupt seat: honest seats act, and wait in vain.
Goes ==
  \/ \E r \in Ranks : CanWait(r) \/ CanPass(r)
  \/ \E s \in Seats : CanDeal(s) \/ CanCheck(s)
  \/ \E r \in Ranks, s \in Seats : CanComplain(r, s)
  \/ \E c \in complaints : CanOpen(c) \/ CanWaitOn(c) \/ CanPassOn(c)
  \/ CanReady
  \/ \E r \in Ranks, a \in Seats, b \in Seats : CanHand(r, a, b)

TypeOK ==
  /\ turn \in [Ranks -> 1..4] /\ deal \in [Ranks -> SUBSET Ranks] /\ wrong \in [Ranks -> SUBSET Honest]
  /\ shown \subseteq Ranks /\ checked \subseteq Seats
  /\ \A c \in complaints : c[1] \in Seats /\ c[2] \subseteq Ranks /\ c[3] \in Seats /\ c[4] \in BOOLEAN
  /\ late \subseteq Ranks /\ lateOn \subseteq complaints /\ robbed \subseteq Honest
  /\ convicted \subseteq Seats /\ ready \in BOOLEAN /\ away \subseteq ever /\ ever \subseteq Honest

\* A convicted seat is corrupt. One that was only away is not.
ConvictedFaulty == convicted \subseteq Byz
\* No honest dealer that was there all the time is passed over, neither for its turn nor for an opening.
NobodyRobbed == robbed = {}
\* An honest seat whose check stands holds the committed seeds: no two honest seats hold different ones.
HoldersAgree == \A s \in checked \cap Honest : \A r \in RanksOf(s) : s \notin wrong[r]
\* From ready on no seed is replaced, and none is known outside its subset.
Stands == ready => \A r \in Ranks : Dealt(r) /\ r \notin shown
\* From ready on each subset has an honest member with its seed.
SomeHonestHolds == ready => \A r \in Ranks : \E s \in Members(r) \cap Honest : s \notin wrong[r]

\* Liveness, as invariants. With the rules on, no action can be undone (a turn, a conviction, a seat that left once:
\* each only grows, and between two of them so do deals, checks, complaints and passes), so every run ends. Hence what holds
\* wherever nothing more goes on without the corrupt seats is reached in every run in which the honest ones act.
\* With 2f + 1 honest seats there all the time, the epoch gets ready.
GetsReady == (~Goes /\ Cardinality(Byz \cup ever) <= F) => ready
\* Once it is ready and the honest seats are all back, each holds all its seeds: so any f + 1 of them can act.
EveryoneHolds == (~Goes /\ ready /\ away = {}) => \A r \in Ranks : wrong[r] = {}
====
