---- MODULE KeyholderJobs ----
\* Jobs of a computation key (docs/HOMOMORPHIC.md, sections 5.5, 8.6, 10.3 and 12.2), for n = 4 and f = 1: seen, header or
\* refusal, taken, shares, result, and the budget of what may ever be decrypted. Two jobs are asked for at once, only
\* Room of them fit in `dmax`, and each may be one that `he-eval` refuses. `jobs` is counted like `dmax`. A key
\* that ends and a job with too few contributions are left out: both only add reasons to refuse before anything is given.
\*
\* "good" is what is true of the job (the row that stands there, the header or the refusal that its run gives, the
\* shares and the values), "bad" anything else that the corrupt seats choose. `says` is as in KeyholderLabels: posts only
\* add to counts, so saying both everywhere is the most that they can do.
\*
\* Without one of these an invariant fails:
\*   -one       Quorum 1    f posts settle a value                                          OneValue
\*   -many      Quorum 3    2f + 1 posts are needed: one silent seat stops everything       Progress
\*   -own       OwnWork     a seat backs only what it computed or saw itself                OneValue
\*   -budget    Reserves    a job's coefficients come off the budget when its header settles, and not with its result.
\*                          Otherwise two jobs are taken of which only one fits             WithinBudget
\*   -unasked   WaitsTaken  a seat gives shares only for a job that is taken. Otherwise two honest seats start with
\*                          another one each, and the shares of one of them are enough: those of the subset without
\*                          a corrupt seat are out with them                                WithinBudget
EXTENDS Naturals, FiniteSets

CONSTANTS Byz, Jobs, Room, Quorum, OwnWork, Reserves, WaitsTaken

VARIABLES
  runs,    \* whether `he-eval` gives a header for the job; if not it refuses
  says,    \* values that the corrupt seats stand behind
  done,    \* how far each honest seat is with each job: 1 seen, 2 header or refusal, 3 shares, 4 result
  taken,   \* jobs that the program has taken
  refused  \* jobs that it has refused, on the seats' word or for the budget

vars == <<runs, says, done, taken, refused>>

Seats == 0..3
Ranks == 0..3
Honest == Seats \ Byz
Members(r) == Seats \ {r}
Values == {"good", "bad"}

Init ==
  /\ runs \in [Jobs -> BOOLEAN]
  /\ says = {} /\ done = [s \in Honest |-> [j \in Jobs |-> 0]] /\ taken = {} /\ refused = {}

HonestBacks(v) == v = "good" \/ (~OwnWork /\ v \in says)
\* At least Quorum seats of M stand behind v at a step of job j.
Settled(j, step, M, v) ==
  (IF HonestBacks(v) THEN Cardinality({s \in Honest \cap M : done[s][j] >= step}) ELSE 0)
    + (IF v \in says THEN Cardinality(Byz \cap M) ELSE 0) >= Quorum
Seen(j, v) == Settled(j, 1, Seats, v)
Header(j, v) == Settled(j, 2, Seats, v)
Shares(j, r, v) == Settled(j, 3, Members(r), v)
\* Nobody, corrupt or not, gets a result counted of a job that is not taken with all its shares settled.
Result(j, v) == j \in taken /\ (\A r \in Ranks : \E u \in Values : Shares(j, r, u)) /\ Settled(j, 4, Seats, v)

Say(v) == Byz # {} /\ v \notin says /\ says' = says \cup {v} /\ UNCHANGED <<runs, done, taken, refused>>

\* The header or the refusal is settled: the program takes the job if it fits, or refuses it.
Fits == Cardinality(IF Reserves THEN taken ELSE {k \in Jobs : Result(k, "good")}) < Room
CanDecide(j) == j \notin taken \cup refused /\ Header(j, "good")
Decide(j) ==
  /\ CanDecide(j)
  /\ IF runs[j] /\ Fits
     THEN taken' = taken \cup {j} /\ UNCHANGED refused
     ELSE refused' = refused \cup {j} /\ UNCHANGED taken
  /\ UNCHANGED <<runs, says, done>>

CanStep(s, j) ==
  \/ done[s][j] = 0
  \/ done[s][j] = 1 /\ Seen(j, "good")
  \/ done[s][j] = 2 /\ runs[j] /\ (WaitsTaken => j \in taken)
  \/ done[s][j] = 3 /\ j \in taken /\ \A r \in Ranks : Shares(j, r, "good")
Step(s, j) == CanStep(s, j) /\ done' = [done EXCEPT ![s][j] = @ + 1] /\ UNCHANGED <<runs, says, taken, refused>>

Next ==
  \/ \E v \in Values : Say(v)
  \/ \E j \in Jobs : Decide(j)
  \/ \E s \in Honest, j \in Jobs : Step(s, j)

TypeOK ==
  /\ runs \in [Jobs -> BOOLEAN] /\ says \subseteq Values /\ done \in [Honest -> [Jobs -> 0..4]]
  /\ taken \subseteq Jobs /\ refused \subseteq Jobs /\ taken \cap refused = {}

\* At most one value settles, and it is the honest one: of rows, of headers and refusals, of each subset's shares and of
\* results. So no job is invented, none that runs is refused on the word of corrupt seats, and none that doesn't is taken.
OneValue ==
  \A j \in Jobs :
    ~Seen(j, "bad") /\ ~Header(j, "bad") /\ ~Result(j, "bad") /\ \A r \in Ranks : ~Shares(j, r, "bad")
\* An honest seat gave its shares of job j: that is enough for the corrupt ones to decrypt it.
Given(j) == \E s \in Honest : done[s][j] >= 3
\* No more is ever decrypted than the key allows.
WithinBudget == Cardinality({j \in Jobs : Given(j)}) <= Room
\* Nothing is ever decrypted of a job that was refused.
RefusedStaysShut == \A j \in refused : ~Given(j) /\ ~Result(j, "good")

\* Liveness as an invariant, as in KeyholderLabels: every job is answered, and as many as fit by a result.
Goes == (\E j \in Jobs : CanDecide(j)) \/ \E s \in Honest, j \in Jobs : CanStep(s, j)
Running == Cardinality({j \in Jobs : runs[j]})
Progress ==
  ~Goes =>
    /\ \A j \in Jobs : j \in refused \/ Result(j, "good")
    /\ Cardinality({j \in Jobs : Result(j, "good")}) = IF Running < Room THEN Running ELSE Room
====
