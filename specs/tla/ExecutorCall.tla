---- MODULE ExecutorCall ----
\* Who is drawn for a request with a drawn group, as the program `groups` goes by it (rust/private/groups-program/src/stand.rs and drawn.rs): what was settled when, and what somebody who picks after that could gain.
\* A seed puts everybody in order. So nobody may choose anything that the draw goes by once they know it: who is there, which request it is, and which seed it takes.
\*
\* Hour h has three steps. At 2h - 2 those who are there for h are counted, at 2h - 1 nobody is any more, and at 2h the seed of h opens. `fresh[h]`: somebody showed a number for it. Without one it follows from the seed before, so
\* whoever has that one has it too. An entry may carry a date one step before the time at which it is written, and the log still takes it: that is as long as it takes to be final. `Margin` says that the program reckons with it.
\*
\* `others`: something of the request is somebody else's, as data or as what comes out. With the asker's own alone they may pick a group of friends. They pay for it themselves.
\* Not in here: how likely the group is bad when nobody picks (rust/private/draw), that SHA-256 can't be guessed, and that somebody posts each hour's seed and the numbers of those who are there.
\*
\* Without one of these an invariant fails:
\*   -pool        PoolFirst FALSE     those who are there are still counted when the seed is open             PoolBlind
\*   -late        Margin FALSE        an entry counts by its date, whenever it came                           AskedBlind
\*   -known       Numbers FALSE       a seed without numbers counts                                           AskedBlind
\*   -now         OwnOnly FALSE       a group of this hour, and there are two owners                          AskedBlind
\*   -pick        FirstSeed FALSE     whoever posts the draw says by which of the seeds                       NoChoice
\*   -omit        Together FALSE      the first entry says who is there                                       NobodyLeftOut
\* And with the rules as they are:
\*   -reaches     a request of two owners does get its group                                                  NeverForOthers
EXTENDS Naturals

CONSTANTS Hours, PoolFirst, Margin, Numbers, OwnOnly, FirstSeed, Together

VARIABLES
  at,       \* the time
  fresh,    \* of each hour, whether its seed has numbers. Nobody knows it beforehand, and it changes nothing that they do
  moved,    \* hours for which somebody came or stayed away although they knew the seed
  missing,  \* hours in whose count an honest one is missing who was there
  request,  \* 0, or 1 once it is there
  next,     \* it waits for a seed after itself. Else it takes that of this hour
  others,
  dated,    \* what the request says
  blind,    \* hours whose seed nobody knew when it was written
  drawn     \* by the seed of this hour, or 0

vars == <<at, fresh, moved, missing, request, next, others, dated, blind, drawn>>
H == 1..Hours

Knows(h, t) == \A j \in 1..h : fresh[j] => t >= 2 * j

Init ==
  /\ at = 0 /\ fresh \in [H -> BOOLEAN] /\ moved = {} /\ missing = {}
  /\ request = 0 /\ next = FALSE /\ others = FALSE /\ dated = 0 /\ blind = {} /\ drawn = 0

Tick ==
  /\ at < 2 * Hours /\ at' = at + 1
  \* Until the count ends whoever was left out is brought by somebody else
  /\ missing' = IF Together THEN {h \in missing : 2 * h - 2 # at} ELSE missing
  /\ UNCHANGED <<fresh, moved, request, next, others, dated, blind, drawn>>

\* What is written at `at` and dated `d` counts for hour h
InTime(d, h) == IF Margin THEN d <= 2 * h - 2 ELSE d <= 2 * h - 1
Counts(h) == (\E d \in 0..at : at <= d + 1 /\ d >= 2 * h - 2 /\ InTime(d, h)) \/ (~PoolFirst /\ at = 2 * h)
Move(h) ==
  /\ Counts(h) /\ Knows(h, at) /\ h \notin moved
  /\ moved' = moved \cup {h}
  /\ UNCHANGED <<at, fresh, missing, request, next, others, dated, blind, drawn>>
Omit(h) ==
  /\ at = 2 * h - 2 /\ h \notin missing
  /\ missing' = missing \cup {h}
  /\ UNCHANGED <<at, fresh, moved, request, next, others, dated, blind, drawn>>

Ask(d, n, o) ==
  /\ request = 0 /\ d <= at /\ at <= d + 1
  /\ (~n /\ o) => ~OwnOnly
  /\ request' = 1 /\ next' = n /\ others' = o /\ dated' = d
  /\ blind' = {h \in H : ~Knows(h, at)}
  /\ UNCHANGED <<at, fresh, moved, missing, drawn>>

Usable(h) == at >= 2 * h /\ (Numbers => fresh[h])
May(h) ==
  IF next THEN Usable(h) /\ InTime(dated, h) /\ (FirstSeed => \A j \in 1..(h - 1) : ~(Usable(j) /\ InTime(dated, j)))
  ELSE Usable(h) /\ at < 2 * h + 2
Draw(h) ==
  /\ request = 1 /\ drawn = 0 /\ May(h)
  /\ drawn' = h
  /\ UNCHANGED <<at, fresh, moved, missing, request, next, others, dated, blind>>

Next ==
  \/ Tick
  \/ \E h \in H : Move(h) \/ Omit(h) \/ Draw(h)
  \/ \E d \in 0..at : \E n \in BOOLEAN : \E o \in BOOLEAN : Ask(d, n, o)

TypeOK ==
  /\ at \in 0..(2 * Hours) /\ fresh \in [H -> BOOLEAN] /\ moved \subseteq H /\ missing \subseteq H /\ request \in {0, 1} /\ next \in BOOLEAN /\ others \in BOOLEAN
  /\ dated \in 0..at /\ blind \subseteq H /\ drawn \in 0..Hours

\* Nobody came or stayed away because of where the seed puts them.
PoolBlind == drawn # 0 => drawn \notin moved
\* And nobody made a request with others' data fit a seed.
AskedBlind == (drawn # 0 /\ others) => drawn \in blind
\* There is one seed that it can be drawn by, whoever posts that.
NoChoice == next => \A h \in H : \A j \in H : (May(h) /\ May(j)) => h = j
NobodyLeftOut == drawn # 0 => drawn \notin missing
NeverForOthers == ~(drawn # 0 /\ others)
====
