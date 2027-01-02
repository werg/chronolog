---- MODULE GroupLife ----
\* A run that is split among three named seats, as the program `groups` folds it (rust/private/groups-program) and as honest seats go by it: who can ever read the input, and which outputs come out.
\* Seat p has parts p and p + 1 of each dealing (after 3 comes 1), and of each output. Two seats have all three parts. Places 1, 2 and 3 are those of the group, and person 4 wasn't asked for. What is known of an output is no more than
\* whether it is the right one (1) or one that somebody spoiled (2).
\*
\* A seat says done with the hashes of all three sealed outputs, as it heard them from the others. A bad seat can tell each honest one another hash of its own. So for each output there are two words: with the one or with the other.
\* An honest seat gives out what it has if the hash in its own place is the one that was agreed on, whichever of the two words that is (`giveSplitOutput` of packages/derivations/src/split).
\*
\* `Bad` work together, with the asker too, keep every part they ever had and say anything or nothing. That a seat erases is asked of nobody: that is why only one of the three may be bad. Time may run out at any moment.
\* The owner may deal other data with each try. Dealing ahead isn't told apart from dealing when the try begins: what counts is which keys serve for what.
\*
\* Not in here: that fewer than three parts say nothing (rust/private/shares), that the engine finds what was spoiled (rust/private/engine), and entries that come before the log is final: an honest seat waits for that. Seats that are
\* replaced within a group, with a resharing, and the pair in dispute are those of drawn groups (GroupKept). Among three named there is neither, and without `NoSwap` and `SameGroup` one sees why.
\*
\* Without one of these an invariant fails:
\*   -reused      FreshKeys FALSE     the keys of the first dealing serve for the next                           Hidden
\*   -weaker      SameGroup FALSE     a redo may have another in a seat                                          Hidden
\*   -swap        NoSwap FALSE        somebody takes over a seat, with its parts of the same dealing             Hidden
\*   -unchecked   Checks FALSE        a seat says done without its checks                                        RightOrNothing
\*   -early       WaitsForDone FALSE  a seat gives out its part after its own check, and not once the try is done     OneOutput
\*   -after       DoneStays FALSE     a try that is done can still fail                                          OneOutput
\*   -one         TwoAgree FALSE      done by one seat's word                                                    HonestBehindDone
\*   -framed      BothMiss FALSE      a seat is named as gone by one other                                       NobodyFramed
\*   -endless     Counts FALSE        there is always another try                                                FewTries
\* And with the rules as they are:
\*   -two         two of the three are bad: what a person is told before they ask                                Hidden
\*   -reaches     a redo does come to its output, so that the others don't hold for want of runs                 OnlyFirst
EXTENDS Naturals, FiniteSets

CONSTANTS Bad, Redos, Most, FreshKeys, SameGroup, NoSwap, Checks, WaitsForDone, DoneStays, TwoAgree, BothMiss, Counts

VARIABLES
  try,      \* which one runs
  state,    \* of this try: "waiting" for the dealing, "running", "late", "failed", "done"
  group,    \* 0: the one that was asked for. 1: with 4 in place 2
  dealt,    \* <<k, v, g>>: data v was dealt with the keys k to group g
  spoiled,  \* somebody cheated in this try, and all checks will find it
  words,    \* what each place said of it: 0 nothing, 1 and 2 done with that output, 4 and 5 the same with the other hash of a bad seat, 3 failed, 10 + q that q is gone
  opened    \* <<a, v>>: an honest seat gave out its part of output v of try a

vars == <<try, state, group, dealt, spoiled, words, opened>>

Places == {1, 2, 3}
After(p) == IF p = 3 THEN 1 ELSE p + 1
Sits(g, p) == IF g = 1 /\ p = 2 THEN 4 ELSE p
IsBad(p) == Sits(group, p) \in Bad
Done == {1, 2, 4, 5}
IsNo(x) == x = 3 \/ x > 10
Output == IF spoiled THEN 2 ELSE 1
Told(v) == {v, v + 3}

Init ==
  /\ try = 0 /\ state = "waiting" /\ group = 0 /\ dealt = {} /\ spoiled = FALSE
  /\ words = [p \in Places |-> 0] /\ opened = {}

Deal(v) ==
  /\ state = "waiting"
  /\ state' = "running"
  /\ dealt' = dealt \cup {<<IF FreshKeys THEN try ELSE 0, v, group>>}
  /\ UNCHANGED <<try, group, spoiled, words, opened>>
Swap(v) ==
  /\ ~NoSwap /\ state = "running" /\ group = 0
  /\ <<IF FreshKeys THEN try ELSE 0, v, 0>> \in dealt
  /\ group' = 1 /\ dealt' = dealt \cup {<<IF FreshKeys THEN try ELSE 0, v, 1>>}
  /\ UNCHANGED <<try, state, spoiled, words, opened>>
\* Before the first honest seat has checked
Spoil ==
  /\ state = "running" /\ ~spoiled /\ \E p \in Places : IsBad(p)
  /\ \A p \in Places : ~IsBad(p) => words[p] = 0
  /\ spoiled' = TRUE
  /\ UNCHANGED <<try, state, group, dealt, words, opened>>
Expire ==
  /\ state \in {"waiting", "running"} /\ state' = "late"
  /\ UNCHANGED <<try, group, dealt, spoiled, words, opened>>

\* ---- What the program takes ----

Agreed(w, x) ==
  IF TwoAgree THEN \E p \in Places : \E q \in Places : p # q /\ w[p] = x /\ w[q] = x
  ELSE \E p \in Places : w[p] = x
Becomes(w) ==
  IF state = "done" THEN "failed"
  ELSE IF \E x \in Done : Agreed(w, x) THEN "done"
  ELSE IF \E p \in Places : IsNo(w[p]) THEN "failed"
  ELSE state
Say(p, x) ==
  /\ words[p] = 0
  /\ \/ state = "running"
     \/ IsNo(x) /\ state \in {"waiting", "late", "failed"}
     \/ IsNo(x) /\ state = "done" /\ ~DoneStays
  /\ words' = [words EXCEPT ![p] = x]
  /\ state' = Becomes([words EXCEPT ![p] = x])
  /\ UNCHANGED <<try, group, dealt, spoiled, opened>>
Again ==
  /\ state \in {"late", "failed"} /\ try < Most /\ (Counts => try < Redos)
  /\ try' = try + 1 /\ state' = "waiting" /\ spoiled' = FALSE /\ words' = [p \in Places |-> 0]
  /\ \/ group' = group
     \/ ~SameGroup /\ group' = 1
  /\ UNCHANGED <<dealt, opened>>

\* ---- What seats say ----

HonestSays(p) ==
  /\ ~IsBad(p)
  /\ \/ state = "running" /\ (Checks => ~spoiled) /\ \E x \in Told(Output) : Say(p, x)
     \/ spoiled /\ Say(p, 3)
     \/ \E q \in Places : IsBad(q) /\ Say(p, 10 + q)
BadSays(p) == IsBad(p) /\ \E x \in Done \cup {3} \cup {10 + q : q \in Places \ {p}} : Say(p, x)

\* An honest seat gives its part of what it worked out itself, if that is what was agreed on
Open(p) ==
  /\ ~IsBad(p)
  /\ IF WaitsForDone THEN state = "done" /\ (\E x \in Told(Output) : Agreed(words, x)) /\ (Checks => ~spoiled) ELSE words[p] \in Told(Output)
  /\ opened' = opened \cup {<<try, Output>>}
  /\ UNCHANGED <<try, state, group, dealt, spoiled, words>>

Next ==
  \/ Spoil \/ Expire \/ Again
  \/ \E v \in {0, 1} : Deal(v) \/ Swap(v)
  \/ \E p \in Places : HonestSays(p) \/ BadSays(p) \/ Open(p)

TypeOK ==
  /\ try \in 0..Most /\ state \in {"waiting", "running", "late", "failed", "done"} /\ group \in {0, 1} /\ spoiled \in BOOLEAN
  /\ \A p \in Places : words[p] \in {0, 3, 11, 12, 13} \cup Done
  /\ \A d \in dealt : d[1] \in 0..Most /\ d[2] \in {0, 1} /\ d[3] \in {0, 1}
  /\ \A o \in opened : o[1] \in 0..try /\ o[2] \in {1, 2}

\* The bad ones have part q of what was dealt with the keys k.
Have(k, q) == \E d \in dealt : d[1] = k /\ \E p \in Places : Sits(d[3], p) \in Bad /\ (q = p \/ q = After(p))
\* They never have all parts of one dealing. And part 3 is what the two drawn ones leave of the data: with the same keys for other data it shows how the two differ.
Hidden ==
  /\ \A d \in dealt : ~(\A q \in Places : Have(d[1], q))
  /\ \A d \in dealt : \A e \in dealt : (d[1] = e[1] /\ d[2] # e[2]) => ~Have(d[1], 3)
\* Whoever gets what comes out has it of one try at most. An honest seat's part and a bad one's are all three, so one that is given out counts.
OneOutput == \A o \in opened : \A q \in opened : o[1] = q[1]
\* And nothing that was spoiled.
RightOrNothing == \A o \in opened : o[2] = 1
HonestBehindDone == state = "done" => \E p \in Places : ~IsBad(p) /\ words[p] \in Done /\ Agreed(words, words[p])
Missed(q) ==
  IF BothMiss THEN \A p \in Places : p # q => words[p] = 10 + q
  ELSE \E p \in Places : words[p] = 10 + q
NobodyFramed == \A q \in Places : Missed(q) => IsBad(q)
FewTries == try <= Redos
OnlyFirst == \A o \in opened : o[1] = 0
====
