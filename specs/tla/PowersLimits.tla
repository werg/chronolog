---- MODULE PowersLimits ----
\* Bounded model of docs/POWERS.md, section 7: limits that count up a line, in one history.
\* Entries 1..Last stand in the order of their dates and arrive in any order. Whoever holds some of them remembers for each what
\* came of it and which counts it looked at. If one arrives late, those after it are judged again only if a count that
\* they looked at is another one now.
\*
\* Powers: ann has P, 2 uses in all. bob has L, lent from P, 1 use in each period (entries 1 and 2, 3 and 4), and M, given
\* apart, 1 use in all. From some entry on Q stands in the place of P (`instead`), with the same limit. bob's entries take L
\* first and then M, as the ids say.
\* Entries: ann's or bob's, whose command counts (ok) or doesn't (no), or bob's in a domain that begins below (x).
\*
\* Guards, each left out by one configuration that must violate the invariant beside it:
\*   Records      -record    the looks at counts aren't remembered                            CountIsOfTheSet
\*   UpTheLine    -line      a use counts on the last power alone. A part that is split off a
\*                           limited power is the same                                       NeverMoreThanTheLimit
\*   OnlyHere     -below     a domain that begins below counts for itself                     NeverMoreThanTheLimit
\*   CountMoves   -fresh     `instead` starts the count again                                 NeverMoreThanTheLimit
\*   GivesBack    -back      what didn't count isn't given back                               RefusedOnlyWhenUsedUp
\*   TriedCosts   -free      a try that didn't count is free with `per` too                   TriesAreBounded
\*
\* Left out: limits by person or key, amounts, several limits of one power, several commands in one entry, entries that name
\* their power, and the time at which a change of the rights holds, which is the same for all here. Last bounds the entries.
EXTENDS Naturals, FiniteSets

CONSTANTS Last, Kinds, Records, UpTheLine, OnlyHere, CountMoves, GivesBack, TriedCosts

Ids == 1..Last
VARIABLES
  kind,   \* what each entry is
  moved,  \* the last entry before Q takes the place of P
  have,   \* the entries that arrived
  mem     \* what is remembered of each
vars == <<kind, moved, have, mem>>

Absent == [pick |-> "absent", ok |-> FALSE, spent |-> {}, looked |-> {}]
Bob(i) == kind[i] \in {"bob.ok", "bob.no", "bob.x"}
Works(i) == kind[i] \in {"ann.ok", "bob.ok", "bob.x"}
Period(i) == IF i <= 2 THEN 1 ELSE 2
Limit(p) == IF p \in {"P", "Q"} THEN 2 ELSE 1
Top(i) == IF i <= moved THEN "P" ELSE "Q"
Line(p, i) == IF p = "L" THEN {"L", Top(i)} ELSE {p}
Counting(p, i) == IF UpTheLine THEN Line(p, i) ELSE {p}

\* What p has been used for before entry i
Count(p, m, i) ==
  Cardinality({j \in 1..(i - 1) :
    /\ p \in m[j].spent \/ (p = "Q" /\ CountMoves /\ "P" \in m[j].spent)
    /\ p = "L" => Period(j) = Period(i)
    /\ OnlyHere \/ ((kind[j] = "bob.x") <=> (kind[i] = "bob.x"))})
Room(p, m, i) == \A q \in Counting(p, i) : Count(q, m, i) < Limit(q)

Judge(m, i) ==
  LET first == IF Bob(i) THEN "L" ELSE Top(i)
      nothing == OnlyHere /\ kind[i] = "bob.x"
      pick == IF nothing THEN "none" ELSE IF Room(first, m, i) THEN first ELSE IF Bob(i) /\ Room("M", m, i) THEN "M" ELSE "none"
      seen == IF nothing THEN {} ELSE Counting(first, i) \cup (IF Bob(i) /\ pick # first THEN {"M"} ELSE {})
      line == IF pick = "none" THEN {} ELSE Counting(pick, i)
  IN [pick |-> pick, ok |-> pick # "none" /\ Works(i),
      spent |-> IF Works(i) THEN line ELSE IF ~TriedCosts THEN {} ELSE IF GivesBack THEN line \cap {"L"} ELSE line,
      looked |-> IF Records THEN {<<q, Count(q, m, i)>> : q \in seen} ELSE {}]
Same(m, i) == \A l \in m[i].looked : Count(l[1], m, i) = l[2]

\* Entry new arrived: from it on each is looked at once, in order
RECURSIVE Again(_, _, _)
Again(m, i, new) ==
  IF i > Last THEN m
  ELSE Again(IF i = new \/ (i \in have /\ ~Same(m, i)) THEN [m EXCEPT ![i] = Judge(m, i)] ELSE m, i + 1, new)
\* All of them from the start
RECURSIVE Whole(_, _)
Whole(m, i) == IF i > Last THEN m ELSE Whole(IF i \in have THEN [m EXCEPT ![i] = Judge(m, i)] ELSE m, i + 1)
Empty == [i \in Ids |-> Absent]

Init ==
  /\ kind \in [Ids -> Kinds]
  /\ moved \in 0..Last
  /\ have = {}
  /\ mem = Empty
Arrive(i) ==
  /\ i \notin have
  /\ have' = have \cup {i}
  /\ mem' = Again(mem, i, i)
  /\ UNCHANGED <<kind, moved>>
Next == \E i \in Ids : Arrive(i)

\* What is remembered is what the entries give, in whatever order they came
CountIsOfTheSet == mem = Whole(Empty, 1)
\* Counted again from what came of the entries, for each power with all that is lent from it
Done(p, S) == Cardinality({i \in S \cap have : mem[i].ok /\ p \in Line(mem[i].pick, i)})
NeverMoreThanTheLimit ==
  /\ Done("P", Ids) + Done("Q", Ids) <= 2
  /\ Done("M", Ids) <= 1
  /\ \A t \in {1, 2} : Done("L", {i \in Ids : Period(i) = t}) <= 1
\* Whoever is refused at home had nothing left. What was tried without success counts on L alone
Tried(i) == \E j \in have : j < i /\ Period(j) = Period(i) /\ mem[j].pick = "L"
RefusedOnlyWhenUsedUp == \A i \in have : (mem[i].pick = "none" /\ kind[i] # "bob.x") =>
  LET before == 1..(i - 1)
      empty == Done("P", before) + Done("Q", before) >= 2
  IN IF Bob(i) THEN (empty \/ Tried(i)) /\ Done("M", before) >= 1 ELSE empty
TriesAreBounded == \A t \in {1, 2} : Cardinality({i \in have : Period(i) = t /\ mem[i].pick = "L"}) <= 1
====
