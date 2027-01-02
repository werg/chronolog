---- MODULE HiddenAsks ----
\* Who asks without saying who they are, by a pass (rust/private/groups-program/src/names.rs, docs/PRIVATE_COMPUTE_PHASE2-4.md §5.7). Each person has so many passes a day, and each has a mark of its own. Keys cost nothing, so the program
\* can't count by them, and it may not see that two requests are of one person, so it can't count by that either.
\*
\* `seen` is all that the log keeps of who asked: the marks. `asked` is the truth, for the invariants. That nobody can tell from a mark whose it is, is BLAKE3's.
\*
\* Without one of these an invariant fails:
\*   -again       Kept FALSE          a pass isn't kept                                                       FewADay
\*   -hasty       Yesterday FALSE     those of yesterday go at midnight, and an entry may come with a date just before it       FewADay
\*   -any         Few FALSE           any number of them                                                      FewADay
\*   -linked      Apart FALSE         all passes of a day have one scope, and the program counts them         NobodyLinked
\* And with the rules as they are:
\*   -reaches     a person uses all passes of a day                                                           NeverAll
EXTENDS Naturals, FiniteSets

CONSTANTS Days, Passes, Kept, Yesterday, Few, Apart

VARIABLES
  day,
  seen,     \* marks that the program has: [who, day, which]
  asked,    \* [who, day, which, n]: the n-th request
  linked    \* somebody saw two requests with one mark

vars == <<day, seen, asked, linked>>
People == {1, 2}
Most == Passes + 1

Init == day = 1 /\ seen = {} /\ asked = {} /\ linked = FALSE
Midnight == day < Days /\ day' = day + 1 /\ UNCHANGED <<seen, asked, linked>>

Mark(p, d, which) == [who |-> p, day |-> d, which |-> IF Apart THEN which ELSE 1]
Of(p, d) == {a \in asked : a.who = p /\ a.day = d}
\* `d` is the date of the entry. One from just before midnight may come after it
Ask(p, which, d) ==
  LET mark == Mark(p, d, which) IN
  /\ d \in {day, day - 1} /\ d > 0
  /\ Few => which <= Passes
  /\ IF Apart THEN mark \notin seen ELSE Cardinality(Of(p, d)) < Passes
  \* So that the model ends
  /\ Cardinality(Of(p, d)) < Most
  /\ asked' = asked \cup {[who |-> p, day |-> d, which |-> which, n |-> Cardinality(Of(p, d)) + 1]}
  /\ linked' = (linked \/ (~Apart /\ mark \in seen))
  /\ seen' = {m \in seen : m.day >= (IF Yesterday THEN d - 1 ELSE d)} \cup (IF Kept THEN {mark} ELSE {})
  /\ UNCHANGED day

Next == Midnight \/ \E p \in People : \E which \in 1..Most : \E d \in 1..Days : Ask(p, which, d)

TypeOK == day \in 1..Days /\ linked \in BOOLEAN /\ Cardinality(seen) <= 2 * Days * Most /\ Cardinality(asked) <= 2 * Days * Most
FewADay == \A p \in People : \A d \in 1..Days : Cardinality(Of(p, d)) <= Passes
NobodyLinked == ~linked
NeverAll == \A p \in People : \A d \in 1..Days : Cardinality(Of(p, d)) < Passes
====
