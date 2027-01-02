---- MODULE HiddenNames ----
\* Names that stand without saying whose they are, as the program `groups` takes them (rust/private/groups-program/src/names.rs and stand.rs, docs/PRIVATE_COMPUTE_PHASE2-4.md §5.7).
\*
\* A person makes as many names as they like, and each comes with a proof that its person is in the log. The log sees the name, the proof's mark and its end, and never `By` or `who`: those are here so that the invariants can speak of them.
\* What has to hold all the same is what an account in the open gives: one place for each person, a bar that they can't get out of, and an end for who was taken off the log.
\*
\* Not in here: that the circuit proves what it says and that a mark tells nothing of a person (rust/zk-seat, BLAKE3), and what the time, the connection and the crowd give away (the table of §5.7).
\*
\* Without one of these an invariant fails:
\*   -scope       OneScope FALSE      each name has a mark of its own                                         OnePlace
\*   -copied      Bound FALSE         a proof holds for whoever shows it                                      OwnProof
\*   -name        ByMark FALSE        the name is barred and not the person                                   BarHolds
\*   -slips       Whose FALSE         whose a seat is, is looked up when the liar is found, not when it was given   BarHolds
\*   -endless     Ends FALSE          a proof holds for good                                                  GoesInTime
\*   -old         Newest FALSE        a proof about the log as it once was                                    GoesInTime
\*   -own         Together FALSE      each proof ends a season after it was made                              Alike
\* And with the rules as they are:
\*   -reaches     somebody lies, and is barred                                                                NobodyLied
EXTENDS Naturals

CONSTANTS Last, Season, Week, OneScope, Bound, ByMark, Whose, Ends, Newest, Together

VARIABLES
  at,
  gone,     \* when person 2 was taken off the log, or 0
  stands,   \* [name, who, until]: `who` is whose proof it is
  sits,     \* a seat of a group: the name that has it, and whose mark that was
  barred,   \* marks
  lied      \* who was found out

vars == <<at, gone, stands, sits, barred, lied>>
People == {1, 2}
Names == People \X {1, 2}
By(name) == name[1]

Mark(who, name) == IF OneScope THEN <<who, 0>> ELSE <<who, name[2]>>
End(t) ==
  IF ~Ends THEN 3 * Last
  ELSE IF Together THEN ((t + Week) \div Season + 1) * Season
  ELSE t + Season
Member(p) == p = 1 \/ gone = 0
IsBarred(who, name) == (IF ByMark THEN Mark(who, name) ELSE name) \in barred
Holds(s) == at < s.until

Init == at = 0 /\ gone = 0 /\ stands = {} /\ sits = {} /\ barred = {} /\ lied = {}

Tick == at < Last /\ at' = at + 1 /\ UNCHANGED <<gone, stands, sits, barred, lied>>
TakeOff == gone = 0 /\ at > 0 /\ gone' = at /\ UNCHANGED <<at, stands, sits, barred, lied>>

\* The last name of a person is the one that stands
Put(name, who, until) ==
  /\ ~IsBarred(who, name)
  /\ stands' = {s \in stands : s.name # name /\ Mark(s.who, s.name) # Mark(who, name)} \cup {[name |-> name, who |-> who, until |-> until]}
  /\ UNCHANGED <<at, gone, sits, barred, lied>>
\* With a name that they have already it is `prove`
Stand(name) == (Member(By(name)) \/ ~Newest) /\ Put(name, By(name), End(at))
\* Everybody reads the proofs of the others
Copy(name) == ~Bound /\ \E s \in stands : By(s.name) # By(name) /\ Put(name, s.who, s.until)
LayDown(s) == stands' = stands \ {s} /\ UNCHANGED <<at, gone, sits, barred, lied>>

Draw(s) == sits = {} /\ Holds(s) /\ sits' = {[name |-> s.name, who |-> s.who]} /\ UNCHANGED <<at, gone, stands, barred, lied>>
\* The others found out that this one lied
Found(seat) ==
  LET whose == IF Whose THEN {seat.who} ELSE {s.who : s \in {x \in stands : x.name = seat.name}}
      out == {IF ByMark THEN Mark(who, seat.name) ELSE seat.name : who \in whose}
  IN
  /\ lied' = lied \cup {By(seat.name)}
  /\ barred' = barred \cup out
  /\ stands' = {s \in stands : (IF ByMark THEN Mark(s.who, s.name) ELSE s.name) \notin out}
  /\ sits' = {}
  /\ UNCHANGED <<at, gone>>

Next ==
  \/ Tick \/ TakeOff
  \/ \E name \in Names : Stand(name) \/ Copy(name)
  \/ \E s \in stands : LayDown(s) \/ Draw(s)
  \/ \E seat \in sits : Found(seat)

TypeOK ==
  /\ at \in 0..Last /\ gone \in 0..Last /\ lied \subseteq People /\ barred \subseteq (People \X {0, 1, 2})
  /\ \A s \in stands : s.name \in Names /\ s.who \in People /\ s.until \in 0..(3 * Last)
  /\ \A seat \in sits : seat.name \in Names /\ seat.who \in People

OnePlace == \A s \in stands : \A x \in stands : By(s.name) = By(x.name) => s = x
\* So nobody can lay down another's name by standing for them either
OwnProof == \A s \in stands : s.who = By(s.name)
BarHolds == \A s \in stands : By(s.name) \notin lied
\* A season and a week at most
GoesInTime == \A s \in stands : (Holds(s) /\ gone # 0 /\ By(s.name) = 2) => at < gone + Season + Week
\* When two proofs end tells them apart only if they were made in two seasons
Alike == \A s \in stands : \A x \in stands : s.until < x.until => s.until + Season <= x.until
NobodyLied == lied = {}
====
