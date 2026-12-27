---- MODULE ProgramNotice ----
\* Bounded model of the notice that stands in a row of the table of programs, and that the runner holds:
\*
\*     root / guild / deal / part
\*
\* Whoever is above may do everything here, at any time: rules that ask for nothing are the worst case. So the guild's program
\* makes no difference, and of the root's only the quick way to another is here. A change of a row
\* first stands there with the time from which it holds (`next`), at least the notice in force after it was announced. The end of a topic
\* and another state of it wait for the longest notice of all below it. A longer notice holds at once. The signers'
\* step exchanges the root's program at once, and nothing else. `part` is a name inside the deal: what stands there is the
\* deal's, until a topic begins there.
\*
\* A topic that begins where something of the deal stands takes that over, so it waits for the deal's notice too.
\* Else the deal would lose its part at once: no row changes, a new one is written.
\* This describes the runner to come, not the code of today.
EXTENDS Naturals, FiniteSets

CONSTANTS End, Longest

Topics == {"root", "guild", "deal"}
Rank(t) == IF t = "root" THEN 0 ELSE IF t = "guild" THEN 1 ELSE 2
Below(t) == {u \in Topics : Rank(u) > Rank(t)}
Notices == 0..Longest
None == [what |-> "-", from |-> 0]
\* What a row can be changed to. "n0", "n1": a shorter notice. "part": a topic begins inside this one
Whats == {"other", "back", "end", "part"} \cup {"n0", "n1"}
Number(w) == IF w = "n0" THEN 0 ELSE 1

VARIABLES
  now,
  row,    \* The program and what the state is, its notice, whether it is there, whether its part is its own, what comes next
  seen,   \* When what stands next was announced as it is, and which notice the deal had then
  sudden  \* Whether the deal changed otherwise than announced, or sooner than its notice

vars == <<now, row, seen, sudden>>

Max(S) == CHOOSE n \in S : \A m \in S : m <= n
\* How long a change waits. The end, and going back, reach all below
Waits(t, w) ==
  IF w \in {"end", "back"} THEN Max({row[u].notice : u \in {v \in {t} \cup Below(t) : row[v].on}})
  ELSE row[t].notice

Init ==
  /\ now = 0
  /\ row \in {[t \in Topics |-> [prog |-> "agreed", notice |-> IF t = "deal" THEN d ELSE 0, on |-> TRUE, whole |-> TRUE, next |-> None]] : d \in Notices}
  /\ seen = [t \in Topics |-> [what |-> "-", at |-> 0, notice |-> 0]]
  /\ sudden = FALSE

\* What people see at the deal, besides what is announced
Deal(r) == <<r["deal"].prog, r["deal"].on, r["deal"].whole>>
Shorter(r) == r["deal"].on /\ r["deal"].notice < row["deal"].notice

\* Another announcement takes the place of the one before and begins the time anew
Announce(t, w, from) ==
  /\ row[t].on
  /\ t # "root" /\ (t = "guild" => w # "other")
  /\ w \in {"n0", "n1"} => Number(w) < row[t].notice
  /\ w = "other" => row[t].prog # "other"
  /\ w = "part" => t = "deal" /\ row[t].whole
  /\ from >= now + Waits(t, w)
  /\ row' = [row EXCEPT ![t].next = [what |-> w, from |-> from]]
  /\ seen' = [seen EXCEPT ![t] = [what |-> w, at |-> now, notice |-> row["deal"].notice]]
  /\ UNCHANGED <<now, sudden>>
TakeBack(t) ==
  /\ row[t].next # None
  /\ row' = [row EXCEPT ![t].next = None]
  /\ seen' = [seen EXCEPT ![t].what = "-"]
  /\ UNCHANGED <<now, sudden>>
Longer(t, n) ==
  /\ row[t].on
  /\ n > row[t].notice
  /\ row' = [row EXCEPT ![t].notice = n]
  /\ UNCHANGED <<now, seen, sudden>>

After(t, w) ==
  CASE w = "other" -> [row EXCEPT ![t].prog = "other", ![t].next = None]
    [] w = "part" -> [row EXCEPT ![t].whole = FALSE, ![t].next = None]
    [] w \in {"n0", "n1"} -> [row EXCEPT ![t].notice = Number(w), ![t].next = None]
    [] w = "end" -> [u \in Topics |-> IF u \in {t} \cup Below(t) THEN [row[u] EXCEPT !.on = FALSE, !.notice = 0, !.next = None] ELSE row[u]]
    \* Another state of a topic: its own row stays, and all below is as it was at some time. What ended stays so
    [] w = "back" -> [u \in Topics |-> IF u = t THEN [row[u] EXCEPT !.prog = IF t = "deal" THEN "earlier" ELSE @, !.next = None]
                                       ELSE IF u \in Below(t) /\ row[u].on THEN [row[u] EXCEPT !.prog = "earlier", !.next = None] ELSE row[u]]
Clear(r) == [t \in Topics |-> IF r[t].next = None THEN [seen[t] EXCEPT !.what = "-"] ELSE seen[t]]
Hold(t) ==
  /\ row[t].next # None
  /\ row[t].next.from <= now
  /\ LET w == row[t].next.what
         r == After(t, w)
     IN /\ row' = r
        /\ sudden' = (sudden \/ ((Deal(r) # Deal(row) \/ Shorter(r)) /\ (seen[t].what # w \/ now < seen[t].at + seen[t].notice)))
        /\ seen' = Clear(r)
  /\ UNCHANGED now

Step ==
  /\ row' = [row EXCEPT !["root"].prog = IF @ = "agreed" THEN "other" ELSE "agreed", !["root"].next = None]
  /\ seen' = Clear(row')
  /\ sudden' = (sudden \/ Deal(row') # Deal(row) \/ Shorter(row'))
  /\ UNCHANGED now

\* A change is in place at its time
Tick ==
  /\ now < End
  /\ \A t \in Topics : row[t].next # None => row[t].next.from > now
  /\ now' = now + 1
  /\ UNCHANGED <<row, seen, sudden>>

Next ==
  \/ \E t \in Topics : \/ \E w \in Whats, from \in 0..End : Announce(t, w, from)
                       \/ TakeBack(t)
                       \/ \E n \in Notices : Longer(t, n)
                       \/ Hold(t)
  \/ Step
  \/ Tick

\* (1) Whoever is above, and whatever they do: the deal's program, state, end, part and shorter notice come as they were announced,
\*     and no sooner than the notice that the deal had when they were
NothingSudden == ~sudden
\* (2) What stands next stands there with its time, and nobody swaps it for another without beginning anew
AsAnnounced == \A t \in Topics : row[t].next # None => seen[t].what = row[t].next.what /\ (t = "deal" => row[t].next.from >= seen[t].at + seen[t].notice)
====
