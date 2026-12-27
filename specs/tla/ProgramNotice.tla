---- MODULE ProgramNotice ----
\* Bounded model of the notice that stands in a row of the table of programs, and that the runner holds:
\*
\*     root / guild / deal
\*
\* Whoever is above may do everything here, at any time: rules that ask for nothing are the worst case. So the guild's program
\* makes no difference, and of the root's only the quick way to another is here. A change of a row
\* first stands there with the time from which it holds (`next`), at least the notice in force after it was announced.
\* A longer notice holds at once. The signers' step exchanges the root's program at once, and nothing else.
\*
\* THE NOTICE IN FORCE is the smallest of those on the way from below the root (`InForce`). The end of a topic, and another state of it,
\* take along all below, whose rows the runner doesn't look for. So nobody can promise more than what stands above it does: then the topic's
\* own notice is enough for all of them, also after a topic above made its own shorter.
\*
\* Not in it: a topic that begins where the deal keeps something. The runner refuses it, or the deal would lose that at once without a change of its row.
\* This describes the runner to come, not the code of today.
EXTENDS Naturals, FiniteSets

CONSTANTS End, Longest

Topics == {"root", "guild", "deal"}
Rank(t) == IF t = "root" THEN 0 ELSE IF t = "guild" THEN 1 ELSE 2
Below(t) == {u \in Topics : Rank(u) > Rank(t)}
Notices == 0..Longest
None == [what |-> "-", from |-> 0]
\* What a row can be changed to. "n0", "n1": a shorter notice
Whats == {"other", "back", "end"} \cup {"n0", "n1"}
Number(w) == IF w = "n0" THEN 0 ELSE 1

VARIABLES
  now,
  row,    \* The program and what the state is, its notice, whether it is there, what comes next
  seen,   \* When what stands next was announced as it is, and which notice the deal had then
  sudden  \* Whether the deal changed otherwise than announced, or sooner than its notice

vars == <<now, row, seen, sudden>>

Min(S) == CHOOSE n \in S : \A m \in S : n <= m
OnTheWay(t) == IF t = "root" THEN {"root"} ELSE {u \in Topics \ {"root"} : Rank(u) <= Rank(t)}
InForce(r, t) == Min({r[u].notice : u \in OnTheWay(t)})

Init ==
  /\ now = 0
  /\ row \in {[t \in Topics |-> [prog |-> "agreed", notice |-> IF t = "deal" THEN d ELSE IF t = "guild" THEN g ELSE 0, on |-> TRUE, next |-> None]] : d \in Notices, g \in Notices}
  /\ seen = [t \in Topics |-> [what |-> "-", at |-> 0, notice |-> 0]]
  /\ sudden = FALSE

\* What people see at the deal, besides what is announced
Deal(r) == <<r["deal"].prog, r["deal"].on>>
Shorter(r) == r["deal"].on /\ InForce(r, "deal") < InForce(row, "deal")

\* Another announcement takes the place of the one before and begins the time anew
Announce(t, w, from) ==
  /\ row[t].on
  /\ t # "root" /\ (t = "guild" => w # "other")
  /\ w \in {"n0", "n1"} => Number(w) < row[t].notice
  /\ w = "other" => row[t].prog # "other"
  /\ from >= now + InForce(row, t)
  /\ row' = [row EXCEPT ![t].next = [what |-> w, from |-> from]]
  /\ seen' = [seen EXCEPT ![t] = [what |-> w, at |-> now, notice |-> InForce(row, "deal")]]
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

\* (1) Whoever is above, and whatever they do: the deal's program, state, end and shorter notice come as they were announced,
\*     and no sooner than the notice that the deal had when they were
NothingSudden == ~sudden
\* (2) What stands next stands there with its time, and nobody swaps it for another without beginning anew
AsAnnounced == \A t \in Topics : row[t].next # None => seen[t].what = row[t].next.what /\ (t = "deal" => row[t].next.from >= seen[t].at + seen[t].notice)
====
