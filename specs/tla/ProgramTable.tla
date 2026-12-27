---- MODULE ProgramTable ----
\* Bounded model of who changes which program runs where, and of a change that takes a vote. The notice
\* is the runner's and has a model of its own (ProgramNotice).
\*
\*     root / ledger / guild / deal / part
\*
\* A topic's row (program, state, end) stands in the topic's own tree, where only the runner writes. So there is no second
\* table: no row there means that nothing began ("free"), and one that ended stays.
\* It is changed by a topic above it, by its rights, and the root's program by a step
\* of the log's signers. One condition says: whoever changes the deal needs two thirds of the members. It stands in the
\* state of the root, the ledger or the guild (`holder`), and that program asks for it. A program that was exchanged for a
\* bad one asks for nothing. `part` is a name inside the deal: what stands there is the deal's, until a topic begins there.
\*
\* The deal may be irreplaceable: then no row gives anybody `replace` there (`gives`), and nothing changes it until the
\* rules above were changed, by vote or by the signers' step, in an earlier entry.
\*
\* What the condition needs. Without each of these TLC finds a detour around the vote, of one or two changes:
\* (A) It holds for all that changes the deal: another program, going back, the end, and a topic that begins where
\*     something of the deal stands.
\* (B) It is asked for changes above the place too: to end a topic above, or have it go back, takes the deal along; and to
\*     exchange the program that asks, or one above that, leaves nobody who asks.
\* (C) Who is asked is protected by the same condition: to let people into the set that votes, or take some out.
\* (D) A state that goes back to a time before a topic began leaves that topic's row, as ended. Were it gone with the state,
\*     the name could be given again.
\* (E) Where no row gives `replace`, nobody ends a topic above or has it go back either, before the rules are changed.
\*
\* THE SIGNERS' STEP TAKES NO VOTE of those below, and that is meant. A condition is a rule of the program above, and goes when
\* that is exchanged. A topic controls everything below it, and the signers are how the root decides. So after a step
\* nothing is promised here any more. What the deal still has is its notice, which the runner holds: see ProgramNotice,
\* where the step is made at any time and those above may do everything.
\* This describes the runner to come, not the code of today.
EXTENDS Naturals, FiniteSets

VARIABLES
  holder,  \* In whose state the condition stands
  asks,    \* Whether it still stands there
  row,     \* At each name: nothing yet ("free"), the program that was agreed on ("good"), another ("bad"), or "ended"
  used,    \* Names that were given. Nothing asks for it: it only shows whether the rows say as much
  twice,   \* Whether one was given again
  crowd,   \* Whether one admin changed the set that votes, so that those of their choice are two thirds
  plan,    \* The change that was voted for last, and whether those who were members before made it pass
  above,   \* Whether each row was changed only by a topic above it, and the root's by the signers
  over,    \* Whether the members agreed to a change above the deal, or the signers made their step. Then the condition promises nothing
           \* any more, and everybody may do everything
  gives,   \* Whether a row gives somebody `replace` at the deal
  fresh,   \* Whether the rules above were changed in this entry. It is judged by those from before it
  since,   \* Since when the deal may change: never (0), in this entry (1), before it (2)
  early,   \* Whether it changed before that
  detour   \* Whether the deal was changed without a vote

vars == <<holder, asks, row, used, twice, crowd, plan, above, over, gives, fresh, since, early, detour>>

Topics == {"root", "ledger", "guild", "deal", "part"}
Rank(t) == IF t = "root" THEN 0 ELSE IF t = "ledger" THEN 1 ELSE IF t = "guild" THEN 2 ELSE IF t = "deal" THEN 3 ELSE 4
Above(t) == {u \in Topics : Rank(u) < Rank(t)}
Below(t) == {u \in Topics : Rank(u) > Rank(t)}
On(t) == row[t] \in {"good", "bad"}

NoPlan == [what |-> "-", to |-> "-", members |-> FALSE]
Changes == {<<w, t>> : w \in {"replace", "back", "end"}, t \in {"ledger", "guild", "deal", "part"}} \cup
           {<<"begin", "part">>, <<"lift", "-">>, <<"enter", "-">>, <<"give", "-">>}

Init ==
  /\ holder \in {"root", "ledger", "guild"}
  /\ asks = TRUE
  /\ row = [t \in Topics |-> IF t = "part" THEN "free" ELSE "good"]
  /\ used = {"root", "ledger", "guild", "deal"}
  /\ twice = FALSE
  /\ crowd = FALSE
  /\ plan = NoPlan
  /\ above = TRUE
  /\ over = FALSE
  /\ gives \in BOOLEAN
  /\ fresh = FALSE
  /\ since = IF gives THEN 2 ELSE 0
  /\ early = FALSE
  /\ detour = FALSE

\* (A) and (B): which changes the condition is about
AtOrAbove(t) == t = holder \/ t \in Above(holder)
Touches(c) ==
  CASE c[1] = "replace" -> c[2] \in {"deal", "part"} \/ AtOrAbove(c[2])
    [] c[1] \in {"back", "end"} -> TRUE
    [] c[1] \in {"begin", "lift", "enter", "give"} -> TRUE
\* A vote for one change, exactly: of the members, or of those whom one admin chose. One that nobody uses
\* makes no difference, so the next vote waits until this one is used
Vote(c, members) ==
  /\ plan = NoPlan
  /\ ~over
  /\ Touches(c)
  /\ members \/ crowd
  /\ plan' = [what |-> c[1], to |-> c[2], members |-> members]
  /\ UNCHANGED <<holder, asks, row, used, twice, crowd, above, over, gives, fresh, since, early, detour>>
Passes(c) == plan.what = c[1] /\ plan.to = c[2]
\* What the members of before agreed to
Voted(c) == Passes(c) /\ plan.members

\* Who asks for it: its holder, or for a change at the holder or above it the next topic above that row
Next1(t) == CHOOSE u \in Above(t) : \A v \in Above(t) : Rank(v) <= Rank(u)
Asker(c) == IF c[1] \in {"lift", "enter", "give"} \/ ~AtOrAbove(c[2]) THEN holder ELSE Next1(c[2])
Takes(c) ==
  /\ asks
  /\ Touches(c)
  /\ ~over
  /\ row[Asker(c)] = "good"
\* (E) Whether anybody may touch the deal at all: a program that was exchanged lets everybody
Open == over \/ gives \/ ~asks \/ row[holder] = "bad"
Moves(c) == c[2] \in {"deal", "part"} \/ c[1] \in {"back", "end"}
May(c) == (Takes(c) => Passes(c)) /\ (Moves(c) => Open /\ ~fresh)

\* What everybody sees at the deal
Deal(r) == <<r["deal"], r["part"]>>
Do(c, by, r) ==
  /\ row' = r
  /\ above' = (above /\ (c[2] \in Topics => IF c[2] = "root" THEN by = "signers" ELSE by \in Above(c[2])))
  /\ detour' = (detour \/ (~over /\ ~Voted(c) /\ Deal(r) # Deal(row)))
  /\ over' = (over \/ by = "signers" \/ (Voted(c) /\ c[1] # "give" /\ c[2] \notin {"deal", "part"}))
  /\ early' = (early \/ (since < 2 /\ Deal(r) # Deal(row)))
  /\ since' = IF since = 0 /\ (Voted(c) \/ by = "signers") /\ ~Moves(c) THEN 1 ELSE since
  /\ fresh' = (fresh \/ (~Open /\ ~Moves(c)))
  /\ plan' = IF over' \/ Passes(c) THEN NoPlan ELSE plan

\* Any topic above changes a row, if all conditions on the way are met
Controls(a, t) == On(a) /\ On(t) /\ a \in Above(t)
Replace(a, t, p) ==
  /\ Controls(a, t)
  /\ row[t] # p
  /\ May(<<"replace", t>>)
  /\ Do(<<"replace", t>>, a, [row EXCEPT ![t] = p])
  /\ UNCHANGED <<holder, asks, used, twice, crowd, gives>>
Step(p) ==
  /\ row["root"] # p
  /\ Do(<<"replace", "root">>, "signers", [row EXCEPT !["root"] = p])
  /\ UNCHANGED <<holder, asks, used, twice, crowd, gives>>
End(a, t) ==
  /\ Controls(a, t)
  /\ May(<<"end", t>>)
  /\ Do(<<"end", t>>, a, [u \in Topics |-> IF u = t \/ (u \in Below(t) /\ On(u)) THEN "ended" ELSE row[u]])
  /\ asks' = (asks /\ holder \notin {t} \cup Below(t))
  /\ UNCHANGED <<holder, used, twice, crowd, gives>>
\* To a time before the deal and before the condition (D)
Back(a, t) ==
  /\ Controls(a, t)
  /\ May(<<"back", t>>)
  /\ Do(<<"back", t>>, a, [u \in Topics |-> IF u \in Below(t) \cap {"deal", "part"} /\ row[u] # "free" THEN "ended" ELSE row[u]])
  /\ asks' = (asks /\ holder \notin {t} \cup Below(t))
  /\ UNCHANGED <<holder, used, twice, crowd, gives>>
Begin(a, t, p) ==
  /\ t \in {"deal", "part"}
  /\ On(a)
  /\ a \in Above(t)
  /\ row[t] = "free"
  /\ \A u \in Above(t) : On(u)
  /\ t = "part" => May(<<"begin", t>>)
  /\ Do(<<"begin", t>>, a, [row EXCEPT ![t] = p])
  /\ used' = used \cup {t}
  /\ twice' = (twice \/ t \in used)
  /\ UNCHANGED <<holder, asks, crowd, gives>>
Lift ==
  /\ asks
  /\ ~over
  /\ On(holder)
  /\ May(<<"lift", "-">>)
  /\ Do(<<"lift", "-">>, holder, row)
  /\ asks' = FALSE
  /\ UNCHANGED <<holder, used, twice, crowd, gives>>
\* (C)
Enter ==
  /\ ~crowd
  /\ ~over
  /\ On(holder)
  /\ May(<<"enter", "-">>)
  /\ Do(<<"enter", "-">>, holder, row)
  /\ crowd' = TRUE
  /\ UNCHANGED <<holder, asks, used, twice, gives>>
\* The rules above change: from now on somebody may exchange the deal
Give ==
  /\ ~gives
  /\ ~over
  /\ On(holder)
  /\ May(<<"give", "-">>)
  /\ Do(<<"give", "-">>, holder, row)
  /\ gives' = TRUE
  /\ UNCHANGED <<holder, asks, used, twice, crowd>>
\* All before this was one entry
NewEntry ==
  /\ fresh
  /\ fresh' = FALSE
  /\ since' = IF since = 1 THEN 2 ELSE since
  /\ UNCHANGED <<holder, asks, row, used, twice, crowd, plan, above, over, gives, early, detour>>

\* Of those above, the next stands for all: they may do the same. The topic itself tries too
Next ==
  \/ \E c \in Changes, members \in BOOLEAN : Vote(c, members)
  \/ \E t \in Topics \ {"root"} : \E a \in {t, Next1(t)} : End(a, t) \/ Back(a, t) \/ Replace(a, t, "bad") \/ Begin(a, t, "bad")
  \/ Step("bad")
  \/ Lift
  \/ Enter
  \/ Give
  \/ NewEntry

\* (1) A row changes only by a topic above it, the root's only by the signers: never by the topic itself or one below
FromAbove == above
\* (2) As long as neither the members agreed to a change above it nor the signers made a step, the deal changes only by their vote
NoDetour == ~detour
\* (3) What nobody may exchange changes only after the rules were changed, by a vote or the signers' step, and never in the same entry
Irreplaceable == ~early
\* (4) A name is given once
OneName == ~twice
====
