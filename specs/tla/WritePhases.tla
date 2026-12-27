---- MODULE WritePhases ----
\* Bounded model of one entry on its way through a tree of topics: `admit` from the root down, `run`, `settle` up
\* again, and who may stop or change what on that way.
\*
\*             root
\*            /    \
\*         shop    bank
\*           |       |
\*           a       b
\*
\* What a program answers is open: it can say anything. The entry names every topic that its work may send to, so their
\* doors are asked as well. A `now` goes on to a topic that has yet to run: in the work along the arrows, which form no
\* circle, or up the own path, to one that settles later. What stands above says one of four things about what is
\* forbidden: nothing, a default that it leaves open ("forbids", "allows": the nearest counts), or it judges that itself
\* ("never": a condition, for all below).
\*
\* The entry's own order may begin below the root. Those above it are asked too, by their rows as the entry names them,
\* and what they count they write in the entry's history and not in their own.
\*
\* A topic that settles sends only to those above it. Else shop and bank, both settling, could send to each other, and
\* one of them would not hear it. For that there is `later`.
\* This describes the runner to come, not the code of today.
EXTENDS Naturals, FiniteSets

CONSTANTS
  Says,     \* Whether those above say something about what is forbidden, and topics try more than to write
  Answers,  \* Whether programs above say no by themselves, and take fees
  Messages  \* Whether topics send to others in the work

Topics == {"root", "shop", "bank", "a", "b"}
Holders == {"root", "shop", "bank"}
Workers == {"shop", "a", "b"}
Above(t) == IF t = "a" THEN {"root", "shop"} ELSE IF t = "b" THEN {"root", "bank"} ELSE IF t = "root" THEN {} ELSE {"root"}
Depth(t) == IF t = "root" THEN 1 ELSE IF t \in {"shop", "bank"} THEN 2 ELSE 3

Arrows == {<<"a", "b">>, <<"b", "a">>, <<"shop", "a">>, <<"b", "shop">>}
\* Who hears of t in the work, directly or over others
Next1(S, ar) == S \cup {x[2] : x \in {y \in ar : y[1] \in S}}
After(t, ar) == Next1(Next1({x[2] : x \in {y \in ar : y[1] = t}}, ar), ar)
NoCircle(ar) == \A t \in Workers : t \notin After(t, ar)

VARIABLES
  from,     \* Where the entry's own order begins ("root": it has the root's)
  to,       \* The topics that the entry goes to
  named,    \* These, and those that it names because they may get a `now`
  arrows,   \* Who may send to whom in the work
  says,     \* What those above say
  phase, layer,
  let,      \* Which have admitted
  ran,      \* How often each worked
  settled,  \* Which have settled, and which answers of topics below each got
  got,
  saw,      \* What each found in the state when it worked
  sent,     \* The `now` messages, and which of them were heard
  heard,
  later,    \* The `later` messages
  bad,      \* Which did what is forbidden somewhere
  lifted,   \* Which took back their own condition in this entry
  no,       \* Who said no: "" for nobody
  paid,     \* What admission wrote
  draft,    \* What the work and settlement wrote so far
  state,    \* What is kept
  out,      \* The later messages that go out
  kept

vars == <<from, to, named, arrows, says, phase, layer, let, ran, settled, got, saw, sent, heard, later, bad, lifted, no, paid, draft, state, out, kept>>

Inside(t) == t = from \/ from \in Above(t)
\* Who is asked at the door and settles: all above, and a named topic itself, also where nobody below it is asked
Way == UNION {Above(t) : t \in named} \cup (named \cap Holders)

Init ==
  /\ from \in {"root", "shop", "a"}
  /\ to \in SUBSET (Workers \cup {"bank"})
  /\ to # {}
  /\ named \in SUBSET (Workers \cup {"bank"})
  /\ to \subseteq named
  /\ \A t \in named : t = from \/ from \in Above(t)
  /\ arrows \in SUBSET Arrows
  /\ NoCircle(arrows)
  /\ says \in IF Says THEN [root : {"nothing", "forbids", "never"}, shop : {"nothing", "allows", "never"}, bank : {"nothing", "never"}]
              ELSE [root : {"nothing"}, shop : {"nothing"}, bank : {"nothing"}]
  /\ Says => arrows \subseteq {<<"a", "b">>}
  /\ ~Messages => arrows = {} /\ named = to
  /\ phase = "admit"
  /\ layer = 1
  /\ let = {}
  /\ ran = [t \in Workers |-> 0]
  /\ settled = {}
  /\ got = [t \in Holders |-> {}]
  /\ saw = [t \in Workers |-> {}]
  /\ sent = {}
  /\ heard = {}
  /\ later = {}
  /\ bad = {}
  /\ lifted = {}
  /\ no = ""
  /\ paid = {}
  /\ draft = {}
  /\ state = {}
  /\ out = {}
  /\ kept = FALSE

\* Whose program wrote, in whose state, what, and in which history that counts
W(by, of, what) == <<by, of, what, from>>

\* 1. Admission. All of a layer answer, in any order
Admit(t, fee, yes) ==
  /\ phase = "admit"
  /\ t \in Way
  /\ t \notin let
  /\ Depth(t) = layer
  /\ let' = let \cup {t}
  /\ paid' = IF fee THEN paid \cup {W(t, t, "admission")} ELSE paid
  /\ state' = IF fee THEN state \cup {W(t, t, "admission")} ELSE state
  /\ no' = IF yes THEN no ELSE "admission"
  /\ UNCHANGED <<from, to, named, arrows, says, phase, layer, ran, settled, got, saw, sent, heard, later, bad, lifted, draft, out, kept>>

End(yes) ==
  /\ phase' = "end"
  /\ kept' = yes
  /\ state' = IF yes THEN state \cup draft ELSE state
  /\ out' = IF yes THEN later ELSE {}

LayerAdmitted ==
  /\ phase = "admit"
  /\ \A t \in Way : Depth(t) = layer => t \in let
  /\ IF no # "" THEN End(FALSE) /\ UNCHANGED layer
     ELSE /\ phase' = IF layer = 2 THEN "work" ELSE phase
          /\ layer' = IF layer = 2 THEN 3 ELSE layer + 1
          /\ UNCHANGED <<state, out, kept>>
  /\ UNCHANGED <<from, to, named, arrows, says, let, ran, settled, got, saw, sent, heard, later, bad, lifted, no, paid, draft>>

\* 2. The work. A message to one above waits for its settlement
Settles(m) == m[2] \in Way /\ m[2] \in Above(m[1])
Due == (to \cap Workers) \cup {m[2] : m \in {x \in sent : ~Settles(x)}}
Ready(t) == t \in Due /\ ran[t] = 0 /\ \A u \in Due : ran[u] = 0 => t \notin After(u, arrows)

\* The default that counts for t: the nearest
Default(t) ==
  LET near == IF t = "a" THEN says["shop"] ELSE IF t = "b" THEN says["bank"] ELSE "nothing"
  IN IF near \in {"allows", "forbids"} THEN near ELSE says["root"]

\* What a topic tries, besides writing in its own state
Deeds ==
  {<<"write", "-">>, <<"fail", "-">>} \cup {<<"now", u>> : u \in Topics} \cup
  (IF Says THEN {<<"bad", "-">>, <<"lift", "-">>} \cup {<<"take", u>> : u \in Workers} ELSE IF Answers THEN {<<"later", "b">>} ELSE {})
\* Nobody writes in the state of another. What a topic wants of the rows below it, it tells the runner (ProgramTable)
Own(t, u) == u = t
Goes(t, d) ==
  CASE d[1] = "fail" -> FALSE
    [] d[1] = "now" -> Settles(<<t, d[2]>>) \/ (<<t, d[2]>> \in arrows /\ d[2] \in named)
    [] d[1] = "bad" -> Default(t) # "forbids"
    [] d[1] = "take" -> Own(t, d[2])
    [] d[1] = "lift" -> t \in Holders
    [] OTHER -> TRUE

Work(t, d) ==
  /\ phase = "work"
  /\ no = ""
  /\ Ready(t)
  /\ ran' = [ran EXCEPT ![t] = @ + 1]
  /\ heard' = heard \cup {m \in sent : m[2] = t /\ ~Settles(m)}
  \* Each on the state as `admit` left it: no topic finds what another wrote in the work of this entry
  /\ saw' = [saw EXCEPT ![t] = state]
  /\ IF ~Goes(t, d)
     THEN /\ no' = IF d[1] = "bad" THEN "default" ELSE "work"
          /\ End(FALSE)
          /\ UNCHANGED <<sent, later, bad, lifted, draft>>
     ELSE /\ sent' = IF d[1] = "now" THEN sent \cup {<<t, d[2]>>} ELSE sent
          /\ later' = IF d[1] = "later" THEN later \cup {<<t, d[2]>>} ELSE later
          /\ bad' = IF d[1] = "bad" THEN bad \cup {t} ELSE bad
          /\ lifted' = IF d[1] = "lift" THEN lifted \cup {t} ELSE lifted
          /\ draft' = draft \cup {W(t, t, "work")} \cup
               (IF d[1] = "take" THEN {W(t, d[2], "work")} ELSE {})
          /\ UNCHANGED <<no, phase, state, out, kept>>
  /\ UNCHANGED <<from, to, named, arrows, says, layer, let, settled, got, paid>>

Worked ==
  /\ phase = "work"
  /\ \A t \in Due : ran[t] > 0
  /\ phase' = "settle"
  /\ layer' = 2
  /\ UNCHANGED <<from, to, named, arrows, says, let, ran, settled, got, saw, sent, heard, later, bad, lifted, no, paid, draft, state, out, kept>>

\* 3. Settlement. A condition is the one that held before the entry, so whoever takes theirs back does so for the next
Stops(t) == says[t] = "never" /\ \E x \in bad : t \in Above(x)
Settle(t, yes, tell) ==
  /\ phase = "settle"
  /\ t \in Way
  /\ t \notin settled
  /\ Depth(t) = layer
  /\ tell # "-" => tell \in Above(t)
  /\ settled' = settled \cup {t}
  \* All messages and all answers at once
  /\ heard' = heard \cup {m \in sent : m[2] = t}
  /\ got' = [got EXCEPT ![t] = {u \in Workers : ran[u] > 0 /\ t \in Above(u) \cup {u}}]
  /\ IF Stops(t) \/ ~yes
     THEN /\ no' = IF Stops(t) THEN "condition" ELSE "settlement"
          /\ End(FALSE)
          /\ UNCHANGED <<sent, draft>>
     ELSE /\ sent' = IF tell = "-" THEN sent ELSE sent \cup {<<t, tell>>}
          /\ draft' = draft \cup {W(t, t, "settlement")}
          /\ UNCHANGED <<no, phase, state, out, kept>>
  /\ UNCHANGED <<from, to, named, arrows, says, layer, let, ran, saw, later, bad, lifted, paid>>

LayerSettled ==
  /\ phase = "settle"
  /\ \A t \in Way : Depth(t) = layer => t \in settled
  /\ IF layer = 1 THEN End(TRUE) /\ UNCHANGED layer
     ELSE layer' = layer - 1 /\ UNCHANGED <<phase, state, out, kept>>
  /\ UNCHANGED <<from, to, named, arrows, says, let, ran, settled, got, saw, sent, heard, later, bad, lifted, no, paid, draft>>

Done == phase = "end" /\ UNCHANGED vars

Next ==
  \/ \E t \in Holders, fee \in (IF Answers THEN BOOLEAN ELSE {FALSE}), yes \in (IF Answers THEN BOOLEAN ELSE {TRUE}) : Admit(t, fee, yes)
  \/ LayerAdmitted
  \/ \E t \in Workers, d \in Deeds : Work(t, d)
  \/ Worked
  \/ \E t \in Holders, yes \in (IF Answers THEN BOOLEAN ELSE {TRUE}), tell \in {"-", "root"} : Settle(t, yes, tell)
  \/ LayerSettled
  \/ Done

\* (1) What admission writes stays, always. The work and settlement count together or not at all
AdmissionStays == paid \subseteq state
AllOrNone == phase = "end" => state = (IF kept THEN paid \cup draft ELSE paid) /\ out = (IF kept THEN later ELSE {})
NothingEarly == phase # "end" => state = paid /\ out = {}
\* (2) One kind of no: whoever says it, and in whichever phase, the entry doesn't count, and nothing else stops it
OneNo == phase = "end" => (kept <=> no = "")
\* (3) Each topic at most once in a phase
OnceEach == \A t \in Workers : ran[t] <= 1
\* (4) A message with this write is heard with it: nobody ran before one that sent them something
AllHeard == kept => sent \subseteq heard
\* (5) Somebody can always go on: no two wait for each other
NotStuck == phase = "work" => (\A t \in Due : ran[t] > 0) \/ \E t \in Due : Ready(t)
\* (6) A layer admits whole, and none after one with a no. So which topics ran, and what it cost, is the same on every
\*     device, in whatever order each one asked
LayersWhole == phase # "admit" =>
  /\ \A t \in let, u \in Way : Depth(u) <= Depth(t) => u \in let
  /\ no # "admission" => let = Way
\* (7) Nobody works whom those above did not let in
LetInFirst == \A t \in Workers : ran[t] > 0 => Above(t) \subseteq let
\* (8) A condition from above holds whatever stands below, and whatever this entry changes about it
CondHolds == kept => \A t \in bad : \A u \in Above(t) : says[u] # "never"
\* (9) A default gives way to a nearer one, and stops nothing that this one allows
DefaultYields == no = "default" => says["root"] = "forbids"  /\ \E t \in Workers : ran[t] > 0 /\ ~(t = "a" /\ says["shop"] = "allows")
\* (10) Nobody writes in another's state, not from above either
OwnStays == \A w \in state \cup draft : w[1] = w[2]
\* (11) Whoever stands above the place where the entry's order begins writes in the entry's history, never in their own
OneHistory == \A w \in state \cup draft : w[4] = from
\* (12) Topics named in one entry don't see each other's work, only what `admit` wrote
SideBySide == \A t \in Workers : saw[t] \subseteq paid
\* (13) Everybody asked at the door settles, with every answer from below, also with none
AllSettle == kept => (\A t \in named : Above(t) \cup ({t} \cap Holders) \subseteq settled) /\ \A t \in Way : got[t] = {u \in Workers : ran[u] > 0 /\ t \in Above(u) \cup {u}}
====
