---- MODULE EngineLife ----
\* Who computes in a drawn group and who stands by, over all runs of one request (rust/private/engine-life/src/life.rs, docs/PRIVATE_COMPUTE_PHASE2-4.md §6.5): a run fails, all halt, the seats say who lied, one or two of them are
\* out, and who stood by takes their seats.
\*
\* The program `groups` has the same rules in `halt`, `tell` and `word` (rust/private/groups-program/src/epoch.rs), and takes the first ones who aren't out. Here it may be any of them.
\*
\* `Life::step` is Rust, so this isn't that function itself. The crate's test `in_every_order` steps the function over every order of events and looks for what holds of its state. Here are the seats around it: which of them lie, what
\* each may say, and what went out. A bad seat sends anything and says anything. An honest one stops only if somebody lied in the run, and says what it worked out: that is what `LifeProof.lean` has of a verdict.
\*
\* `sent[r]` are the seats that sent something in run r. `words` are the verdicts: 0 none yet, 1 that nobody can say, else a set of one or two seats as a pair <<a, b>>.
\*
\* Not in here: how the seats come to know who lied (the crate's tests), and that the shares of a seat that is out serve a stranger no more, which is GroupKept.
\*
\* Without one of these an invariant fails:
\*   -listeners  OnlyComputing FALSE   who stands by sends in the run too                          ExactlySo
\*   -late       AllHalt FALSE         some go on while others already say what they know          SilentAfterAWord
\*   -few        Enough = 1            one verdict is enough                                       NobodyFramed
\*   -back       OutStaysOut FALSE     who was put out is taken again                              OutIsOut
\*   -endless    Counts FALSE          there is always another run                                 FewRuns
\* For -back and -endless two are bad, since after one of them is out nothing would fail again.
\* And with the rules as they are:
\*   -two        two of the five are bad, one more than a group of this degree bears               NobodyFramed
\*   -reaches    a run that failed does come to an end with other seats, so that the others don't hold for want of runs      OnlyFirst
EXTENDS Naturals, FiniteSets

CONSTANTS N, T, Bad, Redos, Most, Enough, OnlyComputing, AllHalt, OutStaysOut, Counts

VARIABLES
  run,      \* how many failed
  phase,    \* "runs", "halts", "names", "done", "failed"
  sits,     \* who computes
  out,
  halted,
  finished, \* who said that it is done
  spoiled,  \* somebody lied in this run, so that the check finds it
  words,
  sent,
  spoke     \* an honest seat said what it knows of this run

vars == <<run, phase, sits, out, halted, finished, spoiled, words, sent, spoke>>

Seats == 1..N
Honest == Seats \ Bad
Size == 2 * T + 1
Pairs == {<<a, b>> : a \in Seats, b \in Seats}
None == <<0, 0>>
Nobody == <<0, 1>>

Init ==
  /\ run = 0 /\ phase = "runs" /\ sits = 1..Size /\ out = {} /\ halted = {} /\ finished = {} /\ spoiled = FALSE
  /\ words = [s \in Seats |-> None] /\ sent = [r \in 0..Most |-> {}] /\ spoke = FALSE

MaySend(s) ==
  /\ IF AllHalt THEN phase = "runs" ELSE phase \in {"runs", "halts", "names"}
  /\ s \notin halted
  /\ IF OnlyComputing THEN s \in sits ELSE s \notin out
Send(s) ==
  /\ s \in Honest /\ MaySend(s)
  /\ sent' = [sent EXCEPT ![run] = @ \cup {s}]
  /\ UNCHANGED <<run, phase, sits, out, halted, finished, spoiled, words, spoke>>
\* A bad one that computes lies. What others send, whom nobody listens to, is nothing
Lie ==
  /\ phase = "runs" /\ sits \cap Bad # {} /\ ~spoiled
  /\ spoiled' = TRUE
  /\ UNCHANGED <<run, phase, sits, out, halted, finished, words, sent, spoke>>
Finish(s) ==
  /\ phase = "runs" /\ s \in sits \ finished /\ (s \in Honest => ~spoiled)
  /\ finished' = finished \cup {s}
  /\ phase' = IF finished' = sits THEN "done" ELSE phase
  /\ UNCHANGED <<run, sits, out, halted, spoiled, words, sent, spoke>>
\* The first says that it stopped. A bad one may say so without a reason, and that is a lie too: it is found out as one
Stop(s) ==
  /\ phase = "runs" /\ s \in sits /\ (s \in Honest => spoiled)
  /\ halted' = {s} /\ spoiled' = TRUE
  /\ phase' = IF AllHalt THEN "halts" ELSE "names"
  /\ UNCHANGED <<run, sits, out, finished, words, sent, spoke>>
Halt(s) ==
  /\ phase = "halts" /\ s \in sits \ halted
  /\ halted' = halted \cup {s}
  /\ phase' = IF halted' = sits THEN "names" ELSE phase
  /\ UNCHANGED <<run, sits, out, finished, spoiled, words, sent, spoke>>

\* An honest verdict has a liar in it, and all honest ones come to the same: it follows from what reached all alike. Which one it is depends on the lie
RightWords == {p \in Pairs : p[1] \in sits /\ p[2] \in sits /\ (p[1] \in Bad \/ p[2] \in Bad)} \cup {Nobody}
Say(s) ==
  /\ phase = "names" /\ s \notin out /\ words[s] = None
  /\ \E w \in IF s \in Honest THEN RightWords ELSE {p \in Pairs : p[1] \notin out /\ p[2] \notin out} :
       /\ s \in Honest => \A q \in Honest : words[q] \in {None, w}
       /\ words' = [words EXCEPT ![s] = w]
  /\ spoke' = (spoke \/ s \in Honest)
  /\ UNCHANGED <<run, phase, sits, out, halted, finished, spoiled, sent>>

Votes(p) == Cardinality({s \in Seats : words[s] = p})
Takes(gone) ==
  LET left == sits \ gone
      able == IF OutStaysOut THEN Seats \ (sits \cup out \cup gone) ELSE Seats \ sits
      need == Size - Cardinality(left)
  IN  /\ out' = out \cup gone
      /\ halted' = {} /\ finished' = {} /\ spoiled' = FALSE /\ words' = [s \in Seats |-> None] /\ spoke' = FALSE
      /\ run' = run + 1
      /\ \/ /\ Cardinality(able) >= need /\ run < Most /\ (Counts => run < Redos)
            \* Whoever it is: the rules can't depend on the order
            /\ \E new \in SUBSET able : Cardinality(new) = need /\ sits' = left \cup new
            /\ phase' = "runs"
         \/ /\ Cardinality(able) < need \/ run >= Most \/ (Counts /\ run >= Redos)
            /\ sits' = left /\ phase' = "failed"
      /\ UNCHANGED sent
Name == phase = "names" /\ \E p \in Pairs : Votes(p) >= Enough /\ Takes({p[1], p[2]})
CantSay ==
  /\ phase = "names" /\ Votes(Nobody) >= Enough
  /\ phase' = "failed"
  /\ UNCHANGED <<run, sits, out, halted, finished, spoiled, words, sent, spoke>>

Next ==
  \/ Lie \/ Name \/ CantSay
  \/ \E s \in Seats : Send(s) \/ Finish(s) \/ Stop(s) \/ Halt(s) \/ Say(s)

TypeOK ==
  /\ run \in 0..(Most + 1) /\ phase \in {"runs", "halts", "names", "done", "failed"} /\ sits \subseteq Seats /\ out \subseteq Seats /\ halted \subseteq Seats /\ finished \subseteq Seats
  /\ spoiled \in BOOLEAN /\ spoke \in BOOLEAN /\ \A s \in Seats : words[s] \in Pairs \cup {None, Nobody}
  /\ \A r \in 0..Most : sent[r] \subseteq Seats

\* With one seat more that sends, a liar has answers to compare (§2.4)
ExactlySo == \A r \in 0..Most : Cardinality(sent[r] \cup (Bad \cap (IF r = run THEN sits ELSE {}))) <= Size
\* Whoever still sends after somebody spoke of the run sends into one of which the masks are known
SilentAfterAWord == spoke => \A s \in Honest : ~MaySend(s)
\* Nobody honest is out but beside a liar, and each liar takes at most one with it
NobodyFramed == Cardinality(out \cap Honest) <= Cardinality(out \cap Bad)
OutIsOut == phase \in {"runs", "halts", "names", "done"} => sits \cap out = {}
FewRuns == phase = "runs" => run <= Redos
OnlyFirst == phase = "done" => run = 0
====
