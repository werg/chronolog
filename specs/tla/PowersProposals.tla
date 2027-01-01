---- MODULE PowersProposals ----
\* Bounded model of docs/POWERS.md, sections 2.3, 3 and 5, for what PowersRules leaves out. Two stories, each with acts of its own:
\*   two    Two proposals are open at one place at once. Rule G there is about `govern`, B about `bind`, and N, which comes later, about
\*          `bind` too. A proposal has a ballot for each rule that it needs, and a voice is given once and counts in each.
\*          x and y bind another program (the same thing), B.new and B.end replace and end B (the same rule), G.new
\*          replaces G, N.add writes N. G decides about rules.
\*   seal   A rule without ways about `bind` stands at g or g/x, and places begin to govern themselves before it and after it.
\*          r governs /, and so all, g governs g, x governs g/x, y governs g/x/y.
\*
\* A rule is <<name, number>>: what replaces one has another number, as it has another id. Ballots are `asks`, the `basis` of a
\* proposal: the rules that it has to meet. An act that replaces or ends a rule names which one (`old`).
\*
\* Guards, each left out by one configuration that must violate the invariant beside it:
\*   OwnVoices    -voices      voices count for whatever is open about the same thing              DecidedByItsOwnVoices
\*   EndedClears  -kept        a proposal keeps its ballot for a rule that was ended or replaced   NoBallotOfAnEndedRule
\*   ClearsOnly   -swept       any change of a rule clears all that is open                        NothingElseIsCleared
\*   Basis        -basis       only the rules of when it was proposed are asked                    RulesOfNowAreMet
\*   NamesOld     -gone        a proposal to replace a rule outlives that rule                     ReplacesWhatStands
\*   SealBefore   -sealbefore  who begins to govern below a seal is out of it                      SealHolds
\*   SealAfter    -sealafter   a seal doesn't bind who governed itself below it already            SealHolds
\*
\* -reach has every guard, and must violate NeverBoth: x and y are both carried out, each by its own voices.
\*
\* A rule that comes in and holds back what is open adds a ballot, with those who count by it then. Voices given before count in it if
\* they are theirs: nobody is added to a ballot, but people are to a proposal. A seal is written by who governs its place or above it,
\* and ended from strictly above.
\*
\* `bad` is a ghost: the names of what was broken when something was carried out.
\* Left out: waiting and stopping, people removed, agents, fixed rules, more than one place with proposals (all PowersRules); withdrawing
\* a proposal; that what is bound changes under a proposal to bind; a seal on `govern`, which would keep anything from beginning; a
\* place that stops governing itself. That nobody from below ends a seal is assumed (`EndSeal`). MaxMade bounds the proposals.
EXTENDS Naturals, FiniteSets

CONSTANTS Story, MaxMade,
  OwnVoices, EndedClears, ClearsOnly, Basis, NamesOld, SealBefore, SealAfter

VARIABLES
  ver,    \* the number of each rule that stands, 0 if there is none
  slot,   \* the open proposals
  made,
  done,   \* which of x and y were carried out
  seal,   \* where a seal stands, and which places governed themselves when it was written
  begun,  \* the places that govern themselves
  bad
vars == <<ver, slot, made, done, seal, begun, bad>>

\* ---- Two proposals ----

People == {"a", "b", "c", "d"}
Names == {"G", "B", "N"}
Acts == {"x", "y", "B.new", "B.end", "G.new", "N.add"}
Slots == 1..2
Other(s) == 3 - s
None == [act |-> "none", voices |-> {}, asks |-> {}, old |-> 0]
Need == 2

Roll(rule) ==
  CASE rule[1] = "N" -> {"c", "d"}
    [] rule[2] = 1 -> {"a", "b", "c"}
    [] OTHER -> {"b", "c", "d"}
Standing(v) == {<<f, v[f]>> : f \in {e \in Names : v[e] > 0}}
\* The rules that hold an act back, if v stand
Asked(act, v) == {rule \in Standing(v) : IF act \in {"x", "y"} THEN rule[1] \in {"B", "N"} ELSE rule[1] = "G"}
About(act) ==
  CASE act \in {"x", "y"} -> "program"
    [] act \in {"B.new", "B.end"} -> "B"
    [] act = "G.new" -> "G"
    [] OTHER -> act
\* The rule that an act replaces or ends
OldIn(act, v) == IF About(act) \in {"B", "G"} THEN v[About(act)] ELSE 0
OldOf(act) == OldIn(act, ver)
StillThere(s) == OldOf(slot[s].act) = slot[s].old

After(act) ==
  CASE act = "B.new" -> [ver EXCEPT !["B"] = 2]
    [] act = "B.end" -> [ver EXCEPT !["B"] = 0]
    [] act = "G.new" -> [ver EXCEPT !["G"] = 2]
    [] act = "N.add" -> [ver EXCEPT !["N"] = 1]
    [] OTHER -> ver

MayVoice(k, asks) == \E rule \in asks : k \in Roll(rule)
Propose(k, s, act) ==
  /\ made < MaxMade
  /\ slot[s] = None
  /\ s = 2 => slot[1] # None
  /\ MayVoice(k, Asked(act, ver))
  \* One replacement of each, one N: a third number would show nothing new
  /\ act \in {"B.new", "G.new"} => OldOf(act) = 1
  /\ act = "B.end" => OldOf(act) > 0
  /\ act = "N.add" => ver["N"] = 0
  /\ slot' = [slot EXCEPT ![s] = [act |-> act, voices |-> {k}, asks |-> Asked(act, ver), old |-> OldOf(act)]]
  /\ made' = made + 1
  /\ UNCHANGED <<ver, done, seal, begun, bad>>

Voice(k, s) ==
  /\ slot[s] # None
  /\ k \notin slot[s].voices
  /\ MayVoice(k, slot[s].asks)
  /\ slot' = [slot EXCEPT ![s] = [slot[s] EXCEPT !.voices = @ \cup {k}]]
  /\ UNCHANGED <<ver, made, done, seal, begun, bad>>

Counted(s) ==
  IF ~OwnVoices /\ About(slot[Other(s)].act) = About(slot[s].act)
  THEN slot[s].voices \cup slot[Other(s)].voices
  ELSE slot[s].voices
Meets(voices, rule) == Cardinality(voices \cap Roll(rule)) >= Need
CanCarry(s) ==
  /\ slot[s] # None
  /\ \A rule \in slot[s].asks : Meets(Counted(s), rule)

\* What becomes of the other proposal when the rules are v2
Rest(p, v2) ==
  LET gone == Standing(ver) \ Standing(v2)
      cleared == (EndedClears /\ p.asks \cap gone # {}) \/ (NamesOld /\ OldIn(p.act, v2) # p.old) \/ (~ClearsOnly /\ v2 # ver)
  IN IF p = None \/ cleared THEN None
     ELSE IF Basis THEN [p EXCEPT !.asks = @ \cup Asked(p.act, v2)]
     ELSE p
Carry(s) ==
  /\ CanCarry(s)
  /\ LET p == slot[s]
         o == slot[Other(s)]
         v2 == After(p.act)
         rest == Rest(o, v2)
     IN /\ ver' = v2
        /\ slot' = [q \in Slots |-> IF q = s THEN None ELSE rest]
        /\ done' = done \cup ({p.act} \cap {"x", "y"})
        /\ bad' = bad
             \cup (IF \E rule \in p.asks : ~Meets(p.voices, rule) THEN {"voices"} ELSE {})
             \cup (IF \E rule \in Asked(p.act, ver) : ~Meets(p.voices, rule) THEN {"rules"} ELSE {})
             \cup (IF ~StillThere(s) THEN {"old"} ELSE {})
             \cup (IF o # None /\ rest = None /\ o.asks \cap (Standing(ver) \ Standing(v2)) = {} /\ OldIn(o.act, v2) = o.old THEN {"swept"} ELSE {})
  /\ UNCHANGED <<made, seal, begun>>

\* ---- A seal between / and who governs below ----

Places == {"/", "g", "g/x", "g/x/y"}
Up(p) ==
  CASE p = "/" -> {"/"}
    [] p = "g" -> {"/", "g"}
    [] p = "g/x" -> {"/", "g", "g/x"}
    [] OTHER -> Places
Governors == {"r", "g", "x", "y"}
Home(k) == CASE k = "r" -> "/" [] k = "g" -> "g" [] k = "x" -> "g/x" [] OTHER -> "g/x/y"
Governs(k, p) == Home(k) \in Up(p)
NoSeal == [on |-> FALSE, old |-> {}]

Begin(k, p) ==
  /\ p # "/" /\ p \notin begun /\ Governs(k, p)
  /\ begun' = begun \cup {p}
  /\ UNCHANGED <<ver, slot, made, done, seal, bad>>
WriteSeal(k, q) ==
  /\ q \in {"g", "g/x"} /\ ~seal[q].on
  /\ Governs(k, q)
  /\ seal' = [seal EXCEPT ![q] = [on |-> TRUE, old |-> begun]]
  /\ UNCHANGED <<ver, slot, made, done, begun, bad>>
EndSeal(k, q) ==
  /\ seal[q].on /\ Governs(k, q) /\ Home(k) # q
  /\ seal' = [seal EXCEPT ![q] = NoSeal]
  /\ UNCHANGED <<ver, slot, made, done, begun, bad>>

\* Other rules are asked up to the nearest place that governs itself. `between` are the places that would end the way up to q
SealAsked(q, p) ==
  LET between == {t \in begun : t \in Up(p) /\ q \in Up(t) /\ t # q} IN
  /\ seal[q].on
  /\ SealAfter \/ between \cap seal[q].old = {}
  /\ SealBefore \/ between \ seal[q].old = {}
\* The rule of p itself is met: who governs there decides it
Bind(k, p) ==
  /\ Governs(k, p)
  /\ \A q \in Up(p) : ~SealAsked(q, p)
  /\ bad' = bad \cup (IF \E q \in Up(p) : seal[q].on THEN {"seal"} ELSE {})
  /\ UNCHANGED <<ver, slot, made, done, seal, begun>>

Init ==
  /\ ver = [f \in Names |-> IF f = "N" THEN 0 ELSE 1]
  /\ slot = [s \in Slots |-> None] /\ made = 0 /\ done = {}
  /\ seal = [q \in Places |-> NoSeal] /\ begun = {} /\ bad = {}

NextTwo ==
  \/ \E k \in People : \E s \in Slots : \E act \in Acts : Propose(k, s, act)
  \/ \E k \in People : \E s \in Slots : Voice(k, s)
  \/ \E s \in Slots : Carry(s)
NextSeal == \E k \in Governors : \E p \in Places : Begin(k, p) \/ WriteSeal(k, p) \/ EndSeal(k, p) \/ Bind(k, p)
Next ==
  \/ Story = "two" /\ NextTwo
  \/ Story = "seal" /\ NextSeal

\* ---- Invariants ----

\* What is carried out has enough voices of its own in each of its ballots
DecidedByItsOwnVoices == "voices" \notin bad
\* Ending or replacing a rule clears what had a ballot for it, or was to replace it
NoBallotOfAnEndedRule == \A s \in Slots : slot[s].asks \ Standing(ver) = {}
\* and nothing else
NothingElseIsCleared == "swept" \notin bad
\* Whatever holds an act back when it is carried out was met, also what came after the proposal
RulesOfNowAreMet == "rules" \notin bad
ReplacesWhatStands == "old" \notin bad
\* What has its voices by the rules of now, and replaces what stands, can be carried out
DecidedIsDone ==
  \A s \in Slots :
    (slot[s] # None /\ StillThere(s) /\ \A rule \in Asked(slot[s].act, ver) : Meets(slot[s].voices, rule)) => CanCarry(s)
\* Nothing is bound at or below a seal, whoever governs there and since when
SealHolds == "seal" \notin bad

\* To be violated
NeverBoth == done # {"x", "y"}
====
