---- MODULE PowersProposals ----
\* Bounded model of docs/POWERS.md, sections 2.3, 3 and 5, for what PowersRules leaves out. Four stories, each with acts of its own:
\*   two    Two proposals are open at one place at once. Rule G there is about `govern`, B about `bind`, and N, which comes later, about
\*          `bind` too. A proposal has a ballot for each rule that it needs, and a voice is given once and counts in each.
\*          x and y bind another program (the same thing), B.new and B.end replace and end B (the same rule), G.new
\*          replaces G, N.add writes N. G decides about rules.
\*   seal   A rule without ways about every word stands at /, g or g/x, and places begin to govern themselves before it and after it.
\*          r governs /, and so all, g governs g, x governs g/x, y governs g/x/y. A program goes to one place, or to g/*, which is
\*          all right below g. The signers of the log change how they make their steps, which takes nobody's power.
\*   hands  p proposes what takes a right that some have, u, v and w count, and two are enough. Who has the right can lose it, a yes
\*          can be taken back, and the proposal lapses.
\*   renew  c has two keys and d one. Each person puts the spare key s in the place of one of their own, and asks nobody.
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
\*   AskBelow     -below       a program for g/* asks no rule of the places that it runs at        SealHolds
\*   SealSteps    -steps       a step of the signers asks no rule                                  SealHolds
\*   Opens        -opens       a proposal opens though nobody who could agree may do it            SomebodyCanDoIt
\*   YesLends     -alone       it is done in the name of who proposed it, or not at all            AgreedIsDone
\*   OnlyYes      -lent        it is done in the name of somebody who counts and didn't agree      DoneByWhoAgreed
\*   Lapses       -late        a proposal is carried out after its time                            NoneAfterItLapsed
\*   OwnKeys      -renewothers  somebody renews the key of another person                          KeysAreWhoseTheySay
\*   LikeForLike  -renewmore   the new key has more than the one whose place it takes              RenewalGainsNothing
\*
\* -reach has every guard, and must violate NeverBoth: x and y are both carried out, each by its own voices.
\*
\* A rule that comes in and holds back what is open adds a ballot, with those who count by it then. Voices given before count in it if
\* they are theirs: nobody is added to a ballot, but people are to a proposal. A seal is written by who governs its place or above it,
\* and ended from strictly above: at / by nobody.
\*
\* `bad` is a ghost: the names of what was broken when something was carried out.
\* Left out: waiting and stopping, people removed, agents, fixed rules, more than one place with proposals (all PowersRules); withdrawing
\* a proposal; that what is bound changes under a proposal to bind; a seal on `govern`, which would keep anything from beginning; a
\* place that stops governing itself. That nobody from below ends a seal is assumed (`EndSeal`). MaxMade bounds the proposals.
EXTENDS Naturals, FiniteSets

CONSTANTS Story, MaxMade,
  OwnVoices, EndedClears, ClearsOnly, Basis, NamesOld, SealBefore, SealAfter, AskBelow, SealSteps,
  Opens, YesLends, OnlyYes, Lapses, OwnKeys, LikeForLike

VARIABLES
  ver,    \* the number of each rule that stands, 0 if there is none
  slot,   \* the open proposals
  made,
  done,   \* which of x and y were carried out
  seal,   \* where a seal stands, and which places governed themselves when it was written
  begun,  \* the places that govern themselves
  hand,   \* the proposal of the story `hands`
  keys,   \* whose each key is, who really has it, what it may do, and whose place it took
  bad
vars == <<ver, slot, made, done, seal, begun, hand, keys, bad>>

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
  /\ UNCHANGED <<ver, done, seal, begun, bad, hand, keys>>

Voice(k, s) ==
  /\ slot[s] # None
  /\ k \notin slot[s].voices
  /\ MayVoice(k, slot[s].asks)
  /\ slot' = [slot EXCEPT ![s] = [slot[s] EXCEPT !.voices = @ \cup {k}]]
  /\ UNCHANGED <<ver, made, done, seal, begun, bad, hand, keys>>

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
  /\ UNCHANGED <<made, seal, begun, hand, keys>>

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
  /\ UNCHANGED <<ver, slot, made, done, seal, bad, hand, keys>>
WriteSeal(k, q) ==
  /\ q \in {"/", "g", "g/x"} /\ ~seal[q].on
  /\ Governs(k, q)
  /\ seal' = [seal EXCEPT ![q] = [on |-> TRUE, old |-> begun]]
  /\ UNCHANGED <<ver, slot, made, done, begun, bad, hand, keys>>
EndSeal(k, q) ==
  /\ seal[q].on /\ Governs(k, q) /\ Home(k) # q
  /\ seal' = [seal EXCEPT ![q] = NoSeal]
  /\ UNCHANGED <<ver, slot, made, done, begun, bad, hand, keys>>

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
  /\ UNCHANGED <<ver, slot, made, done, seal, begun, hand, keys>>

\* One program for all right below g, which is g/x. Who governs g decides it
BindBelow(k) ==
  /\ Governs(k, "g")
  /\ \A q \in Up("g") : ~SealAsked(q, "g")
  /\ AskBelow => \A q \in Up("g/x") : ~SealAsked(q, "g/x")
  /\ bad' = bad \cup (IF \E q \in Up("g/x") : seal[q].on THEN {"seal"} ELSE {})
  /\ UNCHANGED <<ver, slot, made, done, seal, begun, hand, keys>>
\* A step that changes how the next ones are made
StepRule ==
  /\ SealSteps => ~seal["/"].on
  /\ bad' = bad \cup (IF seal["/"].on THEN {"seal"} ELSE {})
  /\ UNCHANGED <<ver, slot, made, done, seal, begun, hand, keys>>

\* ---- Who carries a proposal out ----

Voters == {"u", "v", "w"}
NoHand == [open |-> FALSE, may |-> {}, yes |-> {}, lost |-> FALSE, late |-> FALSE]
\* `may`: which of p and the voters have the right. `lost`: one of them had it when it was opened, and has it no more
Open(may) ==
  /\ ~hand.open /\ made < MaxMade
  /\ Opens => may # {}
  /\ hand' = [NoHand EXCEPT !.open = TRUE, !.may = may]
  /\ made' = made + 1
  /\ UNCHANGED <<ver, slot, done, seal, begun, keys, bad>>
SayYes(k) ==
  /\ hand.open /\ k \notin hand.yes
  /\ hand' = [hand EXCEPT !.yes = @ \cup {k}]
  /\ UNCHANGED <<ver, slot, made, done, seal, begun, keys, bad>>
TakeBack(k) ==
  /\ hand.open /\ k \in hand.yes
  /\ hand' = [hand EXCEPT !.yes = @ \ {k}]
  /\ UNCHANGED <<ver, slot, made, done, seal, begun, keys, bad>>
Lose(k) ==
  /\ hand.open /\ k \in hand.may
  /\ hand' = [hand EXCEPT !.may = @ \ {k}, !.lost = TRUE]
  /\ UNCHANGED <<ver, slot, made, done, seal, begun, keys, bad>>
Lapse ==
  /\ hand.open /\ ~hand.late
  /\ hand' = [hand EXCEPT !.late = TRUE]
  /\ UNCHANGED <<ver, slot, made, done, seal, begun, keys, bad>>

\* In whose name it can be done: of who proposed it if they may, else of somebody who said yes
InTheNameOf ==
  IF "p" \in hand.may THEN {"p"}
  ELSE IF ~YesLends THEN {}
  ELSE (IF OnlyYes THEN hand.yes ELSE Voters) \cap hand.may
CanDo == hand.open /\ (Lapses => ~hand.late) /\ Cardinality(hand.yes) >= Need /\ InTheNameOf # {}
DoIt(who) ==
  /\ CanDo /\ who \in InTheNameOf
  /\ hand' = NoHand
  /\ bad' = bad
       \cup (IF who \notin hand.yes \cup {"p"} THEN {"name"} ELSE {})
       \cup (IF hand.late THEN {"late"} ELSE {})
  /\ UNCHANGED <<ver, slot, made, done, seal, begun, keys>>

\* ---- Renewing one's own key ----

KeyNames == {"c1", "c2", "d1", "s"}
Words == {"write", "bind", "admit"}
First(k) == CASE k = "c1" -> {"write"} [] k = "s" -> {} [] OTHER -> {"write", "bind"}
Whose(k) == CASE k = "d1" -> "d" [] k = "s" -> "nobody" [] OTHER -> "c"
\* by puts s in the place of `old`, whose person it is from then on
Renew(by, old, may) ==
  /\ keys[by].in /\ keys[old].in /\ keys["s"].person = "nobody"
  /\ OwnKeys => keys[by].person = keys[old].person
  /\ LikeForLike => may \subseteq keys[old].may
  /\ keys' = [keys EXCEPT ![old].in = FALSE,
       !["s"] = [in |-> TRUE, person |-> keys[old].person, real |-> keys[by].real, may |-> may, place |-> old]]
  /\ UNCHANGED <<ver, slot, made, done, seal, begun, hand, bad>>

Init ==
  /\ ver = [f \in Names |-> IF f = "N" THEN 0 ELSE 1]
  /\ slot = [s \in Slots |-> None] /\ made = 0 /\ done = {}
  /\ seal = [q \in Places |-> NoSeal] /\ begun = {} /\ bad = {} /\ hand = NoHand
  /\ keys = [k \in KeyNames |-> [in |-> k # "s", person |-> Whose(k), real |-> Whose(k), may |-> First(k), place |-> k]]

NextTwo ==
  \/ \E k \in People : \E s \in Slots : \E act \in Acts : Propose(k, s, act)
  \/ \E k \in People : \E s \in Slots : Voice(k, s)
  \/ \E s \in Slots : Carry(s)
NextSeal ==
  \/ \E k \in Governors : \E p \in Places : Begin(k, p) \/ WriteSeal(k, p) \/ EndSeal(k, p) \/ Bind(k, p)
  \/ \E k \in Governors : BindBelow(k)
  \/ StepRule
NextHands ==
  \/ \E may \in SUBSET (Voters \cup {"p"}) : Open(may)
  \/ \E k \in Voters : SayYes(k) \/ TakeBack(k)
  \/ \E k \in Voters \cup {"p"} : Lose(k) \/ DoIt(k)
  \/ Lapse
NextRenew == \E by \in KeyNames : \E old \in KeyNames : \E may \in SUBSET Words : Renew(by, old, may)
Next ==
  \/ Story = "two" /\ NextTwo
  \/ Story = "seal" /\ NextSeal
  \/ Story = "hands" /\ NextHands
  \/ Story = "renew" /\ NextRenew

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
\* Nothing is bound at or below a seal, whoever governs there and since when, also not for many topics at once. One at / holds the signers, too
SealHolds == "seal" \notin bad

\* What is open could be done by somebody, as long as nobody lost the right since
SomebodyCanDoIt == (hand.open /\ ~hand.lost) => hand.may # {}
\* It is done in the name of who proposed it or of somebody who agreed: nobody's right is used behind their back
DoneByWhoAgreed == "name" \notin bad
NoneAfterItLapsed == "late" \notin bad
\* Enough agreed, and who proposed it or one of them may do it: then it can be done
AgreedIsDone ==
  (hand.open /\ ~hand.late /\ Cardinality(hand.yes) >= Need /\ hand.may \cap (hand.yes \cup {"p"}) # {}) => CanDo

\* A key counts for the person who has it, and who had a key has one
KeysAreWhoseTheySay ==
  /\ \A k \in KeyNames : keys[k].real = keys[k].person
  /\ \A who \in {"c", "d"} : \E k \in KeyNames : keys[k].in /\ keys[k].person = who
\* and may do no more than the one whose place it took
RenewalGainsNothing == keys["s"].in => keys["s"].may \subseteq First(keys["s"].place)

\* To be violated
NeverBoth == done # {"x", "y"}
====
