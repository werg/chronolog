---- MODULE PowersRules ----
\* Bounded model of docs/POWERS.md, sections 2.3, 3, 3.2 and 5: rules by agreement at two places, / and g below it. People
\* propose, give their voice, wait, stop and carry out. a, b and c count at /, c and d at g, two are enough at each. m is a
\* newcomer, and z an agent of c.
\*
\* Acts: r.* belong to /, g.* to g. `v` binds the topic below g where the voices of / stand, `shut` writes a rule there that
\* keeps others from writing. What an act is for decides where it is voted on (`PlaceOf`).
\*   r.dropc r.dropb  takes a person out of the log     r.name   puts b and d in the place of g's voters
\*   r.begin          g begins to govern itself         r.set g.set  any other change
\*   g.addm           m counts at g                     g.one    one is enough at g       g.now  g waits no more
\*   r.more           three are needed at /             leave    b takes b out, and asks nobody
\*
\* Guards, each left out by one configuration that must violate the invariant beside it:
\*   AboveStrict   -above     `above` is met by who governs the place itself                     DecidedWhereItCounts
\*   AskAbove      -noroot    a power given at / needn't pass the rule of /                      DecidedWhereItCounts
\*   OwnPlace      -child     what g decides counts for / too                                    DecidedWhereItCounts
\*   GoneOut       -gone      a voice of somebody removed counts                                 DecidedWhereItCounts
\*   RowsBefore    -begin     the entry that begins a subtree is judged by its own rule          DecidedWhereItCounts
\*   StopsAtOwn    -always    the rule of / is asked for what g decides too                      SubtreeDecides
\*   VoicesByRule  -admit     `admit` is enough to let in somebody who counts                    OnlyVotersMakeVoters
\*   OneBody       -body      an agent that no rule names counts beside its person               OneBodyOneVoice
\*   FixedHolds    -fixed     the fixed rule isn't asked                                         FixedRuleHolds
\*   KeepNotice    -notice    carried out without waiting                                        NoticeKept
\*   FairStops     -stop      who is removed stops it, and the same person again and again       NoStopForEver
\*   ReliesProgram -relied    g rebinds the topic where the voices of / stand                    ReliedOnNeedsBoth
\*   OwnShare      -noise     proposals of g take the room of those of /                         RootIsNeverHeldUp
\*   OwnClearing   -clear     a new voter of g clears the proposals of /                         RootIsNeverHeldUp
\*   NoLockVeto    -veto      nobody is removed if g is left with too few                        RootIsNeverHeldUp
\*   ReliesRows    -text-shut    only the program of that topic is protected, not who writes there   RootIsNeverHeldUp
\*   RootKeeps     -text-nobody  / refuses only what leaves nobody, and is left with too few         RootIsNeverHeldUp
\*   OnePower      -power     `above` is met by a word from / and a `govern` of g                DecidedWhereItCounts
\*   RuleCanBeMet  -few       / asks for more people than it has                                 RootIsNeverHeldUp
\*   CountKeys     -keys      / counts who has no key that its rule takes as left                RootIsNeverHeldUp
\*
\* -reach has every guard, and must violate NeverDecided: g does decide by itself.
\*
\* `bad` is a ghost: the names of what was broken when something was carried out.
\* Liveness is said as an invariant: `CanCarry` and `CanPropose` are the whole guards of these acts, but for the bounds of
\* the model, which ENABLED would count as well.
\*
\* Left out: two proposals at one place at once and seals (PowersProposals), parts instead of numbers, `vote`, `least`, voices handed on, `fallback`, in whose name it is
\* carried out (PowersProposals), and more than one clock. Nobody runs out of time within MaxTime: what needs more rounds of waiting isn't seen. MaxMade bounds
\* the proposals, Acts what they are about.
EXTENDS Naturals, FiniteSets

CONSTANTS Acts, MaxMade, MaxTime, Fixed, StartSelf, Agents, NamesAgent, Stops,
  Keyless,  \* who counts at / and has no key of the kind that its rule takes
  AboveStrict, AskAbove, OwnPlace, GoneOut, RowsBefore, StopsAtOwn, VoicesByRule, OneBody, FixedHolds, KeepNotice, FairStops,
  ReliesProgram, OwnShare, OwnClearing, NoLockVeto, ReliesRows, RootKeeps, OnePower, RuleCanBeMet, CountKeys

VARIABLES
  voters,   \* who counts at each place
  need,     \* how many are enough
  waitG,    \* how long g waits. / waits 1
  slot,     \* the open proposal of each place
  self,     \* whether g governs itself
  out,      \* who was taken out of the log
  shut,     \* whether only people of g write where the voices of / stand
  puppet,   \* who has the key of m: m, or whoever let it in alone
  stopped,  \* {<<act, person>>}
  now, made,
  done,     \* places that carried something out
  bad
vars == <<voters, need, waitG, slot, self, out, shut, puppet, stopped, now, made, done, bad>>

Places == {"/", "g"}
People == {"a", "b", "c", "d", "m"}
Actors == People \cup (IF Agents THEN {"z"} ELSE {})
\* A fixed rule of / at g: both of these, and a wait of 1
Constitution == {"c", "d"}
Never == 9
None == [act |-> "none", voices |-> {}, roll |-> {}, need |-> 0, wait |-> 0, agreed |-> Never]

\* Where an act belongs, and where it is voted on
Belongs(act) == IF act \in {"g.addm", "g.one", "g.now", "g.set"} THEN "g" ELSE "/"
PlaceOf(act) ==
  CASE act = "v" -> (IF ReliesProgram THEN "/" ELSE "g")
    [] act = "shut" -> (IF ReliesRows THEN "/" ELSE "g")
    [] OTHER -> Belongs(act)

\* An agent that the rule names counts by itself, otherwise as its person
Body(x, roll) == IF x = "z" /\ "z" \notin roll THEN "c" ELSE x
Bodies(S, roll) == {Body(x, roll) : x \in S}
Number(S, roll) == IF OneBody THEN Cardinality(Bodies(S, roll)) ELSE Cardinality(S)
WaitOf(p) == IF p = "/" \/ Fixed THEN 1 ELSE waitG

\* Whether the voices of s are enough at p, if vt count there now and ot are out
Enough(p, s, vt, ot) ==
  /\ Number({x \in s.voices : Body(x, s.roll) \in s.roll /\ (GoneOut => Body(x, s.roll) \in vt[p])}, s.roll) >= s.need
  /\ (p = "g" /\ Fixed /\ FixedHolds) => Number({x \in s.voices : Body(x, Constitution) \in Constitution \ ot}, Constitution) >= 2
  /\ (p = "g" /\ ~StopsAtOwn) => Number({x \in s.voices : Body(x, vt["/"]) \in vt["/"]}, vt["/"]) >= need["/"]
Dated(p, s, vt, ot) == [s EXCEPT !.agreed = IF ~Enough(p, s, vt, ot) THEN Never ELSE IF @ = Never THEN now ELSE @]
\* The same said again without the guards
TrulyEnough(p, s) ==
  /\ Cardinality(Bodies(s.voices, s.roll) \cap s.roll \cap voters[p]) >= s.need
  /\ (p = "g" /\ Fixed) => Cardinality(Bodies(s.voices, Constitution) \cap (Constitution \ out)) >= 2

Reaches(x, p) == p = "/" => (~shut \/ Body(x, voters["/"]) \in voters["g"])
MayVoice(x, p, roll) ==
  /\ Body(x, roll) \notin out
  /\ Body(x, roll) \in roll \cup (IF p = "g" /\ Fixed THEN Constitution ELSE {})
  /\ p = "/" => x \notin Keyless
  /\ Reaches(x, p)

Init ==
  /\ voters = [p \in Places |-> IF p = "/" THEN {"a", "b", "c"} \cup (IF NamesAgent THEN {"z"} ELSE {})
                                ELSE IF StartSelf THEN {"c", "d"} ELSE {}]
  /\ need = [p \in Places |-> 2]
  /\ waitG = 1 /\ slot = [p \in Places |-> None] /\ self = StartSelf /\ out = {} /\ shut = FALSE /\ puppet = "m"
  /\ stopped = {} /\ now = 0 /\ made = 0 /\ done = {} /\ bad = {}

CanPropose(x, p) ==
  /\ IF OwnShare THEN slot[p] = None ELSE \A q \in Places : slot[q] = None
  /\ p = "g" => self
  /\ MayVoice(x, p, voters[p])
Propose(x, p, act) ==
  /\ made < MaxMade
  /\ CanPropose(x, p)
  /\ PlaceOf(act) = p \/ (~OwnPlace /\ p = "g" /\ PlaceOf(act) = "/")
  /\ act = "r.begin" => ~self
  /\ act = "r.name" => self
  /\ act # "leave"
  \* Only g tries this. That / could shut itself out by its own vote is left out, and nothing in the text forbids it
  /\ act = "shut" => (p = "g" /\ ~shut)
  /\ LET s == [act |-> act, voices |-> {x}, roll |-> voters[p], need |-> need[p], wait |-> WaitOf(p), agreed |-> Never]
     IN slot' = [slot EXCEPT ![p] = Dated(p, s, voters, out)]
  /\ made' = made + 1
  /\ UNCHANGED <<voters, need, waitG, self, out, shut, puppet, stopped, now, done, bad>>

Voice(x, p) ==
  /\ slot[p] # None
  /\ x \notin slot[p].voices
  /\ MayVoice(x, p, slot[p].roll)
  /\ slot' = [slot EXCEPT ![p] = Dated(p, [slot[p] EXCEPT !.voices = @ \cup {x}], voters, out)]
  /\ UNCHANGED <<voters, need, waitG, self, out, shut, puppet, stopped, now, made, done, bad>>

\* ---- What an act does ----

Dropped(act) == CASE act = "r.dropc" -> {"c", "z"} [] act = "r.dropb" -> {"b"} [] OTHER -> {}
NewVoters(act) ==
  [p \in Places |->
    IF p = "/" THEN voters[p] \ Dropped(act)
    ELSE CASE act = "r.name" -> {"b", "d"} \ out
           [] act = "r.begin" -> {"c", "d"} \ out
           [] act = "g.addm" -> voters[p] \cup {"m"}
           [] OTHER -> voters[p] \ Dropped(act)]
NewNeed(act) == IF act = "r.more" THEN 3 ELSE need["/"]
\* Whether / has enough people with a key after it
RootLeft(act) == Cardinality(NewVoters(act)["/"] \ Keyless) >= NewNeed(act)
Accepted(act) ==
  /\ Dropped(act) # {} =>
       Cardinality(NewVoters(act)["/"] \ (IF CountKeys THEN Keyless ELSE {})) >= (IF RootKeeps THEN need["/"] ELSE 1)
  /\ (act = "r.more" /\ RuleCanBeMet) => RootLeft(act)
  /\ (~NoLockVeto /\ Dropped(act) \cap voters["g"] # {}) => Cardinality(NewVoters(act)["g"]) >= need["g"]
\* p's slot is used up, unless it was done without one
Do(p, act, voted) ==
  LET vt == NewVoters(act)
      ot == out \cup Dropped(act)
      \* Another rule about who votes at g clears what is open there, and nothing else
      cleared == (IF voted THEN {p} ELSE {}) \cup (IF act = "r.name" THEN {"g"} ELSE {})
                   \cup (IF ~OwnClearing /\ act = "g.addm" THEN Places ELSE {})
  IN /\ voters' = vt
     /\ out' = ot
     /\ need' = [need EXCEPT !["/"] = NewNeed(act), !["g"] = IF act = "g.one" THEN 1 ELSE IF act \in {"r.name", "r.begin"} THEN 2 ELSE @]
     /\ waitG' = IF act = "g.now" THEN 0 ELSE waitG
     /\ self' = (self \/ act = "r.begin")
     /\ shut' = (shut \/ act = "shut")
     \* If voices are missing now, the wait starts again once there are enough
     /\ slot' = [q \in Places |-> IF q \in cleared \/ slot[q] = None THEN None ELSE Dated(q, slot[q], vt, ot)]
     /\ done' = done \cup {p}

CanCarry(p) ==
  LET s == slot[p] IN
  /\ s # None
  /\ s.agreed # Never
  /\ KeepNotice => now >= s.agreed + s.wait
  /\ Enough(p, s, voters, out)
  /\ Accepted(s.act)
Owner(x) == IF x = "m" THEN puppet ELSE x
Carry(p) ==
  /\ CanCarry(p)
  /\ LET s == slot[p]
         counting == Bodies(s.voices, s.roll) \cap s.roll \cap voters[p]
     IN /\ Do(p, s.act, TRUE)
        /\ bad' = bad
             \cup (IF Cardinality(counting) < s.need \/ (Belongs(s.act) # p /\ s.act \notin {"v", "shut"}) THEN {"decided"} ELSE {})
             \cup (IF Cardinality({Owner(x) : x \in counting}) < s.need THEN {"voters"} ELSE {})
             \cup (IF Cardinality(Bodies(s.voices, s.roll)) < s.need THEN {"body"} ELSE {})
             \cup (IF p = "g" /\ Fixed /\ Cardinality(Bodies(s.voices, Constitution) \cap Constitution) < 2 THEN {"fixed"} ELSE {})
             \cup (IF now < s.agreed + s.wait THEN {"notice"} ELSE {})
             \cup (IF s.act = "v" /\ p # "/" THEN {"relied"} ELSE {})
             \cup (IF p = "g" /\ slot["/"] # None /\ slot'["/"] = None THEN {"held"} ELSE {})
  /\ UNCHANGED <<puppet, stopped, now, made>>

\* One person alone, by a way of the rule that isn't a vote. With the three guards there is none: at / nobody stands above, and
\* who was given something at / has to pass the vote of / as well
Alone(x, p, act) ==
  /\ self /\ p = "g" /\ act \in {"g.set", "g.one"} /\ PlaceOf(act) = p
  /\ \/ ~AboveStrict /\ x \in voters["g"]
     \/ ~AskAbove /\ x \in voters["/"]
     \* c has a word from /, and governs g by what c has there
     \/ ~OnePower /\ x \in voters["/"] \cap voters["g"]
  /\ made < MaxMade /\ made' = made + 1
  /\ Do(p, act, FALSE)
  /\ bad' = bad \cup (IF need[p] > 1 THEN {"decided"} ELSE {})
  /\ UNCHANGED <<puppet, stopped, now>>

\* Whoever leaves asks nobody, unless / would be left with too few
Leave ==
  /\ "leave" \in Acts /\ "b" \notin out
  /\ Accepted("r.dropb")
  /\ Do("/", "r.dropb", FALSE)
  /\ UNCHANGED <<puppet, stopped, now, made, bad>>

\* d governs g by a power from /, and writes g's rule with nobody in it but d
BeginAlone ==
  /\ ~RowsBefore /\ ~self
  /\ self' = TRUE
  /\ voters' = [voters EXCEPT !["g"] = {"d"}]
  /\ need' = [need EXCEPT !["g"] = 1]
  /\ bad' = bad \cup {"decided"}
  /\ UNCHANGED <<waitG, slot, out, shut, puppet, stopped, now, made, done>>

\* c has `admit` at g and lets in a key of c's own, which counts there
LetInAlone ==
  /\ ~VoicesByRule /\ self /\ "c" \in voters["g"] /\ "m" \notin voters["g"]
  /\ voters' = [voters EXCEPT !["g"] = @ \cup {"m"}]
  /\ puppet' = "c"
  /\ UNCHANGED <<need, waitG, slot, self, out, shut, stopped, now, made, done, bad>>

\* While a decision waits, one of those who count there stops it
Stop(x, p) ==
  LET s == slot[p]
      who == Body(x, voters[p])
      unfair == who \in Dropped(s.act) \/ <<s.act, who>> \in stopped
  IN /\ Stops /\ s # None /\ s.agreed # Never /\ now < s.agreed + s.wait
     /\ who \in voters[p]
     /\ FairStops => ~unfair
     /\ slot' = [slot EXCEPT ![p] = None]
     /\ stopped' = stopped \cup {<<s.act, who>>}
     /\ bad' = bad \cup (IF unfair THEN {"stop"} ELSE {})
     /\ UNCHANGED <<voters, need, waitG, self, out, shut, puppet, now, made, done>>

Tick ==
  /\ now < MaxTime /\ now' = now + 1
  /\ UNCHANGED <<voters, need, waitG, slot, self, out, shut, puppet, stopped, made, done, bad>>

Next ==
  \/ \E x \in Actors : \E p \in Places : \E act \in Acts : Propose(x, p, act) \/ Alone(x, p, act)
  \/ \E x \in Actors : \E p \in Places : Voice(x, p) \/ Stop(x, p)
  \/ \E p \in Places : Carry(p)
  \/ Leave
  \/ BeginAlone
  \/ LetInAlone
  \/ Tick

\* ---- Invariants ----

\* Enough of those who count there and are still in, at the place that the act belongs to
DecidedWhereItCounts == "decided" \notin bad
OnlyVotersMakeVoters == "voters" \notin bad
OneBodyOneVoice == "body" \notin bad
FixedRuleHolds == "fixed" \notin bad
NoticeKept == "notice" \notin bad
\* Each person stops the same decision once, and never their own removal. So what is decided again and again comes through
NoStopForEver == "stop" \notin bad
\* What / relies on changes by the decision of /. It passes the rule of g by `above`
ReliedOnNeedsBoth == "relied" \notin bad

\* A decision with enough voices is dated, and carried out once it has waited. / refuses only what leaves it too few
Goes(p) ==
  LET s == slot[p] IN
  (s # None /\ TrulyEnough(p, s)) =>
    /\ s.agreed # Never
    /\ (now >= s.agreed + s.wait /\ RootLeft(s.act)) => CanCarry(p)
SubtreeDecides == Goes("g")
\* Whatever g did, / proposes, enough of its people can give their voice, and what they decided is done
RootIsNeverHeldUp ==
  /\ "held" \notin bad
  /\ Goes("/")
  /\ slot["/"] = None => \E x \in Actors : CanPropose(x, "/")
  /\ Cardinality({x \in voters["/"] : MayVoice(x, "/", voters["/"])}) >= need["/"]

\* To be violated
NeverDecided == "g" \notin done
====
