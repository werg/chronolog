---- MODULE PowersModel ----
\* Bounded model of docs/POWERS.md, sections 1.1, 2, 3 and 6.1: who has which word at which place, by powers that are given
\* (`kind` given) or lent (`lent` from one power, `me` from all that the lender has). The places are /, g, g/x and h.
\*
\* What somebody has is an explicit least fixed point (`Solve`): `st.x[p]` are the lines by which power p gives something,
\* `st.in` the admissions that count. Each round follows all lines by one link, from nothing. Whether a loan lives goes by rows
\* alone. Rules are asked only when a power is used (`CanBy`): if the life of a loan went by them too, a rule made by a loan
\* could end the loan and with it itself, and there would be no least set.
\*
\* A line: its words, its places, where its first power was given (`h`), how many links may follow, its end, who lent first
\* (`head`), whether a loan on it is tied, whether a law goes with it, and the powers on it. An id is the content of a row, so what was
\* ended can't be written again (a new power has a new id, and that no old loan revives by it holds by this choice alone).
\* Every row keeps the whole line by which it was made (`truth`) and the last power of it (`base`).
\*
\* Eight stories keep the states few. Each starts from other rows and has acts of its own:
\*   loans   ben governs g, is in a group that writes at h, and lends to bot, the agent of ben. bot's key may be stolen.
\*   tenant  ben governs g and lets new in there. The members of each place (`grp:members`) write at / and at g. ben's key may be stolen.
\*   rules   new writes at / and lends to bot, here the agent of new. Rules hold `write` back at g.
\*   agents  bot has what ben lends, what ann gave it at g and what the members of g have there. Its key is changed with and without the old one
\*           or taken away, and ben is taken out of g. Whatever bot does, somebody with its key may have done: there is no `thief` here.
\*   equals  ben and new both let people in at g, and neither governs it. ben also has `pay`, a word whose program says `lend: 'never'`.
\*   guest   bot lets new in by a tied loan of ben's. The members of g let people in there, and new gives and lets a friend in by that.
\*   fills   the group `team` stands at g and writes there. new is in it by name, and ben may say that a link fills it too, which friend has.
\*           ann gives the group something at h, too. ben's key may be stolen.
\*   asks    g has a rule that others have to agree about `pay`, a word of a program. ann has it at /. ben governs g, and may so give
\*           it without having it. How they agree is PowersProposals: here a gift says whether they did (`agreed`).
\*
\* Guards, each left out by one configuration that must violate the invariant beside it. The `-text-` ones aren't guards
\* of the text: there the sentence of POWERS.md, read as written, breaks the invariant, and TRUE is what would have to be said.
\*   Least          -greatest     the greatest set instead of the least                          EveryRightHasARoot
\*   LenderHas      -left         a loan counts though the lender lost what was lent             LineIsLeast
\*   LendsCounts    -lends        `lends: 0` binds no loan                                       LineIsLeast
\*   HereByHead     -here         `here` looks at the place of the loan                          LineIsLeast
\*   TiedStands     -tiedin       who a tied loan let in stays when it ends                      LoanLeavesNothing
\*   HeadOwns       -owner        what a tied loan begins belongs to the agent                   LoanLeavesNothing
\*   TiedByLine     -tiedline     a plain loan from a tied one is plain                          LoanLeavesNothing
\*   DecidesAsks    -decides      a tied loan changes a rule                                     LoanLeavesNothing
\*   TiedGivesNothing  -yes       what is there by a tied loan is given, and stays                LoanLeavesNothing
\*   NeedsAdmit     -admit        giving without `admit`                                         LetInByAdmit
\*   MembersByPlace  -joined       the members of / are everybody in the log                         TenantsPeopleStayThere
\*   Claims "all"   -claims       a tenant says whose a key is, for the whole log                TenantsPeopleStayThere
\*   NextHand       -nexthand     `end {madeBy}` doesn't reach what was made by what it ends     MadeByReachesAll
\*   NoLoop         -loop         `instead` hangs a power on what stands below the old one       NothingHangsOnItself
\*   AboveKept      -above        who begins a subtree leaves out `above`                        RootReaches
\*   Claims "inside"  -text-claims   believed at g alone: ben's key acts there as ann            NoEscalation
\*   LawsStay         -text-laws     a gift leaves out the laws of the power it was given by     NoEscalation
\*   DeviceBounded    -text-device   a loan for g makes a device of its person, everywhere       NoEscalation
\*   TiedNoDevice     -text-tieddevice  a tied loan makes a device, which makes things that stay LoanLeavesNothing
\*   LendsStay        -text-lends    `lends: 0` locks loans, and gifts go past it                NotPassedOn
\*   HolderOnly       -text-ends     "whoever has it" ends what the members have, for all            NobodyRobbed
\*   GiftLetsIn       -text-gift     g takes somebody out who was given something at h           ChildStaysBelow
\*   RecordsLine      -text-madeby   a row names one power, and `me` loans name none             MadeByReachesAll
\* In the story `guest`:
\*   TiedGuest      -tiedguest    who a tied loan let in has what members have like anybody       GuestLeavesNothing
\* In the stories `agents` and `equals`:
\*   OnlyGiftsLetIn     -loanin        whoever is lent something at g is among the members of g    LoanLetsNobodyIn
\*   Rests "all"        -rests         an agent's given powers hold without a key or a person      RestsWithoutPerson
\*         "named"      -restsets      only those that name it rest, and not what members have     RestsWithoutPerson
\*         "given"      -restkey       what an agent without a key has lent on goes on             RestsWithoutPerson
\*   RekeyEnds "all"    -rekey         a key changed without the old one ends nothing              OldKeysLoansAreDead
\*             "last"   -rekeylast     only what the key before it lent ends, and not what an earlier one did  OldKeysLoansAreDead
\*             "loans"  -rekeydevice   loans end, and a device that the old key made stays         OldKeysLoansAreDead
\*   NeverLent          -never         `pay` goes along with a loan that names it                  NeverIsNeverLent
\*   GiverEnds "could"  -takeback      only who governs takes back what another gave               GiverTakesBack
\*             "has"    -endsbyloan    who has the words by a loan ends a given power with them    NobodyRobbed
\*
\* In the story `fills`:
\*   FillerCouldGive  -fillgives    who lets people in says who fills a group that has more than that   NoEscalation
\*   FillInRow        -fillname     what fills a group stands in its name, and a change ends its powers FillTouchesNothingElse
\* In the story `asks`:
\*   GiversAsked      -askgive      who governs gives a program's word past the rule about it           AppWordIsAgreed
\*   UseKept          -askuse       the rule takes the word from whoever has it from further up         WordFromAboveIsKept
\*
\* Left out: that `anchor` can't be had by a group that anybody gets into, rules by agreement but for those, fixed ones and the nearest-place rule in full (PowersRules), limits (PowersLimits), `only`, `except`, `to`, names of
\* words, state sets, invitations, naming another person for an agent, groups in groups, and gifts that
\* take their words from several powers at once. The bound of 8 links is cost alone and isn't there. MaxEntries bounds the
\* acts after the start: what needs more steps in a row isn't seen. Stealing a key and the clock aren't counted.
EXTENDS Naturals, FiniteSets

CONSTANTS Story, MaxEntries,
  Least, LenderHas, LendsCounts, HereByHead, TiedStands, HeadOwns, TiedByLine, DecidesAsks, TiedGivesNothing, NeedsAdmit,
  MembersByPlace, Claims, NextHand, NoLoop, AboveKept,
  LawsStay, DeviceBounded, TiedNoDevice, LendsStay, HolderOnly, GiftLetsIn, RecordsLine,
  OnlyGiftsLetIn, Rests, RekeyEnds, NeverLent, GiverEnds, TiedGuest,
  FillerCouldGive, FillInRow, GiversAsked, UseKept

VARIABLES
  w,       \* the rows: powers, admissions, rules, whether somebody is in the group by hand, what fills it, the clock, and of bot's keys: the one it has (`key`, 0 for none),
           \* the last one it had (`top`) and the last one that somebody else may have (`dead`)
  st,      \* what follows from them (`Solve`), kept so that it is worked out once for each state
  gone,    \* powers that were ended or replaced
  thief,   \* the keys that the thief acts with, {} before the theft
  had,     \* what these could do when the key was stolen
  swept,   \* {<<power, place>>}: what it made was ended, by somebody who governs the place
  robbed,  \* somebody ended what others have, without governing there or standing above
  n        \* acts so far
vars == <<w, st, gone, thief, had, swept, robbed, n>>

Keys == {"ann", "ben", "bot", "new", "friend"}
Boss == IF Story = "rules" THEN "new" ELSE "ben"
\* What '*' holds. `pay` isn't among it
All == {"write", "admit", "govern"}
W == {"write"}
Places == {"/", "g", "g/x", "h"}
Up(t) == CASE t = "/" -> {"/"} [] t = "g" -> {"/", "g"} [] t = "g/x" -> {"/", "g", "g/x"} [] OTHER -> {"/", "h"}
\* `lends` is 0 or anything: a number in between counts down in the same way, and is left out
Below(p) == {t \in Places : p \in Up(t)}
Depth(t) == Cardinality(Up(t))
Any == 9
Min(a, b) == IF a < b THEN a ELSE b

Power(kind, who, by, may, at, till, lends, tied, law, head, base, truth, old) ==
  [kind |-> kind, who |-> who, by |-> by, may |-> may, at |-> at, till |-> till, lends |-> lends, tied |-> tied, law |-> law,
   head |-> head, base |-> base, truth |-> truth, old |-> old, key |-> 0, agreed |-> FALSE]
First(who, may, at, law, by) == Power("given", who, by, may, at, 2, Any, FALSE, law, "-", <<>>, {}, <<>>)
Founder == First("ann", All, "/", FALSE, "ann")
Bens == First("ben", All, "g", TRUE, "ann")
Groups == First("team", W, "h", FALSE, "ann")
Members == First("members", W, "g", FALSE, "ben")
Admin(k, may) == First(k, may, "g", FALSE, "ann")
Starting ==
  CASE Story = "loans" -> {Founder, Bens, Groups}
    [] Story = "tenant" -> {Founder, Bens, First("members", W, "/", FALSE, "ann"), First("members", W, "g", TRUE, "ben")}
    [] Story = "agents" ->
         {Founder, Bens, Members, First("bot", W, "g", FALSE, "ann"),
          Power("me", "bot", "ben", All, "g", 2, Any, FALSE, FALSE, "-", <<>>, {}, <<>>)}
    [] Story = "equals" -> {Founder, Admin("ben", {"write", "admit", "pay"}), Admin("new", {"write", "admit"})}
    [] Story = "guest" -> {Founder, Bens, First("members", {"write", "admit"}, "g", FALSE, "ben")}
    [] Story = "fills" -> {Founder, Bens, First("team", W, "g", TRUE, "ann")}
    [] Story = "asks" -> {Founder, Bens, First("ann", {"pay"}, "/", FALSE, "ann")}
    [] OTHER -> {Founder, Bens, First("new", W, "/", FALSE, "ann")}
\* Who is in the group by name, and whoever has the link
ByHand == IF Story = "fills" THEN "new" ELSE "ben"
ByLink == "friend"

\* Somebody let in: `as` names whose device the key is said to be, and `valid` whether that person says so. `tie` is the
\* tied loan that it hangs on.
Entry(who, by, into, as, valid, base, truth, tie) ==
  [who |-> who, by |-> by, into |-> into, as |-> as, valid |-> valid, base |-> base, truth |-> truth, tie |-> tie, key |-> 0]
\* Each row that bot makes names the key that signed it
Signed(x) == IF x.by = "bot" THEN [x EXCEPT !.key = w.key] ELSE x

\* ---- What follows from the rows ----

\* The powers in whose place n was put, and whoever stands for q now
RECURSIVE Olds(_)
Olds(p) == IF p.old = <<>> THEN {} ELSE {p.old[1]} \cup Olds(p.old[1])
Heirs(q, pw) == {p \in pw : p = q \/ q \in Olds(p)}

\* Where a key counts as the person that its row names
AsPlaces(a) ==
  IF a.valid THEN (IF DeviceBounded THEN Below(a.into) ELSE Places)
  ELSE CASE Claims = "all" -> Places [] Claims = "inside" -> Below(a.into) [] OTHER -> {}
\* <<name, where, by which line it has that name>>
Names(k, s) == {<<k, Places, {}>>} \cup {<<a.as, AsPlaces(a), a.truth>> : a \in {b \in s.in : b.who = k /\ b.as # "-"}}
\* Where k was let in, by an admission or by a given power that names it. A loan lets nobody in
InAt(k, r, s) ==
  {a.into : a \in {b \in s.in : b.who = k}}
    \cup (IF GiftLetsIn THEN {p.at : p \in {q \in r.pw : q.who = k /\ (OnlyGiftsLetIn => q.kind = "given") /\ s.x[q] # {}}} ELSE {})
InLog(k, r, s) == InAt(k, r, s) # {} \/ (k = "bot" /\ InAt(Boss, r, s) # {})

\* Whoever is in there only by tied loans has what members have there as long as those, and tied
MemberBy(k, p, r, s) ==
  LET at == IF MembersByPlace THEN Up(p.at) ELSE Places
      as == {a \in s.in : a.who = k /\ a.into \in at}
  IN IF InAt(k, r, s) \cap at = {} THEN {}
     ELSE IF TiedGuest /\ as # {} /\ (\A a \in as : a.tie # <<>>) /\ (\A q \in r.pw : q.who = k => q.at \notin at)
     THEN {<<Places, {a.tie[1]}>> : a \in as}
     ELSE {<<Places, {}>>}
InTeam(k, r) == (r.team /\ k = ByHand) \/ (r.fill = "link" /\ k = ByLink)
\* How k comes under the `who` of p: <<where, line>>. Whom a loan names has it without being in
Via(k, p, r, s) ==
  IF p.kind = "given" /\ ~InLog(k, r, s) THEN {}
  ELSE {<<m[2], m[3]>> : m \in {i \in Names(k, s) : i[1] = p.who \/ (p.who = "team" /\ InTeam(i[1], r))}}
    \cup (IF p.who = "members" THEN MemberBy(k, p, r, s) ELSE {})
\* Without a key an agent has nothing, and so has whoever it lent to. What was given to it, by its name or by a set that it is in,
\* also rests while the person who answers for it isn't in at the place of that power or above
Resting(p, r, s) ==
  \/ /\ p.kind = "given"
     /\ Rests \in {"all", "given"} \/ (Rests = "named" /\ p.who = "bot")
     /\ r.key = 0 \/ InAt(Boss, r, s) \cap Up(p.at) = {}
  \/ p.kind # "given" /\ Rests = "all" /\ r.key = 0
\* `pay` only by given powers, by no device that a loan made, and for no agent. This is asked at each use, and so a loan may
\* name the word: it may be older than the program that says `never`
Unlendable(k, p, v) == IF NeverLent /\ (k = "bot" \/ p.kind # "given" \/ v[2] # {}) THEN {"pay"} ELSE {}
\* The lines that k has by p
Has(k, p, r, s) ==
  IF k = "bot" /\ Resting(p, r, s) THEN {}
  ELSE {b \in UNION {{[c EXCEPT !.may = @ \ Unlendable(k, p, v), !.pl = @ \cap v[1], !.line = @ \cup v[2],
                               !.tied = @ \/ (p.who = "members" /\ \E q \in v[2] : q.kind # "given" /\ q.tied)] : c \in s.x[p]} :
                       v \in Via(k, p, r, s)} : b.pl # {} /\ b.may # {}}

From(p, r) == IF p.kind = "me" THEN r.pw ELSE Heirs(p.base[1], r.pw)
Link(p, b) ==
  [may |-> b.may \cap p.may, pl |-> b.pl \cap Below(p.at), h |-> IF HereByHead THEN b.h ELSE p.at,
   left |-> Min(b.left, p.lends),
   till |-> Min(b.till, p.till), head |-> IF b.head = "-" THEN p.by ELSE b.head,
   tied |-> p.tied \/ (TiedByLine /\ b.tied), law |-> p.law \/ b.law, line |-> b.line \cup {p}]
Lines(p, r, s) ==
  IF p.till <= r.now THEN {}
  ELSE IF p.kind = "given"
  THEN {[may |-> p.may, pl |-> Below(p.at), h |-> p.at, left |-> p.lends, till |-> p.till, head |-> "-", tied |-> FALSE,
         law |-> p.law, line |-> {p}]}
  ELSE LET above == UNION {IF p.kind = "me" \/ LenderHas THEN Has(p.by, q, r, s) ELSE s.x[q] : q \in From(p, r)}
       IN {l \in {Link(p, b) : b \in {c \in above : LendsCounts => c.left # 0}} : l.may # {} /\ l.pl # {}}

\* A device that an agent made is a loan of its own
Lent(a) == a.by = "bot" /\ a.as # "-"
Counts(a, r, s) ==
  /\ ~(Lent(a) /\ Rests = "all" /\ r.key = 0)
  /\ \/ a.tie = <<>>
     \/ ~TiedStands
     \/ \E q \in Heirs(a.tie[1], r.pw) : \E b \in s.x[q] : "admit" \in b.may /\ a.into \in b.pl
Round(r, s) == [x |-> [p \in r.pw |-> Lines(p, r, s)], in |-> {a \in r.ad : Counts(a, r, s)}]
\* 16 rounds are more than there are rows, so that the least set is always reached
RECURSIVE Rounds(_, _, _)
Rounds(r, s, k) == LET next == Round(r, s) IN IF k = 0 \/ next = s THEN s ELSE Rounds(r, next, k - 1)
Everything == [may |-> All, pl |-> Places, h |-> "/", left |-> Any, till |-> 2, head |-> "-", tied |-> FALSE, law |-> FALSE, line |-> {}]
Solve(r) ==
  Rounds(r, IF Least THEN [x |-> [p \in r.pw |-> {}], in |-> {}] ELSE [x |-> [p \in r.pw |-> {Everything}], in |-> r.ad], 16)

\* ---- Use: the rules are asked ----

\* The nearest place that governs itself. What was given above it also passes the rules from there up
Governing(t) == {u \in Up(t) : u = "/" \/ \E r \in w.ru : r.at = u /\ "govern" \in r.may}
Nearest(t) == CHOOSE u \in Governing(t) : \A v \in Governing(t) : Depth(v) <= Depth(u)
Asked(t, h) == {r \in w.ru : r.at \in Up(t) /\ (Depth(r.at) >= Depth(Nearest(t)) \/ Depth(h) < Depth(Nearest(t)))}
GovernsAbove(k, t, at) ==
  \E p \in w.pw : \E b \in Has(k, p, w, st) : "govern" \in b.may /\ t \in b.pl /\ b.h \in Up(at) \ {at}
\* A rule that others have to agree about a program's word is asked when somebody is given it (`GiveWord`), and not when it is used.
\* `pay` is the one word here that such a rule is about
\* k may do c at t by line b
CanBy(k, b, c, t) ==
  /\ c \in b.may /\ t \in b.pl
  /\ \A r \in Asked(t, b.h) : c \in r.may =>
       (("here" \in r.ways /\ b.h \in Below(r.at)) \/ ("above" \in r.ways /\ GovernsAbove(k, t, r.at))
         \/ ("agree" \in r.ways /\ (UseKept \/ b.h \in Below(r.at))))
\* <<power, line>> that k can go by
Hands(k) == UNION {{<<p, b>> : b \in Has(k, p, w, st)} : p \in w.pw}
Able(k, hand, words, t) == \A c \in words : CanBy(k, hand[2], c, t)
Can(k, c, t) == \E hand \in Hands(k) : CanBy(k, hand[2], c, t)
\* <<word, place, whether a law goes with it>>. Whoever has it without one has it with one too
Rights(k) ==
  {r \in All \X Places \X BOOLEAN : \E hand \in Hands(k) : CanBy(k, hand[2], r[1], r[2]) /\ (hand[2].law => r[3])}

\* ---- Acts ----

RowsAndKeys(pw, ad, ru, team, now, key, top, dead) ==
  LET r == [pw |-> pw, ad |-> ad, ru |-> ru, team |-> team, now |-> now, key |-> key, top |-> top, dead |-> dead, fill |-> w.fill]
  IN w' = r /\ st' = Solve(r)
Rows(pw, ad, ru, team, now) == RowsAndKeys(pw, ad, ru, team, now, w.key, w.top, w.dead)
Counted == n < MaxEntries /\ n' = n + 1
NoTheft == UNCHANGED <<thief, had>>
\* After the theft only the thief makes anything. The others end things
HasKey(k) == k = "bot" => w.key # 0
Acts(k) == HasKey(k) /\ (thief = {} \/ k \in thief)
AddPower(p) ==
  /\ Signed(p) \notin w.pw \cup gone
  /\ Rows(w.pw \cup {Signed(p)}, w.ad, w.ru, w.team, w.now)
  /\ UNCHANGED <<gone, swept, robbed>> /\ NoTheft
AddEntry(a) ==
  /\ \A b \in w.ad : ~(b.who = a.who /\ b.into = a.into /\ b.as = a.as)
  /\ Rows(w.pw, w.ad \cup {Signed(a)}, w.ru, w.team, w.now)
  /\ UNCHANGED <<gone, swept, robbed>> /\ NoTheft

Passes(hand) == LendsCounts => hand[2].left # 0
\* To lend takes `admit`, but for one's own agent
MayLendTo(k, to, at) == (to = "bot" /\ k = Boss) \/ \E hand \in Hands(k) : Passes(hand) /\ Able(k, hand, {"admit"}, at)

MeLoans ==
  CASE Story = "loans" -> {<<"ben", "bot", "/">>, <<"ben", "bot", "g">>, <<"bot", "ben", "g">>, <<"bot", "new", "g">>}
    [] Story = "rules" -> {<<"new", "bot", "/">>}
    [] Story = "agents" -> {<<"bot", "new", "g">>}
    [] Story = "equals" -> {<<"ben", "bot", "g">>}
    [] Story = "guest" -> {<<"ben", "bot", "g">>}
    [] Story = "asks" -> {<<"ann", "new", "g">>}
    [] OTHER -> {}
\* Plain, tied, or not to be lent on
LendMe(l, lock) ==
  /\ Counted /\ Acts(l[1])
  /\ Story = "guest" => lock = "tied"
  /\ \E hand \in Hands(l[1]) : Passes(hand)
  /\ MayLendTo(l[1], l[2], l[3])
  /\ AddPower(Power("me", l[2], l[1], IF Story \in {"equals", "asks"} THEN All \cup {"pay"} ELSE All, l[3], 2, IF lock = "lends" THEN 0 ELSE Any, lock = "tied", FALSE, "-", <<>>, {}, <<>>))

OneLoans ==
  CASE Story = "loans" -> {<<"ben", "bot">>, <<"bot", "ben">>} [] Story = "rules" -> {<<"new", "bot">>}
    [] Story = "agents" -> {<<"bot", "new">>} [] Story = "equals" -> {<<"ben", "bot">>} [] OTHER -> {}
LendOne(l, hand, at) ==
  /\ Counted /\ Acts(l[1])
  /\ Passes(hand)
  /\ at = "g" \/ at = hand[1].at
  /\ at \in hand[2].pl
  /\ Able(l[1], hand, hand[2].may, at)
  /\ MayLendTo(l[1], l[2], at)
  /\ AddPower(Power("lent", l[2], l[1], hand[2].may, at, 2, Any, FALSE, hand[2].law, "-", <<hand[1]>>, hand[2].line, <<>>))

Gifts ==
  CASE Story = "loans" -> {<<"bot", "new", All, "g">>}
    [] Story = "tenant" -> {<<"ann", "new", W, "h">>, <<"ben", "new", All, "g">>, <<"new", "bot", All, "g">>, <<"new", "bot", W, "h">>}
    [] Story = "equals" -> {<<"ben", "new", {"write", "pay"}, "g">>, <<"ben", "bot", {"write", "pay"}, "g">>, <<"new", "bot", W, "g">>}
    [] Story = "guest" -> {<<"new", "bot", W, "g">>}
    [] Story = "fills" -> {<<"ann", "team", W, "h">>}
    [] OTHER -> {}
\* What was lent is given as if it were one's own, unless a tied loan is on the line
Own(b) == ~b.tied
Give(g, hand, law, lends) ==
  /\ Counted /\ Acts(g[1])
  /\ Able(g[1], hand, g[3], g[4])
  /\ NeedsAdmit => Able(g[1], hand, {"admit"}, g[4])
  /\ TiedGivesNothing => Own(hand[2])
  /\ LawsStay => (hand[2].law => law)
  /\ ~hand[2].law => ~law
  /\ LendsStay => hand[2].left # 0
  \* Where a gift lets nobody in, they have to be in already
  /\ (~GiftLetsIn /\ g[2] \in Keys) => InLog(g[2], w, st)
  /\ AddPower(Power("given", g[2], g[1], g[3], g[4], hand[2].till, lends, FALSE, law, hand[2].head, <<hand[1]>>, hand[2].line, <<>>))

\* Whoever governs g gives a program's word without having it, and passes the rules about that word as well
GiveWord(k, hand, to, agreed) ==
  /\ Counted /\ Acts(k) /\ Story = "asks" /\ k \in {"ann", "ben"}
  /\ Able(k, hand, {"govern", "admit"}, "g")
  /\ Own(hand[2])
  /\ GiversAsked => \A r \in Asked("g", hand[2].h) : "pay" \in r.may => agreed
  /\ AddPower([Power("given", to, k, {"pay"}, "g", hand[2].till, Any, FALSE, hand[2].law, hand[2].head, <<hand[1]>>, hand[2].line, <<>>)
                EXCEPT !.agreed = agreed])

\* What is let in by a line that is tied hangs on its tied loan: by what members have, that is the loan that let them in
Tie(hand) ==
  IF ~hand[2].tied THEN <<>>
  ELSE IF hand[1].who = "members" THEN <<CHOOSE q \in hand[2].line : q.kind # "given" /\ q.tied>>
  ELSE <<hand[1]>>
\* In the story `guest` only the agent lets `new` in, so that `new` is nobody but a tied guest, and `new` lets in a friend
LetIn(k, hand) ==
  /\ Counted /\ Acts(k)
  /\ \/ Story \in {"loans", "tenant"} /\ k \in {"ben", "bot"}
     \/ Story = "guest" /\ k \in {"bot", "new"}
  /\ Able(k, hand, {"admit"}, "g")
  /\ AddEntry(Entry(IF k = "new" THEN "friend" ELSE "new", k, "g", "-", FALSE, <<hand[1]>>, hand[2].line, Tie(hand)))
\* By the word `device`, which ben lent along with everything
MakeDevice(hand) ==
  /\ Counted /\ Acts("bot") /\ Story \in {"loans", "agents", "equals"}
  /\ hand[1].kind = "me" /\ hand[1].by = "ben"
  /\ TiedNoDevice => ~hand[2].tied
  \* A device of somebody is a way to pass on, as a loan is
  /\ LendsStay => hand[2].left # 0
  /\ AddEntry(Entry("new", "bot", hand[1].at, "ben", TRUE, <<hand[1]>>, hand[2].line, Tie(hand)))
\* A tenant says that its own key is ann's
Claim(hand) ==
  /\ Counted /\ Acts("ben") /\ Story = "tenant"
  /\ Able("ben", hand, {"admit"}, "g")
  /\ AddEntry(Entry("new", "ben", "g", "ann", FALSE, <<hand[1]>>, hand[2].line, <<>>))

Begin(k, hand) ==
  /\ Counted /\ Acts(k) /\ k # "ann" /\ Story \notin {"agents", "guest", "fills", "asks"}
  /\ \A r \in w.ru : r.at # "g/x"
  /\ Able(k, hand, {"govern"}, "g/x")
  /\ LET owner == IF hand[2].tied /\ HeadOwns THEN hand[2].head ELSE k
         p == Power("given", owner, k, hand[2].may, "g/x", hand[2].till, Any, FALSE, hand[2].law, hand[2].head, <<hand[1]>>, hand[2].line, <<>>)
         r == [at |-> "g/x", may |-> {"govern"}, ways |-> IF AboveKept THEN {"here", "above"} ELSE {"here"}, base |-> <<hand[1]>>, truth |-> hand[2].line]
     IN /\ p \notin w.pw \cup gone
        /\ Rows(w.pw \cup {p}, w.ad, w.ru \cup {r}, w.team, w.now)
  /\ UNCHANGED <<gone, swept, robbed>> /\ NoTheft

\* A rule of g about `write`. Only who governs above g leaves out `above`
SetRule(k, hand, ways) ==
  /\ Counted /\ Acts(k)
  /\ \/ Story = "rules" /\ k \in {"ann", "ben"}
     \/ Story = "loans" /\ k = "bot"
  /\ \A r \in w.ru : r.at # "g"
  /\ Able(k, hand, {"govern"}, "g")
  /\ "above" \in ways \/ hand[2].h = "/"
  /\ DecidesAsks => ~hand[2].tied
  /\ Rows(w.pw, w.ad, w.ru \cup {[at |-> "g", may |-> W, ways |-> ways, base |-> <<hand[1]>>, truth |-> hand[2].line]}, w.team, w.now)
  /\ UNCHANGED <<gone, swept, robbed>> /\ NoTheft

Instead(p, old) ==
  /\ p \notin w.pw \cup gone
  /\ Rows((w.pw \ {old}) \cup {p}, w.ad, w.ru, w.team, w.now)
  /\ gone' = gone \cup {old}
  /\ UNCHANGED <<swept, robbed>> /\ NoTheft
\* ben puts a shorter power in the place of ben's own, or one that hangs on a loan
Replace(hand) ==
  /\ Counted /\ Acts("ben") /\ Story = "loans"
  /\ Bens \in w.pw
  /\ \/ /\ hand[1] = Bens
        /\ Instead(Power("given", "ben", "ben", All, "g", 1, Any, FALSE, TRUE, "-", <<Bens>>, {Bens}, <<Bens>>), Bens)
     \/ /\ hand[1].kind = "lent" /\ hand[2].may = All /\ "g" \in hand[2].pl
        /\ NoLoop => Bens \notin hand[2].line
        /\ Instead(Power("lent", "ben", "ben", All, "g", 2, Any, FALSE, TRUE, "-", <<hand[1]>>, hand[2].line, <<Bens>>), Bens)

GovernsAt(k, t) == Can(k, "govern", t)
StandsAbove(k, p) == (p.kind # "given" /\ p.by = k) \/ \E b \in st.x[p] : \E q \in b.line \ {p} : q \in w.pw /\ Via(k, q, w, st) # {}
\* Whoever could give p now, by one line of their own, takes back what somebody else gave
CouldGive(k, p) ==
  /\ p.kind = "given"
  /\ \E hand \in Hands(k) :
       /\ Own(hand[2]) /\ hand[2].left # 0 /\ hand[2].till >= p.till /\ (hand[2].law => p.law)
       /\ Able(k, hand, p.may \cup {"admit"}, p.at)
MayEnd(k, p) ==
  \/ p.who = k
  \/ ~HolderOnly /\ Via(k, p, w, st) # {}
  \/ StandsAbove(k, p)
  \/ GovernsAt(k, p.at)
  \/ GiverEnds = "could" /\ CouldGive(k, p)
  \/ GiverEnds = "has" /\ p.kind = "given" /\ \E hand \in Hands(k) : Able(k, hand, p.may, p.at)
End(k, p) ==
  /\ Counted /\ HasKey(k)
  /\ p # Founder
  /\ MayEnd(k, p)
  /\ Rows(w.pw \ {p}, w.ad, w.ru, w.team, w.now)
  /\ gone' = gone \cup {p}
  /\ robbed' = (robbed \/ ~(p.who = k \/ StandsAbove(k, p) \/ GovernsAt(k, p.at) \/ CouldGive(k, p)))
  /\ UNCHANGED swept /\ NoTheft

Leave ==
  /\ Counted /\ Story \in {"loans", "fills"} /\ w.team
  /\ Rows(w.pw, w.ad, w.ru, FALSE, w.now)
  /\ UNCHANGED <<gone, swept, robbed>> /\ NoTheft

\* ben says who fills the group, or puts somebody into it. Each takes what it takes to give all that the group has
MayFill(k) ==
  /\ Story = "fills" /\ k = "ben"
  /\ \E hand \in Hands(k) : Own(hand[2]) /\ Able(k, hand, {"admit"}, "g")
  /\ FillerCouldGive => \A p \in w.pw : p.who = "team" => CouldGive(k, p)
Refill(k, fill) ==
  /\ Counted /\ Acts(k) /\ MayFill(k)
  /\ fill # w.fill
  /\ LET named == IF FillInRow THEN {} ELSE {p \in w.pw : p.who = "team"}
         r == [w EXCEPT !.fill = fill, !.pw = @ \ named]
     IN w' = r /\ st' = Solve(r) /\ gone' = gone \cup named
  /\ UNCHANGED <<swept, robbed>> /\ NoTheft
PutIn(k) ==
  /\ Counted /\ Acts(k) /\ MayFill(k)
  /\ ~w.team
  /\ Rows(w.pw, w.ad, w.ru, TRUE, w.now)
  /\ UNCHANGED <<gone, swept, robbed>> /\ NoTheft

\* Somebody is taken out of g: what let them in there ends, and what names them there
TakeOut(k, x) ==
  /\ Counted
  /\ \/ Story = "tenant" /\ <<k, x>> \in {<<"ben", "new">>, <<"ann", "ben">>}
     \/ Story = "agents" /\ <<k, x>> = <<"ann", "ben">>
  /\ GovernsAt(k, "g")
  /\ LET ps == {p \in w.pw : p.who = x /\ p.at \in Below("g")}
         as == {a \in w.ad : a.who = x /\ a.into \in Below("g")}
     IN /\ ps \cup as # {}
        /\ Rows(w.pw \ ps, w.ad \ as, w.ru, w.team, w.now)
        /\ gone' = gone \cup ps
  /\ UNCHANGED <<swept, robbed>> /\ NoTheft

\* `end {madeBy: q}` beside `end {id: q}`, by who governs `at`. The rows that q made, and by these, and so on
Recorded(r) == IF RecordsLine THEN r.truth ELSE IF r.base = <<>> THEN {} ELSE {r.base[1]}
RECURSIVE Made(_)
Made(S) ==
  LET next == S \cup {p \in w.pw \cup gone : Recorded(p) \cap S # {}} IN IF next = S \/ ~NextHand THEN S ELSE Made(next)
Sweep(k, q, at) ==
  /\ Counted /\ Story \in {"loans", "tenant"}
  /\ <<k, at>> \in {<<"ann", "/">>, <<"ben", "g">>}
  /\ GovernsAt(k, at)
  /\ q # Founder /\ <<q, at>> \notin swept
  /\ k = "ben" => q.by = "ben" /\ q.kind # "given"
  /\ LET made == Made({q})
         ps == {p \in w.pw : p = q \/ (p.at \in Below(at) /\ (p \in made \/ Recorded(p) \cap made # {}))}
         \* A device of one's own is one's own matter, wherever it was let in
         as == {a \in w.ad : Recorded(a) \cap made # {} /\ (a.into \in Below(at) \/ (a.valid /\ a.as = k))}
         rs == {r \in w.ru : Recorded(r) \cap made # {} /\ r.at \in Below(at)}
     IN Rows(w.pw \ ps, w.ad \ as, w.ru \ rs, w.team, w.now) /\ gone' = gone \cup ps
  /\ swept' = swept \cup {<<q, at>>}
  /\ UNCHANGED robbed /\ NoTheft

\* Another key for bot. The old one signs it and nothing ends, or ben does, who answers for bot. Then somebody else may have had each
\* key until now, as one of them may have signed the next: what bot lent by any of them ends, and the devices it made
Rekey(signed) ==
  /\ Counted /\ Story = "agents"
  /\ IF signed THEN w.key # 0 ELSE InLog(Boss, w, st)
  /\ LET ends(x) == ~signed /\ x.by = "bot" /\ (RekeyEnds \in {"all", "loans"} \/ (RekeyEnds = "last" /\ x.key = w.key))
         ps == {p \in w.pw : p.kind # "given" /\ ends(p)}
         as == {a \in w.ad : Lent(a) /\ RekeyEnds # "loans" /\ ends(a)}
     IN /\ RowsAndKeys(w.pw \ ps, w.ad \ as, w.ru, w.team, w.now, w.top + 1, w.top + 1, IF signed THEN w.dead ELSE w.top)
        /\ gone' = gone \cup ps
  /\ UNCHANGED <<swept, robbed>> /\ NoTheft
\* Either of the two takes the key away
Unkey ==
  /\ Counted /\ Story = "agents" /\ w.key # 0
  /\ RowsAndKeys(w.pw, w.ad, w.ru, w.team, w.now, 0, w.top, w.dead)
  /\ UNCHANGED <<gone, swept, robbed>> /\ NoTheft

Steal(k) ==
  /\ thief = {}
  /\ <<Story, k>> \in {<<"loans", "bot">>, <<"tenant", "ben">>, <<"fills", "ben">>}
  /\ Hands(k) # {}
  \* The thief has more keys, which nobody gave anything yet
  /\ LET keys == {k} \cup {j \in {"bot", "new"} \cup (IF Story = "fills" THEN {"friend"} ELSE {}) : Hands(j) = {}}
     IN thief' = keys /\ had' = UNION {Rights(j) : j \in keys}
  /\ UNCHANGED <<w, st, gone, swept, robbed, n>>

Tick ==
  /\ Story = "loans" /\ w.now = 0
  /\ Rows(w.pw, w.ad, w.ru, w.team, 1)
  /\ UNCHANGED <<gone, swept, robbed, n>> /\ NoTheft

Init ==
  /\ w = [pw |-> Starting,
          ad |-> {Entry("ann", "ann", "/", "-", FALSE, <<>>, {}, <<>>), Entry("ben", "ann", "g", "-", FALSE, <<>>, {}, <<>>)}
            \cup (IF Story = "rules" THEN {Entry("new", "ann", "/", "-", FALSE, <<>>, {}, <<>>)} ELSE {})
            \cup (IF Story = "agents" THEN {Entry("bot", "ben", "g", "-", FALSE, <<>>, {}, <<>>)} ELSE {})
            \cup (IF Story = "fills" THEN {Entry(k, "ann", "g", "-", FALSE, <<>>, {}, <<>>) : k \in {"new", "friend"}} ELSE {}),
          ru |-> IF Story = "asks" THEN {[at |-> "g", may |-> {"pay"}, ways |-> {"agree"}, base |-> <<>>, truth |-> {}]} ELSE {},
          team |-> TRUE, fill |-> "hand", now |-> 0, key |-> 1, top |-> 1, dead |-> 0]
  /\ st = Solve(w)
  /\ gone = {} /\ thief = {} /\ had = {} /\ swept = {} /\ robbed = FALSE /\ n = 0

Next ==
  \/ \E l \in MeLoans : \E lock \in {"none", "tied", "lends"} : LendMe(l, lock)
  \/ \E l \in OneLoans : \E hand \in Hands(l[1]) : \E at \in {"g", hand[1].at} : LendOne(l, hand, at)
  \/ \E g \in Gifts : \E hand \in Hands(g[1]) : \E law \in BOOLEAN : \E lends \in {0, Any} : Give(g, hand, law, lends)
  \/ \E k \in Keys : \E hand \in Hands(k) :
       LetIn(k, hand) \/ Begin(k, hand) \/ \E ways \in {{"here"}, {"here", "above"}} : SetRule(k, hand, ways)
  \/ \E hand \in Hands("bot") : MakeDevice(hand)
  \/ \E hand \in Hands("ben") : Claim(hand) \/ Replace(hand)
  \/ \E k \in Keys : \E p \in w.pw : End(k, p)
  \/ \E k \in {"ann", "ben"} : \E hand \in Hands(k) : \E to \in {"ben", "new"} : \E agreed \in BOOLEAN : GiveWord(k, hand, to, agreed)
  \/ Leave
  \/ \E fill \in {"hand", "link"} : Refill("ben", fill)
  \/ PutIn("ben")
  \/ \E signed \in BOOLEAN : Rekey(signed)
  \/ Unkey
  \/ \E k \in {"ann", "ben"} : \E x \in {"ben", "new"} : TakeOut(k, x)
  \/ \E k \in {"ann", "ben"} : \E at \in {"/", "g"} : \E q \in w.pw \cup gone : Sweep(k, q, at)
  \/ \E k \in Keys : Steal(k)
  \/ Tick

\* ---- Invariants ----

\* Whoever acts with stolen keys never does more than these could, all that loans let them do included
NoEscalation == \A k \in thief : Rights(k) \subseteq had

\* Each word at each place has a finite line to a given power, which names no power twice. Worked out apart from `Solve`
RECURSIVE Rooted(_, _, _, _)
Rooted(p, c, t, seen) ==
  /\ c \in p.may /\ t \in Below(p.at)
  /\ \/ p.kind = "given"
     \/ \E q \in From(p, w) \ seen : (\E v \in Via(p.by, q, w, st) : t \in v[1]) /\ Rooted(q, c, t, seen \cup {q})
EveryRightHasARoot == \A p \in w.pw : \A b \in st.x[p] : \A c \in b.may : \A t \in b.pl : Rooted(p, c, t, {p})

\* No link has more than what the lender has now, and the lender can do all that the borrower can by it
LineIsLeast == \A p \in {q \in w.pw : q.kind # "given"} : \A b \in st.x[p] :
  /\ \E q \in From(p, w) : \E a \in Has(p.by, q, w, st) :
       /\ a.left # 0
       /\ b.may \subseteq a.may \cap p.may /\ b.pl \subseteq a.pl \cap Below(p.at)
       /\ b.till <= a.till /\ b.till <= p.till
       /\ (a.tied => b.tied) /\ (a.law => b.law)
  /\ \A c \in b.may : \A t \in b.pl : CanBy(p.who, b, c, t) => Can(p.by, c, t)

\* What was made by a line with a tied loan on it is there only as long as that, or belongs to the person at its head
TiedOn(line) == \E q \in line : q.kind # "given" /\ q.tied
LoanLeavesNothing ==
  /\ \A p \in w.pw : p.kind = "given" /\ TiedOn(p.truth) => p.who = p.head
  /\ \A a \in st.in : TiedOn(a.truth) => \E q \in Heirs(a.base[1], w.pw) : st.x[q] # {}
  /\ \A r \in w.ru : r.at = "g" => ~TiedOn(r.truth)

\* A tied guest gives nobody anything, and whom they let in is in only while the loan is (story "guest")
GuestLeavesNothing == Story = "guest" =>
  /\ \A p \in w.pw : p.by \notin {"new", "friend"}
  /\ \A a \in st.in : a.who \in {"new", "friend"} => \E q \in w.pw : q.kind = "me" /\ q.who = "bot" /\ q.tied

\* After `end {madeBy: q}` nothing is there that q made, or what q made
RECURSIVE Reaches(_, _)
Reaches(line, q) == q \in line \/ \E p \in line : Reaches(p.truth, q)
MadeByReachesAll == \A s \in swept :
  /\ \A p \in w.pw : p.at \in Below(s[2]) => ~Reaches(p.truth, s[1])
  /\ \A a \in w.ad : a.into \in Below(s[2]) => ~Reaches(a.truth, s[1])
  /\ \A r \in w.ru : r.at \in Below(s[2]) => ~Reaches(r.truth, s[1])

LetInByAdmit == \A p \in w.pw : (p.kind = "given" /\ p.base # <<>>) => "admit" \in p.base[1].may
NotPassedOn == \A p \in w.pw : (p.kind = "given" /\ p.base # <<>> /\ p.at # "g/x") => p.base[1].lends # 0
NobodyRobbed == ~robbed

\* No power is above itself in its own line
RECURSIVE Upwards(_)
Upwards(S) == LET next == S \cup UNION {Heirs(p.base[1], w.pw) : p \in {q \in S : q.kind = "lent"}} IN IF next = S THEN S ELSE Upwards(next)
NothingHangsOnItself == \A p \in {q \in w.pw : q.kind = "lent"} : p \notin Upwards(Heirs(p.base[1], w.pw))

RootReaches == \A t \in Places : Can("ann", "govern", t)
\* Nothing done at g takes what ann gave at h (story "tenant")
ChildStaysBelow == \A p \in w.pw : (p.by = "ann" /\ p.who = "new" /\ p.at = "h") => Can("new", "write", "h")
\* Whom g let in has nothing at / or h but what ann gave there (story "tenant")
TenantsPeopleStayThere ==
  (\E c \in All : \E t \in {"/", "h"} : Can("new", c, t)) => \E p \in w.pw : p.who = "new" /\ p.by = "ann"

\* Whom no admission and no given power names has nothing but what is lent to them
LoanLetsNobodyIn == \A k \in Keys :
  ((\A a \in st.in : a.who # k) /\ (\A p \in w.pw : p.kind = "given" => p.who # k)) => \A hand \in Hands(k) : hand[1].kind # "given"

\* Worked out from the rows and not by `InAt`
IsIn(k, at) ==
  \/ \E a \in st.in : a.who = k /\ a.into \in Up(at)
  \/ \E p \in w.pw : p.kind = "given" /\ p.who = k /\ p.at \in Up(at) /\ p.till > w.now
RestsWithoutPerson ==
  /\ \A hand \in Hands("bot") : hand[1].kind = "given" => (w.key # 0 /\ IsIn(Boss, hand[1].at))
  /\ w.key = 0 =>
       /\ \A p \in w.pw : (p.kind # "given" /\ p.by = "bot") => st.x[p] = {}
       /\ \A a \in st.in : ~Lent(a)

\* Nothing stands that bot lent by a key that somebody else may have had
OldKeysLoansAreDead ==
  /\ \A p \in w.pw : (p.kind # "given" /\ p.by = "bot") => p.key > w.dead
  /\ \A a \in w.ad : Lent(a) => a.key > w.dead

\* Whoever can `pay` was given just that by their name, and is no agent
NeverIsNeverLent == \A k \in Keys : \A t \in Places : Can(k, "pay", t) =>
  k # "bot" /\ \E p \in w.pw : p.kind = "given" /\ p.who = k /\ "pay" \in p.may /\ t \in Below(p.at)

\* ben, who doesn't govern g, ends each power that was given there, whoever gave it (story "equals")
GiverTakesBack ==
  Admin("ben", {"write", "admit", "pay"}) \in w.pw => \A p \in w.pw : (p.kind = "given" /\ p.at = "g") => MayEnd("ben", p)

\* Another filling of a group changes no power, no rule, and nobody who was put into it by name (story "fills")
FillTouchesNothingElse == [][w'.fill # w.fill => (w'.pw = w.pw /\ w'.ru = w.ru /\ w'.team = w.team)]_vars
\* The rule about a program's word holds something back: whoever can use it there has it by what the others agreed to, or from ann, who
\* had it before the rule and may make others act for all that ann is (story "asks")
AnnsWord == First("ann", {"pay"}, "/", FALSE, "ann")
AppWordIsAgreed == Story = "asks" =>
  \A k \in Keys : \A t \in {"g", "g/x"} : \A hand \in Hands(k) : CanBy(k, hand[2], "pay", t) => \E q \in hand[2].line : q.agreed \/ q = AnnsWord
\* And it takes the word from nobody
WordFromAboveIsKept == Story = "asks" /\ AnnsWord \in w.pw => Can("ann", "pay", "g")

\* To be violated: that the model isn't empty of what it is about
NothingBegins == \A r \in w.ru : r.at # "g/x"
====
