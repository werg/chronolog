---- MODULE DomainBegins ----
\* Bounded model of a domain that begins while others write (docs/ONE_TREE.md, "Domains that begin later").
\* A setting makes the topic at a name the beginning of a domain. Until then the name and all below it are in the domain
\* above, `old`; from the setting's POSITION on they are in `new`. The position is that of any change of the rules
\* (OrderedRules): its own date, but never before the end of what the rules have closed. The rules may refuse it too.
\* An entry stands in the domain that its author wrote it to, at its date. Authors write what they like where they like,
\* also below the name in `old` when it has moved, and in `new` when it isn't there: only the rules decide what counts.
\* Devices hear of entries and of the rules in any order. An entry of `new` that comes before the setting is KEPT until
\* the rules are read, and what a device judged before it is judged again when it reads more of the rules.
\* Whoever makes the setting refuses that where it holds an entry below the name. Others may have made one that it
\* hasn't heard of: a topic that is STRANDED. It is read where it was, and takes nothing any more.
\* When entries themselves are final is decided beside this (PageLogFold, OrderedRules).
EXTENDS Naturals, FiniteSets

CONSTANTS Tmax

Devices == {1, 2}
Entries == {1, 2}
Times == 1..Tmax

VARIABLES
  setting, \* none, made, placed or refused
  dated,   \* When the setting says it was made, while the rules haven't decided about it
  pos,     \* Where it was placed
  closed,  \* No change of the rules will ever have a position up to here
  saw,     \* The entries that its maker held
  dom,     \* The domain that each entry was written to (none: not written yet)
  at,      \* Its date
  rules,   \* What each device has read of the rules
  said,    \* What each device says of each entry (none: it doesn't hold it)
  shown    \* What was first said of it by a device that called it final

vars == <<setting, dated, pos, closed, saw, dom, at, rules, said, shown>>

Max(a, b) == IF a > b THEN a ELSE b

\* From where on the name is in `new`, as somebody who has read `r` sees it: provisionally where the setting isn't placed
From(r) == IF r.setting = "placed" THEN r.pos ELSE Max(r.dated, r.upto + 1)
Begun(r, t) == r.setting \in {"made", "placed"} /\ t >= From(r)
\* The domain that the name is in at t: also how somebody finds a stranded topic, as it was
DomainAt(r, t) == IF Begun(r, t) THEN "new" ELSE "old"

Judge(r, d, t) ==
  IF d = "old" THEN (IF Begun(r, t) THEN "refused" ELSE "counts")
  ELSE IF Begun(r, t) THEN "counts"
  ELSE IF r.setting = "none" /\ r.upto < t THEN "kept"
  ELSE "refused"

\* What a device holds is final where the rules it has read are closed. Whoever says so first is remembered
Closes(r, t) == t <= r.upto
First(e, r, d, t) == IF shown[e] = "open" /\ Closes(r, t) THEN Judge(r, d, t) ELSE shown[e]

Init ==
  /\ setting = "none" /\ dated = 0 /\ pos = 0 /\ closed = 0 /\ saw = {}
  /\ dom = [e \in Entries |-> "none"]
  /\ at = [e \in Entries |-> 0]
  /\ rules = [d \in Devices |-> [setting |-> "none", dated |-> 0, pos |-> 0, upto |-> 0]]
  /\ said = [d \in Devices |-> [e \in Entries |-> "none"]]
  /\ shown = [e \in Entries |-> "open"]

Write(d, e, where, t) ==
  /\ dom[e] = "none"
  /\ e = 2 => dom[1] # "none"
  /\ dom' = [dom EXCEPT ![e] = where]
  /\ at' = [at EXCEPT ![e] = t]
  /\ said' = [said EXCEPT ![d][e] = Judge(rules[d], where, t)]
  /\ shown' = [shown EXCEPT ![e] = First(e, rules[d], where, t)]
  /\ UNCHANGED <<setting, dated, pos, closed, saw, rules>>

\* Whoever makes the setting holds nothing below the name
Make(d, t) ==
  /\ setting = "none"
  /\ \A e \in Entries : dom[e] = "old" => said[d][e] = "none"
  /\ setting' = "made"
  /\ dated' = t
  /\ saw' = {e \in Entries : said[d][e] # "none"}
  /\ UNCHANGED <<pos, closed, dom, at, rules, said, shown>>

\* The rules close up to t, with the setting or without
Close(t) ==
  /\ t > closed
  /\ closed' = t
  /\ UNCHANGED <<setting, dated, pos, saw, dom, at, rules, said, shown>>
Place(t) ==
  /\ setting = "made"
  /\ t >= Max(dated, closed + 1)
  /\ setting' = "placed"
  /\ pos' = Max(dated, closed + 1)
  /\ closed' = t
  /\ dated' = 0
  /\ UNCHANGED <<saw, dom, at, rules, said, shown>>
Refuse ==
  /\ setting = "made"
  /\ setting' = "refused"
  /\ dated' = 0
  /\ UNCHANGED <<pos, closed, saw, dom, at, rules, said, shown>>

\* A device reads the rules there are, and judges again what it holds
Read(d) ==
  LET now == [setting |-> setting, dated |-> dated, pos |-> pos, upto |-> closed] IN
  /\ rules[d] # now
  /\ rules' = [rules EXCEPT ![d] = now]
  /\ said' = [said EXCEPT ![d] = [e \in Entries |-> IF said[d][e] = "none" THEN "none" ELSE Judge(now, dom[e], at[e])]]
  /\ shown' = [e \in Entries |-> IF said[d][e] = "none" THEN shown[e] ELSE First(e, now, dom[e], at[e])]
  /\ UNCHANGED <<setting, dated, pos, closed, saw, dom, at>>
Hear(d, e) ==
  /\ dom[e] # "none"
  /\ said[d][e] = "none"
  /\ said' = [said EXCEPT ![d][e] = Judge(rules[d], dom[e], at[e])]
  /\ shown' = [shown EXCEPT ![e] = First(e, rules[d], dom[e], at[e])]
  /\ UNCHANGED <<setting, dated, pos, closed, saw, dom, at, rules>>

Next ==
  \/ \E d \in Devices : \E e \in Entries : \E t \in Times : Write(d, e, "old", t) \/ Write(d, e, "new", t)
  \/ \E t \in Times : Make(1, t) \/ Close(t) \/ Place(t)
  \/ Refuse
  \/ \E d \in Devices : Read(d)
  \/ \E d \in Devices : \E e \in Entries : Hear(d, e)

TypeOK == closed \in 0..Tmax /\ pos \in 0..Tmax /\ (setting = "placed") = (pos > 0)

Final(d, e) == said[d][e] # "none" /\ Closes(rules[d], at[e])

\* (1) Nothing counts in two domains: what counts below the name in `old` is all before what counts in `new`, and each stands
\*     where a reader of its date looks
OneDomain == \A d \in Devices : \A e, f \in Entries :
  (said[d][e] = "counts" /\ said[d][f] = "counts" /\ dom[e] = "old" /\ dom[f] = "new") => at[e] < at[f]
Filed == \A d \in Devices : \A e \in Entries : said[d][e] = "counts" => dom[e] = DomainAt(rules[d], at[e])
\* (2) Two devices that hold an entry and have read the same rules say the same of it, whatever came first
Agree == rules[1] = rules[2] => \A e \in Entries : said[1][e] = "none" \/ said[2][e] = "none" \/ said[1][e] = said[2][e]
\* (3) What was called final stays so, also with a setting that comes later
NoFlip == \A d \in Devices : \A e \in Entries : Final(d, e) => (shown[e] = "open" \/ shown[e] = said[d][e])
\* (4) Nothing waits once the rules are closed past it
Decided == \A d \in Devices : \A e \in Entries : Final(d, e) => said[d][e] # "kept"
\* (5) What was written below the name before the domain began still counts there, for all who know where that was: before, a device
\*     may take the setting to stand earlier. Only what its maker hadn't heard of is stranded so
Stranded(e) == setting = "placed" /\ dom[e] = "old" /\ at[e] < pos
StaysReadable == \A d \in Devices : \A e \in Entries : (Stranded(e) /\ rules[d].setting = "placed" /\ said[d][e] # "none") => said[d][e] = "counts"
OnlyRaces == \A e \in Entries : Stranded(e) => e \notin saw
====
