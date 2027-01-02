---- MODULE AuthorityModel ----
\* Bounded model of who has what on a page (docs/AUTHORITY_MODEL.md, sections 2 and 12): two principals, one group, powers that give
\* all words or some of them, the page and one topic under it, expiry, removal of devices, and two rules at the topic:
\*   own     ways `here` and `above`: what was given on the page counts at the topic only with `govern` from there. About every word but
\*           `read`, and about `read` too if the topic is private (`priv`, chosen at the start)
\*   sealed  no ways, about `admit`: no power there changes
\* Whoever governs the page writes and ends both. Rules that ask several people, places below places and loans are in PowersRules,
\* PowersProposals and PowersModel.
\*
\* To give a power takes `admit` at its place and every word of it there. One is ended by whom it names itself, by whoever governs its
\* place and by whoever could give it now, and to put another in its place takes the right to end the one and to give the other.
\* Adding to or removing from a group, and removing a device, need dominance over the whole subject. What is given lasts no longer than
\* the author has it (`CanAt`). A change that leaves no live principal holding govern without expiry is refused (the non-bricking
\* probe). `escalated` and `sealBroken` are ghost variables: what an unguarded step would break.
\*
\* There are four powers, each with its id: whom it names and where. What each may give is bounded to keep the state space small (`0`
\* marks an end once the clock passes 0): those of the creator and of the group on the page never end, and the one at the topic gives
\* some words. Left out: that an id is never used again (PowersModel), and that nobody but the founder ends the founder's first power.
EXTENDS Naturals

Principals == {"o", "a"}
G == "g"
Words == {"read", "write", "admit", "govern", "seal"}
Targets == {"page", "t"}
May(v) == IF v \in {"all", "all0"} THEN Words ELSE {"read", "write", "admit"}
Expiring(v) == v \in {"all0", "some0"}
Ids == {<<"o", "page">>, <<"a", "page">>, <<"a", "t">>, <<G, "page">>}
Values(id) ==
  CASE id = <<"o", "page">> -> {"all", "some"}
    [] id = <<"a", "page">> -> {"all", "all0", "some", "some0"}
    [] id = <<G, "page">> -> {"all", "some"}
    [] OTHER -> {"some", "some0"}

VARIABLES power, members, revoked, own, sealed, now, sealBroken, escalated, priv
vars == <<power, members, revoked, own, sealed, now, sealBroken, escalated, priv>>

SubjectsOf(p) == IF p \in revoked THEN {} ELSE {p} \cup (IF p \in members THEN {G} ELSE {})
LiveAt(s, t, at) == (<<s, t>> \in Ids /\ power[<<s, t>>] # "none" /\ (at = 0 \/ ~Expiring(power[<<s, t>>]))) = TRUE
HoldsAt(S, c, t, at) == (\E s \in S : LiveAt(s, t, at) /\ c \in May(power[<<s, t>>])) = TRUE
HoldsOn(S, c, t) == HoldsAt(S, c, t, now)
\* One power from the page that gives c, and `govern` with it: this is what meets `above`
AboveAt(S, c, at) == (\E s \in S : LiveAt(s, "page", at) /\ {c, "govern"} \subseteq May(power[<<s, "page">>])) = TRUE
\* The evaluator: a subject has a word on the target, or on the page above it, unless the rule `own` is about that word and the power
\* from the page doesn't meet it
CanAt(S, c, t, at) ==
  (HoldsAt(S, c, t, at) \/ (t = "t" /\ HoldsAt(S, c, "page", at) /\ (~own \/ (c = "read" /\ ~priv) \/ AboveAt(S, c, at)))) = TRUE
CanSet(S, c, t) == CanAt(S, c, t, now)
Can(p, c, t) == CanSet(SubjectsOf(p), c, t)
\* Whole-subject dominance: the author holds everything the subject holds, everywhere
SubjectSet(s) == IF s = G THEN {G} ELSE SubjectsOf(s)
Dominates(p, s) == (\A c \in Words, t \in Targets : CanSet(SubjectSet(s), c, t) => Can(p, c, t)) = TRUE
\* At `at` too, now or once the clock has passed, `p` has what a power of `v` gives then, or what the group has then
Lasts(p, t, v, at) == ((at = 1 /\ Expiring(v)) \/ \A c \in May(v) : CanAt(SubjectsOf(p), c, t, at)) = TRUE
LastsAsGroup(p, at) == (\A c \in Words, t \in Targets : CanAt({G}, c, t, at) => CanAt(SubjectsOf(p), c, t, at)) = TRUE
\* Whether some live principal holds govern without expiry, over the given registers
GovernableIn(gr, mem, rev) == (\E p \in Principals \ rev : \E s \in {p} \cup (IF p \in mem THEN {G} ELSE {}) :
  <<s, "page">> \in Ids /\ gr[<<s, "page">>] = "all") = TRUE
Governable == GovernableIn(power, members, revoked)

Init ==
  /\ power = [s \in Ids |-> IF s = <<"o", "page">> THEN "all" ELSE "none"]
  /\ members = {}
  /\ revoked = {}
  /\ own = FALSE
  /\ sealed = {}
  /\ now = 0
  /\ sealBroken = FALSE
  /\ escalated = FALSE
  /\ priv \in BOOLEAN

CouldGive(p, id, v) ==
  /\ Can(p, "admit", id[2])
  /\ \A c \in May(v) : Can(p, c, id[2])
  /\ Lasts(p, id[2], v, 1)
MayEnd(p, id) == p = id[1] \/ Can(p, "govern", id[2]) \/ CouldGive(p, id, power[id])

\* A new one, or another in the place of the one that is there (`instead`)
Give(p, id, v) ==
  /\ id[2] \notin sealed
  /\ power[id] # v
  /\ power[id] # "none" => MayEnd(p, id)
  /\ CouldGive(p, id, v)
  /\ GovernableIn([power EXCEPT ![id] = v], members, revoked)
  /\ power' = [power EXCEPT ![id] = v]
  /\ escalated' = (escalated \/ ~(\A at \in {now, 1} : Lasts(p, id[2], v, at)))
  /\ sealBroken' = (sealBroken \/ id[2] \in sealed)
  /\ UNCHANGED <<members, revoked, own, sealed, now, priv>>

End(p, id) ==
  /\ power[id] # "none"
  /\ id[2] \notin sealed
  /\ MayEnd(p, id)
  /\ GovernableIn([power EXCEPT ![id] = "none"], members, revoked)
  /\ power' = [power EXCEPT ![id] = "none"]
  /\ sealBroken' = (sealBroken \/ id[2] \in sealed)
  /\ UNCHANGED <<members, revoked, own, sealed, now, escalated, priv>>

AddMember(p, q) ==
  /\ q \notin members
  /\ Can(p, "admit", "page")
  /\ Dominates(p, G)
  /\ LastsAsGroup(p, 1)
  /\ members' = members \cup {q}
  /\ escalated' = (escalated \/ ~(\A at \in {now, 1} : LastsAsGroup(p, at)))
  /\ UNCHANGED <<power, revoked, own, sealed, now, sealBroken, priv>>

RemoveMember(p, q) ==
  /\ q \in members
  /\ Can(p, "admit", "page")
  /\ Dominates(p, G)
  /\ GovernableIn(power, members \ {q}, revoked)
  /\ members' = members \ {q}
  /\ UNCHANGED <<power, revoked, own, sealed, now, sealBroken, escalated, priv>>

RevokeDevice(p, q) ==
  /\ q \notin revoked
  /\ Can(p, "admit", "page")
  /\ Dominates(p, q)
  /\ GovernableIn(power, members, revoked \cup {q})
  /\ revoked' = revoked \cup {q}
  /\ UNCHANGED <<power, members, own, sealed, now, sealBroken, escalated, priv>>

\* The rule `own` comes in or ends. Without `above` among its ways it would shut out the page, and with it, whoever governs there stays
SetOwn(p) ==
  /\ Can(p, "govern", "page")
  /\ own' = ~own
  /\ UNCHANGED <<power, members, revoked, sealed, now, sealBroken, escalated, priv>>

\* The rule without ways: whoever has `seal` at its place writes it
Seal(p) ==
  /\ "t" \notin sealed
  /\ Can(p, "seal", "t")
  /\ sealed' = sealed \cup {"t"}
  /\ UNCHANGED <<power, members, revoked, own, now, sealBroken, escalated, priv>>
\* and only who governs strictly above ends it
Unseal(p) ==
  /\ "t" \in sealed
  /\ Can(p, "govern", "page")
  /\ sealed' = sealed \ {"t"}
  /\ UNCHANGED <<power, members, revoked, own, now, sealBroken, escalated, priv>>

Tick ==
  /\ now = 0
  /\ now' = 1
  /\ UNCHANGED <<power, members, revoked, own, sealed, sealBroken, escalated, priv>>

Next ==
  \/ \E p \in Principals \ revoked, id \in Ids : \E v \in Values(id) : Give(p, id, v)
  \/ \E p \in Principals \ revoked, id \in Ids : End(p, id)
  \/ \E p \in Principals \ revoked : SetOwn(p) \/ Seal(p) \/ Unseal(p)
  \/ \E p \in Principals \ revoked, q \in Principals : AddMember(p, q) \/ RemoveMember(p, q) \/ RevokeDevice(p, q)
  \/ Tick

\* Every power and membership change was made by an author holding what it gave, for as long as it gave it
NoEscalation == ~escalated
RevokedHoldsNothing == \A p \in revoked, c \in Words, t \in Targets : ~Can(p, c, t)
\* A word always rests on a power that has not ended
\* (judged on its own, not through `Live`)
ExpiryRespected == \A p \in Principals, c \in Words, t \in Targets :
  Can(p, c, t) => \E s \in SubjectsOf(p), x \in Targets :
    /\ <<s, x>> \in Ids
    /\ power[<<s, x>>] # "none"
    /\ (now = 0 \/ ~Expiring(power[<<s, x>>]))
    /\ c \in May(power[<<s, x>>])
\* No power at a place changes while it is sealed
SealedImmutable == ~sealBroken
NeverBricked == Governable
\* Where the rule `own` is about a word, whoever has it there has it from the topic itself or from governing the page
OwnPeopleOnly == \A p \in Principals, c \in Words \ (IF priv THEN {} ELSE {"read"}) :
  (own /\ Can(p, c, "t")) => (HoldsOn(SubjectsOf(p), c, "t") \/ HoldsOn(SubjectsOf(p), "govern", "page"))
\* and it says nothing about `read` on a public topic: a page reader reads it
ReadInherits == \A p \in Principals : (~(own /\ priv) /\ HoldsOn(SubjectsOf(p), "read", "page")) => Can(p, "read", "t")
====
