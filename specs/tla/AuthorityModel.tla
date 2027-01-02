---- MODULE AuthorityModel ----
\* Bounded model of who has what on a page (docs/AUTHORITY_MODEL.md, sections 2 and 12): two principals, one group, two roles
\* (sets of words, no rank), the page and one topic under it, expiry, removal of devices, and two rules at the topic:
\*   own     ways `here` and `above`: what was given on the page counts at the topic only with `govern` from there. About every word but
\*           `read`, and about `read` too if the topic is private (`priv`, chosen at the start)
\*   sealed  no ways, about `admit`: no grant there changes
\* Whoever governs the page writes and ends both. Rules that ask several people, places below places and loans are in PowersRules,
\* PowersProposals and PowersModel.
\*
\* A grant needs admit on its target and every word of its role there (dominance). Adding to or removing from a group, and
\* removing a device, need dominance over the whole subject. What is given lasts no longer than the author has it (`CanAt`). A
\* change that leaves no live principal holding govern without expiry is refused (the non-bricking probe). `escalated` and
\* `sealBroken` are ghost variables: what an unguarded step would break.
\*
\* A grant value names its role, and `0` marks one that expires once the clock passes 0. The
\* values each slot may take are bounded to keep the state space small: the creator's page grant
\* and the group's never expire, and the topic grant is an admin grant.
EXTENDS Naturals

Principals == {"o", "a"}
G == "g"
Caps == {"read", "write", "admit", "govern", "seal"}
Targets == {"page", "t"}
RoleOf(v) == IF v \in {"owner", "owner0"} THEN "owner" ELSE "admin"
RoleCaps(r) == IF r = "owner" THEN Caps ELSE {"read", "write", "admit"}
Expiring(v) == v \in {"owner0", "admin0"}
Slots == {<<"o", "page">>, <<"a", "page">>, <<"a", "t">>, <<G, "page">>}
Values(slot) ==
  CASE slot = <<"o", "page">> -> {"owner", "admin"}
    [] slot = <<"a", "page">> -> {"owner", "owner0", "admin", "admin0"}
    [] slot = <<G, "page">> -> {"owner", "admin"}
    [] OTHER -> {"admin", "admin0"}

VARIABLES grant, members, revoked, own, sealed, now, sealBroken, escalated, priv
vars == <<grant, members, revoked, own, sealed, now, sealBroken, escalated, priv>>

SubjectsOf(p) == IF p \in revoked THEN {} ELSE {p} \cup (IF p \in members THEN {G} ELSE {})
LiveAt(s, t, at) == (<<s, t>> \in Slots /\ grant[<<s, t>>] # "none" /\ (at = 0 \/ ~Expiring(grant[<<s, t>>]))) = TRUE
HoldsAt(S, c, t, at) == (\E s \in S : LiveAt(s, t, at) /\ c \in RoleCaps(RoleOf(grant[<<s, t>>]))) = TRUE
HoldsOn(S, c, t) == HoldsAt(S, c, t, now)
\* One power from the page that gives c, and `govern` with it: this is what meets `above`
AboveAt(S, c, at) == (\E s \in S : LiveAt(s, "page", at) /\ {c, "govern"} \subseteq RoleCaps(RoleOf(grant[<<s, "page">>]))) = TRUE
\* The evaluator: a subject has a word on the target, or on the page above it, unless the rule `own` is about that word and the power
\* from the page doesn't meet it
CanAt(S, c, t, at) ==
  (HoldsAt(S, c, t, at) \/ (t = "t" /\ HoldsAt(S, c, "page", at) /\ (~own \/ (c = "read" /\ ~priv) \/ AboveAt(S, c, at)))) = TRUE
CanSet(S, c, t) == CanAt(S, c, t, now)
Can(p, c, t) == CanSet(SubjectsOf(p), c, t)
\* Whole-subject dominance: the author holds everything the subject holds, everywhere
SubjectSet(s) == IF s = G THEN {G} ELSE SubjectsOf(s)
Dominates(p, s) == (\A c \in Caps, t \in Targets : CanSet(SubjectSet(s), c, t) => Can(p, c, t)) = TRUE
\* At `at` too, now or once the clock has passed, `p` has what a grant of `v` gives then, or what the group has then
Lasts(p, t, v, at) == ((at = 1 /\ Expiring(v)) \/ \A c \in RoleCaps(RoleOf(v)) : CanAt(SubjectsOf(p), c, t, at)) = TRUE
LastsAsGroup(p, at) == (\A c \in Caps, t \in Targets : CanAt({G}, c, t, at) => CanAt(SubjectsOf(p), c, t, at)) = TRUE
\* Whether some live principal holds govern without expiry, over the given registers
GovernableIn(gr, mem, rev) == (\E p \in Principals \ rev : \E s \in {p} \cup (IF p \in mem THEN {G} ELSE {}) :
  <<s, "page">> \in Slots /\ gr[<<s, "page">>] = "owner") = TRUE
Governable == GovernableIn(grant, members, revoked)

Init ==
  /\ grant = [s \in Slots |-> IF s = <<"o", "page">> THEN "owner" ELSE "none"]
  /\ members = {}
  /\ revoked = {}
  /\ own = FALSE
  /\ sealed = {}
  /\ now = 0
  /\ sealBroken = FALSE
  /\ escalated = FALSE
  /\ priv \in BOOLEAN

Grant(p, slot, v) ==
  /\ slot[2] \notin sealed
  /\ grant[slot] # v
  /\ Can(p, "admit", slot[2])
  /\ \A c \in RoleCaps(RoleOf(v)) : Can(p, c, slot[2])
  /\ Lasts(p, slot[2], v, 1)
  /\ GovernableIn([grant EXCEPT ![slot] = v], members, revoked)
  /\ grant' = [grant EXCEPT ![slot] = v]
  /\ escalated' = (escalated \/ ~(\A at \in {now, 1} : Lasts(p, slot[2], v, at)))
  /\ sealBroken' = (sealBroken \/ slot[2] \in sealed)
  /\ UNCHANGED <<members, revoked, own, sealed, now, priv>>

RevokeGrant(p, slot) ==
  /\ grant[slot] # "none"
  /\ slot[2] \notin sealed
  /\ Can(p, "admit", slot[2])
  /\ \A c \in RoleCaps(RoleOf(grant[slot])) : Can(p, c, slot[2])
  /\ GovernableIn([grant EXCEPT ![slot] = "none"], members, revoked)
  /\ grant' = [grant EXCEPT ![slot] = "none"]
  /\ sealBroken' = (sealBroken \/ slot[2] \in sealed)
  /\ UNCHANGED <<members, revoked, own, sealed, now, escalated, priv>>

AddMember(p, q) ==
  /\ q \notin members
  /\ Can(p, "admit", "page")
  /\ Dominates(p, G)
  /\ LastsAsGroup(p, 1)
  /\ members' = members \cup {q}
  /\ escalated' = (escalated \/ ~(\A at \in {now, 1} : LastsAsGroup(p, at)))
  /\ UNCHANGED <<grant, revoked, own, sealed, now, sealBroken, priv>>

RemoveMember(p, q) ==
  /\ q \in members
  /\ Can(p, "admit", "page")
  /\ Dominates(p, G)
  /\ GovernableIn(grant, members \ {q}, revoked)
  /\ members' = members \ {q}
  /\ UNCHANGED <<grant, revoked, own, sealed, now, sealBroken, escalated, priv>>

RevokeDevice(p, q) ==
  /\ q \notin revoked
  /\ Can(p, "admit", "page")
  /\ Dominates(p, q)
  /\ GovernableIn(grant, members, revoked \cup {q})
  /\ revoked' = revoked \cup {q}
  /\ UNCHANGED <<grant, members, own, sealed, now, sealBroken, escalated, priv>>

\* The rule `own` comes in or ends. Without `above` among its ways it would shut out the page, and with it, whoever governs there stays
SetOwn(p) ==
  /\ Can(p, "govern", "page")
  /\ own' = ~own
  /\ UNCHANGED <<grant, members, revoked, sealed, now, sealBroken, escalated, priv>>

\* The rule without ways: whoever has `seal` at its place writes it
Seal(p) ==
  /\ "t" \notin sealed
  /\ Can(p, "seal", "t")
  /\ sealed' = sealed \cup {"t"}
  /\ UNCHANGED <<grant, members, revoked, own, now, sealBroken, escalated, priv>>
\* and only who governs strictly above ends it
Unseal(p) ==
  /\ "t" \in sealed
  /\ Can(p, "govern", "page")
  /\ sealed' = sealed \ {"t"}
  /\ UNCHANGED <<grant, members, revoked, own, now, sealBroken, escalated, priv>>

Tick ==
  /\ now = 0
  /\ now' = 1
  /\ UNCHANGED <<grant, members, revoked, own, sealed, sealBroken, escalated, priv>>

Next ==
  \/ \E p \in Principals \ revoked, slot \in Slots : \E v \in Values(slot) : Grant(p, slot, v)
  \/ \E p \in Principals \ revoked, slot \in Slots : RevokeGrant(p, slot)
  \/ \E p \in Principals \ revoked : SetOwn(p) \/ Seal(p) \/ Unseal(p)
  \/ \E p \in Principals \ revoked, q \in Principals : AddMember(p, q) \/ RemoveMember(p, q) \/ RevokeDevice(p, q)
  \/ Tick

\* Every grant and membership change was made by an author holding what it gave, for as long as it gave it
NoEscalation == ~escalated
RevokedHoldsNothing == \A p \in revoked, c \in Caps, t \in Targets : ~Can(p, c, t)
\* A capability always rests on a grant that has not expired
\* (judged on its own, not through `Live`)
ExpiryRespected == \A p \in Principals, c \in Caps, t \in Targets :
  Can(p, c, t) => \E s \in SubjectsOf(p), x \in Targets :
    /\ <<s, x>> \in Slots
    /\ grant[<<s, x>>] # "none"
    /\ (now = 0 \/ ~Expiring(grant[<<s, x>>]))
    /\ c \in RoleCaps(RoleOf(grant[<<s, x>>]))
\* No grant at a place changes while it is sealed
SealedImmutable == ~sealBroken
NeverBricked == Governable
\* Where the rule `own` is about a word, whoever has it there has it from the topic itself or from governing the page
OwnPeopleOnly == \A p \in Principals, c \in Caps \ (IF priv THEN {} ELSE {"read"}) :
  (own /\ Can(p, c, "t")) => (HoldsOn(SubjectsOf(p), c, "t") \/ HoldsOn(SubjectsOf(p), "govern", "page"))
\* and it says nothing about `read` on a public topic: a page reader reads it
ReadInherits == \A p \in Principals : (~(own /\ priv) /\ HoldsOn(SubjectsOf(p), "read", "page")) => Can(p, "read", "t")
====
