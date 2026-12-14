---- MODULE DelegatedRoles ----
\* Bounded model of cross-log delegation in capability form (docs/AUTHORITY_MODEL.md §2 mapping
\* table; packages/peer-session/src/datalog-authority.ts: `import` with `grants`, `delegate`,
\* `delegatedGrants`, `revoke_device`).
\*
\* A Home log publishes cuts of a `chronolog-delegation-view/v1` view: entries for account A
\* (which device a signed in as) and for device key k, each "none", "writer", or "admin1" (admin
\* until authority time 1, its `expiresAtMs`). A cut's source time is its height. The page imports
\* one whole cut at a time. A `delegate` rule maps each source role to itself and caps it by role
\* `max` ("none": no rule): an entry holds its role's capabilities on the page while its role's
\* capability set lies within max's, its own expiry has not passed and the cut is no older than
\* MaxStale; otherwise it holds nothing. Expiry is part of each grant, judged at the authority time
\* of every check (no lapse step). The page's owner o removes devices.

EXTENDS Naturals

CONSTANTS
  MaxHeight,  \* cuts the source publishes
  MaxTime,    \* authority time bound
  MaxStale    \* the delegation's maxStalenessMs

Keys == {"acctA", "k"}
Vals == {"none", "writer", "admin1"}
Delegated == {"a", "k"}
Authors == {"o", "a", "k", "out"}
Maxes == {"none", "writer", "admin"}
RoleCaps(r) ==
  CASE r = "admin" -> {"read", "write", "admit"}
    [] r = "writer" -> {"read", "write"}
    [] OTHER -> {}
NoGrants == [x \in Keys |-> "none"]

VARIABLES
  srcH,        \* the source's latest published height
  srcCut,      \* [1..MaxHeight -> [Keys -> Vals]]: what the source notary signed
  pageH,       \* the height of the page's imported cut (0: the declared empty cut)
  pageGrants,  \* the grants the page's import register holds
  max,         \* the delegate rule's max role ("none": no rule)
  revoked,     \* delegated devices the page removed
  now,         \* authority time of the latest authority fact
  hiH,         \* ghost: the highest cut imported since the delegation last took effect
  badRelay     \* ghost: a non-member advanced the cut

vars == <<srcH, srcCut, pageH, pageGrants, max, revoked, now, hiH, badRelay>>

Cut(h) == IF h = 0 THEN NoGrants ELSE srcCut[h]
KeyOf(d) == IF d = "a" THEN "acctA" ELSE "k"
RoleOf(v) == IF v = "writer" THEN "writer" ELSE IF v = "admin1" THEN "admin" ELSE "none"
\* An entry's grant is live at t: its own expiry, and the cut's staleness bound
Live(v, h, t) == (t <= h + MaxStale /\ (v # "admin1" \/ t <= 1)) = TRUE

\* `delegatedGrants` over a stored cut, judged at authority time t
HeldIn(d, g, h, t, m, rv) ==
  IF m = "none" \/ d \in rv THEN {}
  ELSE IF Live(g[KeyOf(d)], h, t) /\ RoleCaps(RoleOf(g[KeyOf(d)])) \subseteq RoleCaps(m)
    THEN RoleCaps(RoleOf(g[KeyOf(d)]))
    ELSE {}
DelegatedCaps(d) == HeldIn(d, pageGrants, pageH, now, max, revoked)

\* What the page's current cut gives now, computed from the source's signed cut
TrueCaps(d) ==
  LET v == Cut(pageH)[KeyOf(d)] IN
  IF max = "none" \/ d \in revoked \/ now > pageH + MaxStale THEN {}
  ELSE CASE v = "writer" -> (IF max \in {"writer", "admin"} THEN {"read", "write"} ELSE {})
         [] v = "admin1" -> (IF max = "admin" /\ now <= 1 THEN {"read", "write", "admit"} ELSE {})
         [] OTHER -> {}

\* `read` on the page: the owner, or a device holding it through the delegation
MemberIn(d, g, t) == (d = "o" \/ (d \in Delegated /\ "read" \in HeldIn(d, g, pageH, t, max, revoked))) = TRUE

TypeOK ==
  /\ srcH \in 0..MaxHeight
  /\ srcCut \in [1..MaxHeight -> [Keys -> Vals]]
  /\ pageH \in 0..MaxHeight
  /\ pageGrants \in [Keys -> Vals]
  /\ max \in Maxes
  /\ revoked \subseteq Delegated
  /\ now \in 0..MaxTime
  /\ hiH \in 0..MaxHeight
  /\ badRelay \in BOOLEAN

Init ==
  /\ srcH = 0
  /\ srcCut = [h \in 1..MaxHeight |-> NoGrants]
  /\ pageH = 0
  /\ pageGrants = NoGrants
  /\ max = "admin"
  /\ revoked = {}
  /\ now = 0
  /\ hiH = 0
  /\ badRelay = FALSE

\* The Home log's notary signs its next cut (not a page fact).
Publish(g) ==
  /\ srcH < MaxHeight
  /\ srcH' = srcH + 1
  /\ srcCut' = [srcCut EXCEPT ![srcH + 1] = g]
  /\ UNCHANGED <<pageH, pageGrants, max, revoked, now, hiH, badRelay>>

RelayAuthorized(d, t) == MemberIn(d, pageGrants, t)
RelayForward(h) == h >= pageH
\* An import a delegation names advances only with its whole cut's grants
RelayedGrants(h) == Cut(h)

\* Relaying a later signed cut of the same source (`read` on the page), at authority time t.
Relay(d, h, t) ==
  /\ h <= srcH
  /\ RelayForward(h)
  /\ RelayAuthorized(d, t)
  /\ now' = t
  /\ pageH' = h
  /\ pageGrants' = RelayedGrants(h)
  /\ hiH' = IF max = "none" \/ h > hiH THEN h ELSE hiH
  /\ badRelay' = (badRelay \/ ~MemberIn(d, pageGrants, t))
  /\ UNCHANGED <<srcH, srcCut, max, revoked>>

\* Pointing the alias at another cut or source: only while no delegation names it.
RePointAllowed == max = "none"

RePoint(h, t) ==
  /\ h <= srcH
  /\ RePointAllowed
  /\ now' = t
  /\ pageH' = h
  /\ pageGrants' = Cut(h)
  /\ hiH' = IF max = "none" THEN h ELSE hiH
  /\ UNCHANGED <<srcH, srcCut, max, revoked, badRelay>>

\* The page removes a delegated device (revoke_device wins over whatever the source lists).
Revoke(d, t) ==
  /\ d \notin revoked
  /\ now' = t
  /\ revoked' = revoked \cup {d}
  /\ UNCHANGED <<srcH, srcCut, pageH, pageGrants, max, hiH, badRelay>>

\* The `delegate` rule changes (govern, quorum-gated).
SetMax(m, t) ==
  /\ m # max
  /\ now' = t
  /\ max' = m
  /\ hiH' = IF max = "none" THEN pageH ELSE hiH
  /\ UNCHANGED <<srcH, srcCut, pageH, pageGrants, revoked, badRelay>>

\* Any other authority fact at time t.
Heartbeat(t) ==
  /\ now' = t
  /\ UNCHANGED <<srcH, srcCut, pageH, pageGrants, max, revoked, hiH, badRelay>>

Next ==
  \/ \E g \in [Keys -> Vals] : Publish(g)
  \/ \E t \in now..MaxTime :
       \/ \E d \in Authors, h \in 0..MaxHeight : Relay(d, h, t)
       \/ \E h \in 0..MaxHeight : RePoint(h, t)
       \/ \E d \in Delegated : Revoke(d, t)
       \/ \E m \in Maxes : SetMax(m, t)
       \/ Heartbeat(t)

\* ---- Invariants ----

\* 1. A device the page removed holds nothing through the delegation, whatever the source lists.
NoRoleAfterRevoke == \A d \in revoked : DelegatedCaps(d) = {}

\* 2. What a delegation gives never exceeds max's capabilities (never owner).
CappedAtMaxRole == \A d \in Delegated : DelegatedCaps(d) \subseteq RoleCaps(max)

\* 3. A device holds a delegated grant iff the page's current cut lists its account or key, live
\*    at authority time, it was not removed, and its role lies within max.
RoleMatchesCut == \A d \in Delegated : DelegatedCaps(d) = TrueCaps(d)

\* 4. While a delegation names the import, its cut never moves backwards.
CutNeverBackwards == max # "none" => pageH >= hiH

\* 5. Only a member (holding `read`) advances the cut.
NoOutsiderAdvance == ~badRelay

====
