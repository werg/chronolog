---- MODULE DelegatedRoles ----
\* Bounded model of cross-log delegation for page-log authority
\* (packages/peer-session/src/datalog-authority.ts: `import` with `grants`, `delegate`,
\* `delegatedRole`, `lapsedImports`, `revoke_device`).
\*
\* A Home log publishes cuts of a `chronolog-delegation-view/v1` view: entries for account A
\* (which device a signed in as) and for device key k, each "none", "writer", or "admin1" (admin
\* while authority time <= 1, i.e. `expiresAtMs`). A cut's source time is its height. The page
\* imports one whole cut at a time; a `delegate` rule gives the cut's grants up to maxRole
\* ("none": no rule). The page's owner o removes devices. Grants lapse (expired, or the cut older
\* than MaxStale) at the next authority fact, before the fact is judged and after it applies.

EXTENDS Naturals

CONSTANTS
  MaxHeight,  \* cuts the source publishes
  MaxTime,    \* authority time bound
  MaxStale    \* the delegation's maxStalenessMs

Keys == {"acctA", "k"}
Vals == {"none", "writer", "admin1"}
Delegated == {"a", "k"}
Authors == {"o", "a", "k", "out"}
Rank(r) == IF r = "admin" THEN 2 ELSE IF r = "writer" THEN 1 ELSE 0
Cap(r, m) == IF Rank(r) <= Rank(m) THEN r ELSE m
NoGrants == [x \in Keys |-> "none"]

VARIABLES
  srcH,        \* the source's latest published height
  srcCut,      \* [1..MaxHeight -> [Keys -> Vals]]: what the source sequencer signed
  pageH,       \* the height of the page's imported cut (0: the declared empty cut)
  pageGrants,  \* the grants the page's import register holds
  maxRole,     \* the delegate rule's maxRole ("none": no rule)
  revoked,     \* delegated devices the page removed
  now,         \* authority time of the latest authority fact
  hiH,         \* ghost: the highest cut imported since the delegation last took effect
  badRelay     \* ghost: a non-member advanced the cut

vars == <<srcH, srcCut, pageH, pageGrants, maxRole, revoked, now, hiH, badRelay>>

Cut(h) == IF h = 0 THEN NoGrants ELSE srcCut[h]
KeyOf(d) == IF d = "a" THEN "acctA" ELSE "k"

\* lapsedImports: the stored register at authority time t, for a cut of height h.
LapseAt(g, h, t) ==
  IF t > h + MaxStale THEN NoGrants
  ELSE [x \in Keys |-> IF g[x] = "admin1" /\ t > 1 THEN "none" ELSE g[x]]
Lapsed(g, h, t, m) == IF m = "none" THEN g ELSE LapseAt(g, h, t)

StoredRole(v) == IF v = "writer" THEN "writer" ELSE IF v = "admin1" THEN "admin" ELSE "none"
\* delegatedRole over the stored grants (no clock: lapses already happened at the fact).
RoleIn(d, g, m, rv) == IF m = "none" \/ d \in rv THEN "none" ELSE Cap(StoredRole(g[KeyOf(d)]), m)
DelegatedRole(d) == RoleIn(d, pageGrants, maxRole, revoked)

\* What the page's current cut gives at the current authority time, computed from the source.
TrueGrant(v, h, t) ==
  IF t > h + MaxStale THEN "none"
  ELSE IF v = "admin1" THEN (IF t <= 1 THEN "admin" ELSE "none")
  ELSE StoredRole(v)
TrueRole(d) ==
  IF maxRole = "none" \/ d \in revoked THEN "none"
  ELSE Cap(TrueGrant(Cut(pageH)[KeyOf(d)], pageH, now), maxRole)

\* `read`: the owner, or a device holding a (delegated) role.
MemberIn(d, g) == d = "o" \/ (d \in Delegated /\ RoleIn(d, g, maxRole, revoked) # "none")

TypeOK ==
  /\ srcH \in 0..MaxHeight
  /\ srcCut \in [1..MaxHeight -> [Keys -> Vals]]
  /\ pageH \in 0..MaxHeight
  /\ pageGrants \in [Keys -> Vals]
  /\ maxRole \in {"none", "writer", "admin"}
  /\ revoked \subseteq Delegated
  /\ now \in 0..MaxTime
  /\ hiH \in 0..MaxHeight
  /\ badRelay \in BOOLEAN

Init ==
  /\ srcH = 0
  /\ srcCut = [h \in 1..MaxHeight |-> NoGrants]
  /\ pageH = 0
  /\ pageGrants = NoGrants
  /\ maxRole = "admin"
  /\ revoked = {}
  /\ now = 0
  /\ hiH = 0
  /\ badRelay = FALSE

\* The Home log's sequencer signs its next cut (not a page fact).
Publish(g) ==
  /\ srcH < MaxHeight
  /\ srcH' = srcH + 1
  /\ srcCut' = [srcCut EXCEPT ![srcH + 1] = g]
  /\ UNCHANGED <<pageH, pageGrants, maxRole, revoked, now, hiH, badRelay>>

RelayAuthorized(d, base) == MemberIn(d, base)
RelayForward(h) == h >= pageH
\* An import a delegation names advances only with its whole cut's grants.
RelayedGrants(h, base) == Cut(h)

\* Relaying a later signed cut of the same source (`read`), at authority time t.
Relay(d, h, t) ==
  LET base == Lapsed(pageGrants, pageH, t, maxRole) IN
  /\ h <= srcH
  /\ RelayForward(h)
  /\ RelayAuthorized(d, base)
  /\ now' = t
  /\ pageH' = h
  /\ pageGrants' = Lapsed(RelayedGrants(h, base), h, t, maxRole)
  /\ hiH' = IF maxRole = "none" \/ h > hiH THEN h ELSE hiH
  /\ badRelay' = (badRelay \/ ~MemberIn(d, base))
  /\ UNCHANGED <<srcH, srcCut, maxRole, revoked>>

\* Pointing the alias at another cut or source: only while no delegation names it.
RePointAllowed == maxRole = "none"

RePoint(h, t) ==
  /\ h <= srcH
  /\ RePointAllowed
  /\ now' = t
  /\ pageH' = h
  /\ pageGrants' = Lapsed(Cut(h), h, t, maxRole)
  /\ hiH' = IF maxRole = "none" THEN h ELSE hiH
  /\ UNCHANGED <<srcH, srcCut, maxRole, revoked, badRelay>>

\* The page removes a delegated device (revoke_device wins over whatever the source lists).
Revoke(d, t) ==
  /\ d \notin revoked
  /\ now' = t
  /\ revoked' = revoked \cup {d}
  /\ pageGrants' = Lapsed(pageGrants, pageH, t, maxRole)
  /\ UNCHANGED <<srcH, srcCut, pageH, maxRole, hiH, badRelay>>

\* The `delegate` rule changes (admin, quorum-gated): its grants lapse at once if stale.
SetMaxRole(m, t) ==
  /\ m # maxRole
  /\ now' = t
  /\ maxRole' = m
  /\ pageGrants' = Lapsed(Lapsed(pageGrants, pageH, t, maxRole), pageH, t, m)
  /\ hiH' = IF maxRole = "none" THEN pageH ELSE hiH
  /\ UNCHANGED <<srcH, srcCut, pageH, revoked, badRelay>>

\* Any other authority fact at time t.
Heartbeat(t) ==
  /\ now' = t
  /\ pageGrants' = Lapsed(pageGrants, pageH, t, maxRole)
  /\ UNCHANGED <<srcH, srcCut, pageH, maxRole, revoked, hiH, badRelay>>

Next ==
  \/ \E g \in [Keys -> Vals] : Publish(g)
  \/ \E t \in now..MaxTime :
       \/ \E d \in Authors, h \in 0..MaxHeight : Relay(d, h, t)
       \/ \E h \in 0..MaxHeight : RePoint(h, t)
       \/ \E d \in Delegated : Revoke(d, t)
       \/ \E m \in {"none", "writer", "admin"} : SetMaxRole(m, t)
       \/ Heartbeat(t)

\* ---- Invariants ----

\* 1. A device the page removed holds no delegated role, whatever the source lists.
NoRoleAfterRevoke == \A d \in revoked : DelegatedRole(d) = "none"

\* 2. A delegated role never exceeds the delegation's maxRole (never owner).
CappedAtMaxRole == \A d \in Delegated : Rank(DelegatedRole(d)) <= Rank(maxRole)

\* 3. A device holds a delegated role iff the page's current cut lists its account or key,
\*    unexpired and fresh at authority time, it was not removed, capped at maxRole.
RoleMatchesCut == \A d \in Delegated : DelegatedRole(d) = TrueRole(d)

\* 4. While a delegation names the import, its cut never moves backwards.
CutNeverBackwards == maxRole # "none" => pageH >= hiH

\* 5. Only a member (holding `read`) advances the cut.
NoOutsiderAdvance == ~badRelay

====
