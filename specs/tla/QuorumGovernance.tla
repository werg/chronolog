---- MODULE QuorumGovernance ----
\* Bounded model of optional quorum (M-of-N) governance for page-log authority
\* (packages/peer-session/src/datalog-authority.ts: `quorum`, `propose`, `endorse`,
\* `withdraw_proposal`, `proposalEndorsements`, `quorumApproverAccounts`, AUTHORITY_QUORUM_LOCKOUT).
\*
\* Five device keys over three people. x holds two administrator devices (d1, d2) on account
\* "x"; y and z hold one device each (d3, d4) on accounts the quorum names as approvers. The
\* approvers are: every device holding an approver role (admin; `QUORUM_APPROVER_ROLES` admits no
\* lower role), and every device signed in as an approver account. One spare key s, controlled by
\* x, may be admitted bound to an account with a role; under the quorum only what grants no approval
\* (a non-admin role, an account the quorum does not name) is day to day.
\* Endorsements count distinct approver accounts (`account:<id>`, else the device key), among
\* endorsers still eligible when the proposal settles; a proposal applies atomically in the fact
\* that reaches the threshold, or that fact is refused (a lockout).

EXTENDS Naturals, FiniteSets

CONSTANTS
  Devices,           \* {"d1", "d2", "d3", "d4", "s"}
  Spare,             \* "s": a fresh key the administrator x generates
  ApproverAccounts,  \* {"y", "z"}: accounts the quorum names (administrators approve by role)
  SpareAccounts,     \* {"none", "w", "y", "z"}: what a day-to-day admission may bind s to
  Payloads,          \* {"route", "raise", "revokeY", "off"}
  MaxTime

VARIABLES
  members,       \* devices currently holding a role
  revoked,       \* devices this log removed (never eligible again in this model)
  acctS,         \* the account the spare key is bound to
  roleS,         \* the role the spare key holds
  threshold,     \* quorum threshold
  quorumOn,      \* whether governance is under the quorum
  now,           \* authority time
  pStatus,       \* "none" | "pending" (one proposal slot, reused)
  pPayload,      \* the gated change it carries
  pEndorsers,    \* devices that endorsed it (the proposer first)
  pExpires,      \* authority time it lapses after
  pProposerKey,  \* the approver key (account) of its proposer
  badCount,      \* ghost: a proposal applied below threshold distinct eligible accounts
  badPersons,    \* ghost: a proposal applied with fewer distinct people than threshold
  badExpired,    \* ghost: a proposal applied after it lapsed
  bypass         \* ghost: a gated change applied directly while the quorum was on

vars == <<members, revoked, acctS, roleS, threshold, quorumOn, now, pStatus, pPayload, pEndorsers,
          pExpires, pProposerKey, badCount, badPersons, badExpired, bypass>>
proposal == <<pStatus, pPayload, pEndorsers, pExpires, pProposerKey>>
ghosts == <<badCount, badPersons, badExpired, bypass>>

Acct(d) == IF d = Spare THEN acctS ELSE IF d \in {"d1", "d2"} THEN "x" ELSE IF d = "d3" THEN "y" ELSE "z"
\* Who really holds the key: the administrator generated the spare.
Ctl(d) == IF d = Spare THEN "x" ELSE Acct(d)
Role(d) == IF d = Spare THEN roleS ELSE IF d \in {"d1", "d2"} THEN "admin" ELSE "writer"
IsAdmin(d) == Role(d) = "admin"

\* Roles only governance grants, and the roles the quorum names as approvers (a subset of them).
GatedRoles == {"admin"}
ApproverRoles == {"admin"}

\* quorumApproves: a current member holding an approver role or signed in as an approver account.
Eligible(M, d) == d \in M /\ (Role(d) \in ApproverRoles \/ Acct(d) \in ApproverAccounts)
\* approverKey: the account a device counts for, or the device itself without one.
Key(d) == IF Acct(d) = "none" THEN d ELSE Acct(d)
ApproverKeys(M) == {Key(d) : d \in {e \in M : Eligible(M, e)}}
Counted(M, E) == {d \in E : Eligible(M, d)}
\* proposalEndorsements: distinct accounts among the endorsers that are approvers now.
Count(M, E) == Cardinality({Key(d) : d \in Counted(M, E)})
\* The count the settle step compares with the threshold.
GuardCount(M, E) == Count(M, E)

\* AUTHORITY_QUORUM_LOCKOUT: refuse a fact leaving fewer approver accounts than the threshold,
\* if it changed the quorum or took approvers away.
LockoutOK(Mbefore, Mafter, onAfter, Tafter, quorumChanged) ==
  \/ ~onAfter
  \/ Cardinality(ApproverKeys(Mafter)) >= Tafter
  \/ (~quorumChanged /\ Cardinality(ApproverKeys(Mafter)) >= Cardinality(ApproverKeys(Mbefore)))

NextMembers(pl) == IF pl = "revokeY" THEN members \ {"d3"} ELSE members
NextThreshold(pl) == IF pl = "raise" THEN 3 ELSE threshold
NextOn(pl) == IF pl = "off" THEN FALSE ELSE quorumOn

ClearProposal ==
  /\ pStatus' = "none" /\ pPayload' = "-" /\ pEndorsers' = {} /\ pExpires' = 0 /\ pProposerKey' = "-"

\* The fact that brings endorsers E of a proposal carrying pl to the threshold applies it, or is refused.
Settle(E, pl, exp, key) ==
  IF GuardCount(members, E) >= threshold
  THEN /\ LockoutOK(members, NextMembers(pl), NextOn(pl), NextThreshold(pl), pl \in {"raise", "off"})
       /\ members' = NextMembers(pl)
       /\ revoked' = IF pl = "revokeY" THEN revoked \cup {"d3"} ELSE revoked
       /\ threshold' = NextThreshold(pl)
       /\ quorumOn' = NextOn(pl)
       /\ ClearProposal
       /\ badCount' = (badCount \/ Count(members, E) < threshold)
       /\ badPersons' = (badPersons \/ Cardinality({Ctl(d) : d \in Counted(members, E)}) < threshold)
       /\ badExpired' = (badExpired \/ now > exp)
       /\ UNCHANGED <<acctS, roleS, now, bypass>>
  ELSE /\ pStatus' = "pending" /\ pPayload' = pl /\ pEndorsers' = E /\ pExpires' = exp /\ pProposerKey' = key
       /\ UNCHANGED <<members, revoked, acctS, roleS, threshold, quorumOn, now>>
       /\ UNCHANGED ghosts

TypeOK ==
  /\ members \subseteq Devices
  /\ revoked \subseteq Devices
  /\ acctS \in SpareAccounts
  /\ roleS \in {"none", "writer", "admin"}
  /\ threshold \in {2, 3}
  /\ quorumOn \in BOOLEAN
  /\ now \in 0..MaxTime
  /\ pStatus \in {"none", "pending"}
  /\ pPayload \in Payloads \cup {"-"}
  /\ pEndorsers \subseteq Devices
  /\ pExpires \in 0..MaxTime
  /\ badCount \in BOOLEAN /\ badPersons \in BOOLEAN /\ badExpired \in BOOLEAN /\ bypass \in BOOLEAN

Init ==
  /\ members = {"d1", "d2", "d3", "d4"}
  /\ revoked = {}
  /\ acctS = "none"
  /\ roleS = "none"
  /\ threshold = 2
  /\ quorumOn = TRUE
  /\ now = 0
  /\ pStatus = "none" /\ pPayload = "-" /\ pEndorsers = {} /\ pExpires = 0 /\ pProposerKey = "-"
  /\ badCount = FALSE /\ badPersons = FALSE /\ badExpired = FALSE /\ bypass = FALSE

\* An approver proposes a gated change; it lapses one tick later at most.
Propose(d, pl) ==
  /\ quorumOn
  /\ pStatus = "none"
  /\ Eligible(members, d)
  /\ Settle({d}, pl, IF now < MaxTime THEN now + 1 ELSE MaxTime, Key(d))

EndorseOpen == now <= pExpires

\* An approver endorses the pending proposal (endorsing again only retries it).
Endorse(d) ==
  /\ pStatus = "pending"
  /\ EndorseOpen
  /\ Eligible(members, d)
  /\ Settle(pEndorsers \cup {d}, pPayload, pExpires, pProposerKey)

\* A device of the proposer's account withdraws it.
Withdraw(d) ==
  /\ pStatus = "pending"
  /\ d \in members
  /\ Key(d) = pProposerKey
  /\ ClearProposal
  /\ UNCHANGED <<members, revoked, acctS, roleS, threshold, quorumOn, now>>
  /\ UNCHANGED ghosts

\* A lapsed proposal is dropped.
Lapse ==
  /\ pStatus = "pending"
  /\ now > pExpires
  /\ ClearProposal
  /\ UNCHANGED <<members, revoked, acctS, roleS, threshold, quorumOn, now>>
  /\ UNCHANGED ghosts

Tick ==
  /\ now < MaxTime
  /\ now' = now + 1
  /\ UNCHANGED <<members, revoked, acctS, roleS, threshold, quorumOn>>
  /\ UNCHANGED proposal
  /\ UNCHANGED ghosts

\* A device leaves (or an admitter removes a non-administrator): refused as a lockout when it
\* would take the approvers below the threshold.
Depart(d) ==
  /\ d \in members
  /\ (quorumOn => LockoutOK(members, members \ {d}, TRUE, threshold, FALSE))
  /\ members' = members \ {d}
  /\ revoked' = revoked \cup {d}
  /\ UNCHANGED <<acctS, roleS, threshold, quorumOn, now>>
  /\ UNCHANGED proposal
  /\ UNCHANGED ghosts

\* An administrator (x) admits its spare key directly. Admitting a device into the approver set is
\* governance: while the quorum is on, binding it to an approver account or granting a gated role
\* is a proposal's (AUTHORITY_QUORUM_REQUIRED; datalog-authority.ts also refuses any ordinary fact
\* after which a device counts as an approver other than by its own host-attested account). The
\* mutations "day-to-day admission into the approver set" (the rule before that fix) and "an
\* approver role below admin" are refuted (NoUnilateralGovernance). A host-attested sign-in counts
\* for the account the host attests (Ctl = Acct): the quorum trusts the sign-in service for that.
DirectAdmitAllowed(a, r) == ~(quorumOn /\ (a \in ApproverAccounts \/ r \in GatedRoles))

AdmitSpare(a, r) ==
  /\ Spare \notin members \cup revoked
  /\ members \cap {"d1", "d2"} # {}
  /\ a \in SpareAccounts
  /\ DirectAdmitAllowed(a, r)
  /\ members' = members \cup {Spare}
  /\ acctS' = a
  /\ roleS' = r
  /\ UNCHANGED <<revoked, threshold, quorumOn, now>>
  /\ UNCHANGED proposal
  /\ UNCHANGED ghosts

\* An administrator applies a gated change alone: only while no quorum is set.
DirectAllowed == ~quorumOn

DirectGovernance(d) ==
  /\ d \in members
  /\ IsAdmin(d)
  /\ DirectAllowed
  /\ bypass' = (bypass \/ quorumOn)
  /\ UNCHANGED <<members, revoked, acctS, roleS, threshold, quorumOn, now, badCount, badPersons, badExpired>>
  /\ UNCHANGED proposal

Next ==
  \/ \E d \in Devices, pl \in Payloads : Propose(d, pl)
  \/ \E d \in Devices : Endorse(d) \/ Withdraw(d) \/ Depart(d) \/ DirectGovernance(d)
  \/ \E a \in SpareAccounts, r \in {"writer", "admin"} : AdmitSpare(a, r)
  \/ Lapse
  \/ Tick

\* ---- Invariants ----

\* 1. No reachable state leaves governance with fewer approver accounts than the threshold.
NoLockout == quorumOn => Cardinality(ApproverKeys(members)) >= threshold

\* 2. A gated change applies only when >= threshold distinct accounts among its currently
\*    eligible endorsers endorsed it (one account's devices count once; removed devices never).
AppliedOnlyAtThreshold == ~badCount

\* 3. A lapsed proposal never applies.
NoApplyAfterExpiry == ~badExpired

\* 4. While the quorum is set, no administrator applies a gated change alone.
NoDirectGovernanceUnderQuorum == ~bypass

\* 5. No single person reaches the threshold alone (no approver minted without the quorum).
NoUnilateralGovernance == ~badPersons

====
