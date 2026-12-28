---- MODULE QuorumGovernance ----
\* Bounded model of optional quorum (M-of-N) governance for page-log authority, in capability form
\* (docs/AUTHORITY_MODEL.md §2: `quorum({gated: [caps], threshold, approvers: <subject>})`;
\* packages/peer-session/src/datalog-authority.ts: `quorum`, `propose`, `endorse`,
\* `withdraw_proposal`, `proposalEndorsements`, `quorumApproverAccounts`, AUTHORITY_QUORUM_LOCKOUT).
\*
\* Five device keys over three people. x holds two devices (d1, d2) on account "x", which the page
\* grants owner (every capability, govern included); y and z hold one writer device each (d3, d4).
\* The quorum gates `govern`, and its approvers are the group grp:approvers = {acct:x, acct:y,
\* acct:z}: a device approves while it is a member signed in as one of those accounts. One spare key
\* s, controlled by x, may be admitted bound to an account with a role; under the quorum only what
\* grants no approval (a role without a gated capability, an account the group does not name) is
\* day to day.
\* Endorsements count distinct approver accounts (`account:<id>`, else the device key), among
\* endorsers still eligible when the proposal settles; a proposal applies atomically in the fact
\* that reaches the threshold, or that fact is refused (a lockout).
\* Where the quorum says so (`renewOwnKeyrings`, itself set by a proposal), a person's key puts the
\* spare in the place of a key of its account without the others: same account, no more capabilities
\* (rust/core/rights/src/gained.rs, `heirs`).

EXTENDS Naturals, FiniteSets

CONSTANTS
  Devices,           \* {"d1", "d2", "d3", "d4", "s"}
  Spare,             \* "s": a fresh key the administrator x generates
  ApproverAccounts,  \* {"x", "y", "z"}: the accounts in the quorum's approver group
  SpareAccounts,     \* {"none", "w", "y", "z"}: what a day-to-day admission may bind s to
  Payloads,          \* {"route", "raise", "revokeY", "renew", "off"}
  MaxTime

VARIABLES
  members,       \* devices currently holding a role
  revoked,       \* devices this log removed (never eligible again in this model)
  acctS,         \* the account the spare key is bound to
  roleS,         \* the role the spare key is granted
  ctlS,          \* who holds the spare key: x, who generated it, or whoever put it in the place of a key of their own
  threshold,     \* quorum threshold
  quorumOn,      \* whether governance is under the quorum
  renewOn,       \* whether a person renews a key of theirs alone
  now,           \* authority time
  pStatus,       \* "none" | "pending" (one proposal slot, reused)
  pPayload,      \* the gated change it carries
  pEndorsers,    \* devices that endorsed it (the proposer first)
  pExpires,      \* authority time it lapses after
  pProposerKey,  \* the approver key (account) of its proposer
  badCount,      \* ghost: a proposal applied below threshold distinct eligible accounts
  badPersons,    \* ghost: a proposal applied with fewer distinct people than threshold
  badExpired,    \* ghost: a proposal applied after it lapsed
  bypass,        \* ghost: a gated change applied directly while the quorum was on
  badRenew       \* ghost: a renewal made an approver who was none, or gave a capability the old key had not

vars == <<members, revoked, acctS, roleS, ctlS, threshold, quorumOn, renewOn, now, pStatus, pPayload, pEndorsers,
          pExpires, pProposerKey, badCount, badPersons, badExpired, bypass, badRenew>>
proposal == <<pStatus, pPayload, pEndorsers, pExpires, pProposerKey>>
ghosts == <<badCount, badPersons, badExpired, bypass, badRenew>>

Acct(d) == IF d = Spare THEN acctS ELSE IF d \in {"d1", "d2"} THEN "x" ELSE IF d = "d3" THEN "y" ELSE "z"
\* Who really holds the key.
Ctl(d) == IF d = Spare THEN ctlS ELSE Acct(d)
Role(d) == IF d = Spare THEN roleS ELSE IF d \in {"d1", "d2"} THEN "owner" ELSE "writer"
RoleCaps(r) ==
  CASE r = "owner" -> {"read", "write", "admit", "govern"}
    [] r = "writer" -> {"read", "write"}
    [] OTHER -> {}
Caps(d) == RoleCaps(Role(d))
Governs(d) == "govern" \in Caps(d)

\* The capabilities the quorum gates: a change needing one of them becomes a proposal.
GatedCaps == {"govern"}

\* quorumApproves: a current member that is in the approver group (through its account).
Eligible(M, d) == (d \in M /\ Acct(d) \in ApproverAccounts) = TRUE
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
NextRenew(pl) == IF pl = "renew" THEN TRUE ELSE IF pl = "off" THEN FALSE ELSE renewOn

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
       /\ renewOn' = NextRenew(pl)
       /\ ClearProposal
       /\ badCount' = (badCount \/ Count(members, E) < threshold)
       /\ badPersons' = (badPersons \/ Cardinality({Ctl(d) : d \in Counted(members, E)}) < threshold)
       /\ badExpired' = (badExpired \/ now > exp)
       /\ UNCHANGED <<acctS, roleS, ctlS, now, bypass, badRenew>>
  ELSE /\ pStatus' = "pending" /\ pPayload' = pl /\ pEndorsers' = E /\ pExpires' = exp /\ pProposerKey' = key
       /\ UNCHANGED <<members, revoked, acctS, roleS, ctlS, threshold, quorumOn, renewOn, now>>
       /\ UNCHANGED ghosts

TypeOK ==
  /\ members \subseteq Devices
  /\ revoked \subseteq Devices
  /\ acctS \in SpareAccounts
  /\ roleS \in {"none", "writer", "owner"}
  /\ threshold \in {2, 3}
  /\ quorumOn \in BOOLEAN
  /\ renewOn \in BOOLEAN /\ badRenew \in BOOLEAN
  /\ ctlS \in ApproverAccounts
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
  /\ ctlS = "x"
  /\ threshold = 2
  /\ quorumOn = TRUE
  /\ renewOn = FALSE
  /\ badRenew = FALSE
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
  /\ UNCHANGED <<members, revoked, acctS, roleS, ctlS, threshold, quorumOn, renewOn, now>>
  /\ UNCHANGED ghosts

\* A lapsed proposal is dropped.
Lapse ==
  /\ pStatus = "pending"
  /\ now > pExpires
  /\ ClearProposal
  /\ UNCHANGED <<members, revoked, acctS, roleS, ctlS, threshold, quorumOn, renewOn, now>>
  /\ UNCHANGED ghosts

Tick ==
  /\ now < MaxTime
  /\ now' = now + 1
  /\ UNCHANGED <<members, revoked, acctS, roleS, ctlS, threshold, quorumOn, renewOn>>
  /\ UNCHANGED proposal
  /\ UNCHANGED ghosts

\* A device leaves (or an admitter removes a non-administrator): refused as a lockout when it
\* would take the approvers below the threshold.
Depart(d) ==
  /\ d \in members
  /\ (quorumOn => LockoutOK(members, members \ {d}, TRUE, threshold, FALSE))
  /\ members' = members \ {d}
  /\ revoked' = revoked \cup {d}
  /\ UNCHANGED <<acctS, roleS, ctlS, threshold, quorumOn, renewOn, now>>
  /\ UNCHANGED proposal
  /\ UNCHANGED ghosts

\* An owner (x) admits its spare key directly. Admitting a device into the approver set is
\* governance: while the quorum is on, binding it to an approver account or granting a role with a
\* gated capability is a proposal's (AUTHORITY_QUORUM_REQUIRED; datalog-authority.ts also refuses
\* any ordinary fact after which a device counts as an approver other than by its own host-attested
\* account). The mutations "day-to-day admission into the approver set" and "approvers holding a
\* day-to-day capability" are refuted (NoUnilateralGovernance). A host-attested sign-in counts for
\* the account the host attests (Ctl = Acct): the quorum trusts the sign-in service for that.
DirectAdmitAllowed(a, r) == ~(quorumOn /\ (a \in ApproverAccounts \/ RoleCaps(r) \cap GatedCaps # {}))

AdmitSpare(a, r) ==
  /\ Spare \notin members \cup revoked
  /\ members \cap {"d1", "d2"} # {}
  /\ a \in SpareAccounts
  /\ DirectAdmitAllowed(a, r)
  /\ members' = members \cup {Spare}
  /\ acctS' = a
  /\ roleS' = r
  /\ ctlS' = "x"
  /\ UNCHANGED <<revoked, threshold, quorumOn, renewOn, now>>
  /\ UNCHANGED proposal
  /\ UNCHANGED ghosts

\* A govern holder applies a gated change alone: only while no quorum is set.
DirectAllowed == ~quorumOn

DirectGovernance(d) ==
  /\ d \in members
  /\ Governs(d)
  /\ DirectAllowed
  /\ bypass' = (bypass \/ quorumOn)
  /\ UNCHANGED <<members, revoked, acctS, roleS, ctlS, threshold, quorumOn, renewOn, now, badCount, badPersons, badExpired, badRenew>>
  /\ UNCHANGED proposal

\* A key d puts the spare in the place of key k of its own account (k itself may be d), with account a and role r.
RenewAllowed(d, k, a, r) == renewOn /\ Acct(d) = Acct(k) /\ a = Acct(k) /\ RoleCaps(r) \subseteq Caps(k)

Renew(d, k, a, r) ==
  /\ d \in members /\ k \in members
  /\ Spare \notin members \cup revoked
  /\ Acct(d) # "none"
  /\ RenewAllowed(d, k, a, r)
  /\ members' = (members \ {k}) \cup {Spare}
  /\ revoked' = revoked \cup {k}
  /\ acctS' = a
  /\ roleS' = r
  /\ ctlS' = Ctl(d)
  /\ badRenew' = (badRenew \/ ~(RoleCaps(r) \subseteq Caps(k))
                  \/ (a \in ApproverAccounts /\ a \notin ApproverKeys(members)))
  /\ UNCHANGED <<threshold, quorumOn, renewOn, now, badCount, badPersons, badExpired, bypass>>
  /\ UNCHANGED proposal

Next ==
  \/ \E d \in Devices, pl \in Payloads : Propose(d, pl)
  \/ \E d \in Devices : Endorse(d) \/ Withdraw(d) \/ Depart(d) \/ DirectGovernance(d)
  \/ \E a \in SpareAccounts, r \in {"writer", "owner"} : AdmitSpare(a, r)
  \/ \E d, k \in Devices, a \in SpareAccounts, r \in {"writer", "owner"} : Renew(d, k, a, r)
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

\* 4. While the quorum is set, no govern holder applies a gated change alone.
NoDirectGovernanceUnderQuorum == ~bypass

\* 5. No single person reaches the threshold alone (no approver minted without the quorum).
NoUnilateralGovernance == ~badPersons

\* 6. What a person does alone to renew a key makes no approver and gives nothing the old key had not. (1 holds through it: nobody
\*    is one approver less.)
RenewalGainsNothing == ~badRenew

====
