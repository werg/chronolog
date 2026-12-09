---- MODULE GuardianRecovery ----
\* Bounded model of threshold guardian ("trusted contacts") recovery on a page log
\* (packages/peer-session/src/datalog-authority.ts: `guardians`, `recovery_request`,
\* `recovery_share`, `cancel_recovery`, `recover`; packages/peer-session/src/log-recovery.ts).
\*
\* One device asks for recovery. Guardians of the current set reseal their shares to it, no sooner
\* than Delay after the request settled; a live device of the account (or an admitter) may cancel.
\* The recovery keyring of the current set (whose secret only threshold shares rebuild) completes
\* the recovery. A replaced guardian set's keyring is retired and its requests dropped; the model
\* assumes the adversary holds every retired set's secret (its guardians colluded) and may sign as
\* any retired keyring at any time, and may submit shares as any guardian, current or removed.
\* It may also flood the log with requests of its own from fresh keys ("foreign" requests): when
\* the guardians recover an account (accountBound) only devices signed in as it may ask, and the
\* queue holds at most Cap requests, refusing new ones when full rather than evicting; only a
\* request no guardian answered lapses.

EXTENDS Naturals, FiniteSets

CONSTANTS
  AllGuardians,  \* every guardian key that ever was one: {"g1", "g2", "g3"}
  Set1, Set2,    \* the first guardian set and its replacement (g3 removed)
  T,             \* threshold of both sets
  Delay,         \* authority time between a request and the first answer
  Cap,           \* MAX_RECOVERY_REQUESTS
  MaxTime

VARIABLES
  gen,         \* which guardian set is current (1 or 2)
  req,         \* "none" | "pending": the device's recovery request
  reqAt,       \* authority time the request settled
  shares,      \* guardians whose share the pending request holds
  now,         \* authority time
  earlyG,      \* ghost: guardians whose share the request took before its delay passed
  cancelled,   \* ghost: the pending request was cancelled
  recovered,   \* the device holds the recovery role
  accountBound,\* the guardians name an account (fixed at Init)
  foreign,     \* pending requests of other keys (the adversary's flood)
  badBelow,    \* ghost: a recovery with fewer than T shares
  badDelay,    \* ghost: a recovery counting a share given before the delay
  badCancel,   \* ghost: a recovery of a cancelled request
  badRetired,  \* ghost: a recovery signed by a retired keyring
  badDropped   \* ghost: the device's request was dropped while it held a share

vars == <<gen, req, reqAt, shares, now, earlyG, cancelled, recovered, accountBound, foreign,
          badBelow, badDelay, badCancel, badRetired, badDropped>>
ghosts == <<badBelow, badDelay, badCancel, badRetired, badDropped>>

Guardians(k) == IF k = 1 THEN Set1 ELSE Set2

\* datalog-authority.ts guards
ShareOpen == now >= reqAt + Delay                         \* AUTHORITY_RECOVERY_DELAY
ShareAllowed(g) == g \in Guardians(gen)                   \* AUTHORITY_RECOVERY_NOT_GUARDIAN
RecoverQuorum(S) == Cardinality(S \cap Guardians(gen)) >= T   \* AUTHORITY_RECOVERY_BELOW_THRESHOLD
KeyringGuard(k) == k = gen                                \* only the current keyring signs `recover`
CancelEffect == "none"                                    \* a cancel deletes the request
ReplaceShares == {}                                       \* replacing guardians drops every request
ForeignAllowed == ~accountBound                           \* AUTHORITY_RECOVERY_ACCOUNT
EvictOnFull == FALSE                                      \* a full queue refuses (AUTHORITY_RECOVERY_REQUESTS_FULL)
LapseGuard == shares = {}                                 \* only an unanswered request lapses
Total == (IF req = "pending" THEN 1 ELSE 0) + foreign

TypeOK ==
  /\ gen \in {1, 2}
  /\ req \in {"none", "pending"}
  /\ reqAt \in 0..MaxTime
  /\ shares \subseteq AllGuardians
  /\ earlyG \subseteq AllGuardians
  /\ now \in 0..MaxTime
  /\ cancelled \in BOOLEAN /\ recovered \in BOOLEAN /\ accountBound \in BOOLEAN
  /\ foreign \in 0..Cap
  /\ badBelow \in BOOLEAN /\ badDelay \in BOOLEAN /\ badCancel \in BOOLEAN /\ badRetired \in BOOLEAN /\ badDropped \in BOOLEAN

Init ==
  /\ gen = 1 /\ req = "none" /\ reqAt = 0 /\ shares = {} /\ now = 0 /\ earlyG = {}
  /\ cancelled = FALSE /\ recovered = FALSE /\ accountBound \in BOOLEAN /\ foreign = 0
  /\ badBelow = FALSE /\ badDelay = FALSE /\ badCancel = FALSE /\ badRetired = FALSE /\ badDropped = FALSE

\* recovery_request: a new request (a pending one is kept as it is).
Request ==
  /\ req = "none" /\ ~recovered
  /\ Total < Cap
  /\ req' = "pending" /\ reqAt' = now /\ shares' = {} /\ earlyG' = {} /\ cancelled' = FALSE
  /\ UNCHANGED <<gen, now, recovered, accountBound, foreign>> /\ UNCHANGED ghosts

\* recovery_request from another key: refused unless the guardians name no account; a full queue
\* refuses it (the mutation EvictOnFull drops the device's request instead).
ForeignRequest ==
  /\ ForeignAllowed
  /\ \/ /\ Total < Cap
        /\ foreign' = foreign + 1
        /\ UNCHANGED <<gen, req, reqAt, shares, now, earlyG, cancelled, recovered, accountBound>> /\ UNCHANGED ghosts
     \/ /\ Total >= Cap /\ EvictOnFull /\ req = "pending"
        /\ req' = "none" /\ shares' = {} /\ earlyG' = {} /\ cancelled' = FALSE
        /\ foreign' = foreign + 1
        /\ badDropped' = (badDropped \/ shares # {})
        /\ UNCHANGED <<gen, reqAt, now, recovered, accountBound, badBelow, badDelay, badCancel, badRetired>>

\* A request no guardian answered lapses (RECOVERY_REQUEST_TTL_MS past its ready time), making room.
ForeignLapse ==
  /\ foreign > 0
  /\ foreign' = foreign - 1
  /\ UNCHANGED <<gen, req, reqAt, shares, now, earlyG, cancelled, recovered, accountBound>> /\ UNCHANGED ghosts

Lapse ==
  /\ req = "pending" /\ LapseGuard
  /\ req' = "none" /\ shares' = {} /\ earlyG' = {} /\ cancelled' = FALSE
  /\ badDropped' = (badDropped \/ shares # {})
  /\ UNCHANGED <<gen, reqAt, now, recovered, accountBound, foreign, badBelow, badDelay, badCancel, badRetired>>

\* recovery_share by guardian g (anyone may try, as any key).
Share(g) ==
  /\ req = "pending"
  /\ ShareOpen
  /\ ShareAllowed(g)
  /\ shares' = shares \cup {g}
  /\ earlyG' = IF now < reqAt + Delay THEN earlyG \cup {g} ELSE earlyG
  /\ UNCHANGED <<gen, req, reqAt, now, cancelled, recovered, accountBound, foreign>> /\ UNCHANGED ghosts

\* cancel_recovery by a device of the account, an admitter or the requester.
Cancel ==
  /\ req = "pending"
  /\ req' = CancelEffect
  /\ shares' = IF CancelEffect = "none" THEN {} ELSE shares
  /\ cancelled' = TRUE
  /\ UNCHANGED <<gen, reqAt, now, earlyG, recovered, accountBound, foreign>> /\ UNCHANGED ghosts

\* guardians: the owner replaces the set; the old keyring is removed and requests dropped.
Replace ==
  /\ gen = 1
  /\ gen' = 2
  /\ shares' = ReplaceShares
  /\ req' = IF ReplaceShares = {} THEN "none" ELSE req
  /\ earlyG' = IF ReplaceShares = {} THEN {} ELSE earlyG
  /\ foreign' = 0
  /\ UNCHANGED <<reqAt, now, cancelled, recovered, accountBound>> /\ UNCHANGED ghosts

\* recover signed as the keyring of set k (the adversary holds every retired secret).
Recover(k) ==
  /\ req = "pending"
  /\ KeyringGuard(k)
  /\ RecoverQuorum(shares)
  /\ now >= reqAt + Delay
  /\ recovered' = TRUE
  /\ req' = "none" /\ shares' = {} /\ earlyG' = {} /\ cancelled' = FALSE
  /\ badBelow' = (badBelow \/ Cardinality(shares) < T)
  /\ badDelay' = (badDelay \/ shares \cap earlyG # {})
  /\ badCancel' = (badCancel \/ cancelled)
  /\ badRetired' = (badRetired \/ k # gen)
  /\ UNCHANGED <<gen, reqAt, now, accountBound, foreign, badDropped>>

Tick ==
  /\ now < MaxTime
  /\ now' = now + 1
  /\ UNCHANGED <<gen, req, reqAt, shares, earlyG, cancelled, recovered, accountBound, foreign>> /\ UNCHANGED ghosts

Next ==
  \/ Request
  \/ ForeignRequest
  \/ ForeignLapse
  \/ Lapse
  \/ \E g \in AllGuardians : Share(g)
  \/ Cancel
  \/ Replace
  \/ \E k \in {1, 2} : Recover(k)
  \/ Tick

\* ---- Invariants ----

\* 1. No recovery with fewer than the threshold of shares.
NoRecoveryBelowThreshold == ~badBelow
\* 2. No recovery counting a share given before the delay passed.
NoRecoveryBeforeDelay == ~badDelay
\* 3. A cancelled request is never recovered.
NoRecoveryAfterCancel == ~badCancel
\* 4. A retired keyring recovers nothing.
NoRecoveryByRetiredKeyring == ~badRetired
\* 5. A pending request holds only shares of the current guardian set: a removed set's shares are useless.
SharesOfCurrentSetOnly == shares \subseteq Guardians(gen)
\* 6. No flood drops the device's answered request: requests are refused when full, never evicted.
NoAnsweredRequestDropped == ~badDropped
\* 7. Guardians of an account take requests only from devices signed in as it.
NoForeignRequestsForAccount == accountBound => foreign = 0

====
