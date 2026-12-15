---- MODULE OwnWriteOutcomes ----
\* A write this device made, followed until final (packages/peer-session/src/log-own-writes.ts,
\* `LogApplicationSession.refusals`, `LogSubmission.onLateRefusal`). It assumed a topic's last write;
\* another device's write `c`, authored earlier, may reach this device later (and be refused as late
\* after that, or never arrive). While `c` is here the write's assumption fails: accepted in the fold
\* first, it turns refused (`ASSUMPTION_FAILED`). The device rechecks the write on each change while
\* the page is open, and the page may close and reopen at any time. A rebaseable write refused late
\* is signed once more, assuming the topic as it stands then (that is, `c`); any other refusal is
\* recorded durably and listed until the app acknowledges it, and withdrawn if the write turns
\* accepted after all. A write submitted while `c` is already here is refused at once: the app sees
\* that refusal itself and re-plans it, so the device reports it but never rebases it.
EXTENDS Naturals

VARIABLES
  cFate,     \* What `c`'s signers decide: "accepted" or "refused" (as late)
  c,         \* `c` on this device: "unseen", "present" (folded), "refused" (folded, then refused)
  first,     \* The write's first outcome in this device's fold
  rebased,   \* The device signed the write again (one rebase in this model)
  final,     \* The write's outcomes are final
  followed,  \* The device follows the write (its record is in the device store)
  reported,  \* A refusal record is listed
  open,      \* The page is open
  rebaseable \* The app declared the write rebaseable

vars == <<cFate, c, first, rebased, final, followed, reported, open, rebaseable>>

\* The first attempt assumed the topic before `c`; the rebase assumed `c` (the last write then)
Out1 == IF c = "present" THEN "rejected" ELSE "accepted"
Out2 == IF c = "present" THEN "accepted" ELSE "rejected"
AnyAccepted == Out1 = "accepted" \/ (rebased /\ Out2 = "accepted")

\* The record a device follows its writes by survives a closed page
Durable == TRUE

Init ==
  /\ cFate \in {"accepted", "refused"}
  /\ c \in {"unseen", "present"}
  /\ cFate = "refused" => c = "unseen"
  /\ first = Out1
  /\ rebased = FALSE
  /\ final = FALSE
  /\ followed = TRUE
  /\ reported = FALSE
  /\ open = TRUE
  /\ rebaseable \in BOOLEAN

\* `c` reaches this device: the fold places it before the write
Arrive ==
  /\ c = "unseen" /\ ~final
  /\ c' = "present"
  /\ UNCHANGED <<cFate, first, rebased, final, followed, reported, open, rebaseable>>

\* `c`'s signers refuse it as late: it leaves the fold, and the write's assumption holds again
RefuseC ==
  /\ c = "present" /\ cFate = "refused" /\ ~final
  /\ c' = "refused"
  /\ UNCHANGED <<cFate, first, rebased, final, followed, reported, open, rebaseable>>

\* The signers' cut passes the write: this device holds `c` exactly when `c` is accepted
Finalize ==
  /\ ~final
  /\ (cFate = "accepted") = (c = "present")
  /\ final' = TRUE
  /\ UNCHANGED <<cFate, c, first, rebased, followed, reported, open, rebaseable>>

\* A change of the fold: the open page rechecks the write
Recheck ==
  /\ open /\ followed
  /\ IF AnyAccepted
     THEN /\ reported' = FALSE
          /\ followed' = ~final
          /\ UNCHANGED rebased
     ELSE IF rebaseable /\ first = "accepted" /\ ~rebased
     THEN /\ rebased' = TRUE
          /\ UNCHANGED <<reported, followed>>
     ELSE /\ reported' = TRUE
          /\ followed' = ~final
          /\ UNCHANGED rebased
  /\ UNCHANGED <<cFate, c, first, final, open, rebaseable>>

Close ==
  /\ open
  /\ open' = FALSE
  /\ followed' = (followed /\ Durable)
  /\ UNCHANGED <<cFate, c, first, rebased, final, reported, rebaseable>>

Reopen ==
  /\ ~open
  /\ open' = TRUE
  /\ UNCHANGED <<cFate, c, first, rebased, final, followed, reported, rebaseable>>

Next == Arrive \/ RefuseC \/ Finalize \/ Recheck \/ Close \/ Reopen

TypeOK ==
  /\ cFate \in {"accepted", "refused"}
  /\ c \in {"unseen", "present", "refused"}
  /\ first \in {"accepted", "rejected"}
  /\ rebased \in BOOLEAN /\ final \in BOOLEAN /\ followed \in BOOLEAN
  /\ reported \in BOOLEAN /\ open \in BOOLEAN /\ rebaseable \in BOOLEAN

\* No silent loss: a write the device no longer follows was accepted, or its refusal is listed
NoSilentLoss == ~followed => (AnyAccepted \/ reported)

\* A final write applies once: the original and its rebase are never both accepted
ExactlyOnce == final => ~(Out1 = "accepted" /\ rebased /\ Out2 = "accepted")

\* A write accepted for good is never listed as refused
NeverReportAccepted == (final /\ AnyAccepted /\ ~followed) => ~reported

\* Only a refusal after the fold showed the write accepted is rebased
RebaseOnlyLate == rebased => (first = "accepted" /\ rebaseable)
====
